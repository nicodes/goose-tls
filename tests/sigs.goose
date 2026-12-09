// Signature verification known answers: ECDSA P-256 (RFC 6979 A.2.5) and Ed25519 (RFC 8032 section 7.1).
import tls from "..";
import support;
import std;
import os;

var failures = 0;

fn check(what: const u8[:], good: bool) {
    if good { return; }
    failures++;
    print("FAILED: ", what, "\n");
}

fn der_int(v: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    out.push(2);
    let lead = (v[0] & 0x80) != 0;
    out.push((v.len + (if lead { 1 } else { 0 })) as! u8);
    if lead { out.push(0); }
    out.append(v);
    return out;
}

fn der_sig(r: const u8[:], s: const u8[:]) -> u8[>..] {
    var body: u8[>..] = [];
    body.append(der_int(r));
    body.append(der_int(s));
    var out: u8[>..] = [];
    out.push(0x30);
    out.push(body.len as! u8);
    out.append(body);
    return out;
}

// Ed25519 signing (RFC 8032), for the tests only; it reuses the verifier's slower generic scalar multiplication.
fn ed_sign(seed: const u8[:], msg: const u8[:], pub: u8[32]&) -> u8[64] {
    let h = sha512::hash512(seed);
    var a: u8[32] = [0; 32];
    for i in 32 { a[i] = h[i]; }
    a[0] &= 248;
    a[31] &= 127;
    a[31] |= 64;
    let d2 = ed25519::CURVE_D2;
    var ok = true;
    let base = ed25519::decompress(ed25519::B_ENC[..], ok);
    pub = ed25519::encode(ed25519::scalar_mul(a, base, d2));
    var st = sha512::init(64);
    sha512::update(st, h[32..64]);
    sha512::update(st, msg);
    let r = ed25519::reduce_l(sha512::finish(st)[0..64]);
    let big_r = ed25519::encode(ed25519::scalar_mul(r, base, d2));
    var st2 = sha512::init(64);
    sha512::update(st2, big_r);
    sha512::update(st2, pub);
    sha512::update(st2, msg);
    let k = ed25519::reduce_l(sha512::finish(st2)[0..64]);
    var prod: u64[65] = [0; 65];
    for i in 32 { for j in 32 { prod[i + j] += (k[i] as u64) * (a[j] as u64); } }
    for i in 32 { prod[i] += r[i]; }
    var bytes: u8[64] = [0; 64];
    var carry: u64    = 0;
    for i in 64 {
        let v = prod[i] + carry;
        bytes[i] = (v & 255) as! u8;
        carry = v >> 8;
    }
    let s_scalar = ed25519::reduce_l(bytes);
    var sig: u8[64] = [0; 64];
    for i in 32 { sig[i] = big_r[i]; sig[32 + i] = s_scalar[i]; }
    return sig;
}

// Fresh keys and messages: signatures made with the slow generic multiplication must verify with the windowed
// double-scalar verifier, and a single flipped bit anywhere in the signature, key or message must not.
fn ed25519_random() {
    var rng: u64 = 0x2545f4914f6cdd1d;
    var ok = 0;
    for round in 12 {
        var seed: u8[32] = [0; 32];
        for i in 32 { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; seed[i] = (rng >> 20) as! u8; }
        var msg: u8[>..] = [];
        for i in round * 13 { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; msg.push((rng >> 33) as! u8); }
        var pub: u8[32] = [0; 32];
        let sig = ed_sign(seed, msg, pub);
        if ed25519::verify(pub, msg, sig) { ok++; } else { check("random Ed25519 signature verifies", false); }
        var bad: u8[>..] = [];
        bad.append(sig);
        bad[((rng >> 5) % 64) as! i64] ^= (1 << ((rng >> 11) % 8)) as! u8;
        check("flipped signature bit fails", !ed25519::verify(pub, msg, bad));
        var bad_pub = pub;
        bad_pub[((rng >> 7) % 32) as! i64] ^= (1 << ((rng >> 13) % 8)) as! u8;
        check("flipped key bit fails", !ed25519::verify(bad_pub, msg, sig));
        var bad_msg: u8[>..] = [];
        bad_msg.append(msg);
        bad_msg.push(0);
        check("longer message fails", !ed25519::verify(pub, bad_msg, sig));
    }
    check("all random signatures verified", ok == 12);
}

fn main() {
    // RFC 6979 A.2.5, P-256 with SHA-256, message "sample".
    var q: u8[>..] = [];
    q.push(4);
    q.append(support::unhex("60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6"));
    q.append(support::unhex("7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299"));
    let r = support::unhex("efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716");
    let s = support::unhex("f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8");
    let sig = der_sig(r, s);
    let digest = sha256::hash("sample");
    check("P-256 sample verifies", ecdsa::verify(256, q, digest[..], sig));
    var bad_digest = sha256::hash("sampl3");
    check("P-256 other message fails", !ecdsa::verify(256, q, bad_digest[..], sig));
    var bad_s = support::unhex("f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda9");
    check("P-256 altered s fails", !ecdsa::verify(256, q, digest[..], der_sig(r, bad_s)));
    var bad_q: u8[>..] = [];
    bad_q.append(q);
    bad_q[40] ^= 1;
    check("P-256 point off the curve fails", !ecdsa::verify(256, bad_q, digest[..], sig));
    var t0 = clock_ns();
    for i in 5 { ecdsa::verify(256, q, digest[..], sig); }
    print("P-256 verify: ", (clock_ns() - t0) / 5000000, " ms each\n");

    // RFC 8032 section 7.1, tests 1 and 2.
    let pk1 = support::unhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    let sig1 = support::unhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
    check("Ed25519 test 1 verifies", ed25519::verify(pk1, "", sig1));
    check("Ed25519 test 1 other message fails", !ed25519::verify(pk1, "x", sig1));
    let pk2 = support::unhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
    let sig2 = support::unhex("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00");
    check("Ed25519 test 2 verifies", ed25519::verify(pk2, support::unhex("72"), sig2));
    var bad2: u8[>..] = [];
    bad2.append(sig2);
    bad2[40] ^= 1;
    check("Ed25519 damaged S fails", !ed25519::verify(pk2, support::unhex("72"), bad2));
    var bad1: u8[>..] = [];
    bad1.append(sig1);
    bad1[3] ^= 1;
    check("Ed25519 damaged R fails", !ed25519::verify(pk1, "", bad1));
    ed25519_random();
    print(if failures == 0 { "sigs: ok" } else { "sigs: FAILED" }, "\n");
    if failures > 0 { exit(1); }
}
