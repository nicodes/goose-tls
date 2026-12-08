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
    print(if failures == 0 { "sigs: ok" } else { "sigs: FAILED" }, "\n");
    if failures > 0 { exit(1); }
}
