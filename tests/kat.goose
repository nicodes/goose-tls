// Known-answer tests: RFC 8439, RFC 7748, RFC 5869 and FIPS 180-4 vectors.
// usage: kat [--long]   (--long adds X25519's 1,000,000 iterations)
import tls from "..";
import support;
import std;
import os;

let VECTORS = embed_file("data/vectors.txt");

var passed = 0;
var failed = 0;

fn check(name: const u8[:], got: const u8[:], want: const u8[:]) {
    if got == want { passed++; } else {
        failed++;
        print("FAIL ", name, "\n  got  ", support::hex(got), "\n  want ", support::hex(want));
    }
}

fn num(s: const u8[:]) -> i64 {
    var v = 0;
    for i in s.len { v = v * 10 + (s[i] - '0'); }
    return v;
}

fn main() {
    let a = args();
    var long = false;
    for i in 1..a.len { if a[i] == "--long" { long = true; } }
    // The four-block ChaCha20 path agrees with single blocks for every length around the block and group sizes,
    // including a counter that wraps inside a group.
    let ckey:   u8[32] = [11; 32];
    let cnonce: u8[12] = [5; 12];
    for len in [255, 256, 257, 511, 512, 1000, 1300] {
        for start in [1, 0xfffffffe] {
            var pt: u8[>..] = [];
            for i in len { pt.push((i * 7) as! u8); }
            var got: u8[>..] = [];
            got.resize(len, 0);
            chacha::xor(ckey, start as u32, cnonce, pt, got);
            var want: u8[>..] = [];
            var nth = 0;
            while want.len < len {
                let ks = chacha::block_bytes(ckey, (start + nth) as! u32, cnonce);
                for i in 64 { if want.len < len { want.push(pt[want.len] ^ ks[i]); } }
                nth++;
            }
            check("chacha four-block vs one-block", got, want);
        }
    }
    let lines = split(VECTORS, '\n');
    for line in lines {
        if line.len == 0 { continue; }
        let f = split(line, ' ');
        let kind = f[0];
        let name = f[1];
        if kind == "chacha" {
            let key = support::unhex(f[2]); let nonce = support::unhex(f[3]); let pt = support::unhex(f[5]); let ct = support::unhex(f[6]);
            var out: u8[>..] = [];
            out.resize(pt.len, 0);
            chacha::xor(key, num(f[4]) as u32, nonce, pt, out);
            check(name, out, ct);
        } else if kind == "poly" {
            let t = poly1305::mac(support::unhex(f[2]), support::unhex(f[3]));
            check(name, t, support::unhex(f[4]));
            // The same through the streaming interface, a byte at a time.
            let m = support::unhex(f[3]);
            var st = poly1305::init(support::unhex(f[2]));
            for i in m.len { poly1305::update(st, m[i..i + 1]); }
            let t2 = poly1305::finish(st);
            check(name, t2, support::unhex(f[4]));
        } else if kind == "otk" {
            let b = chacha::block_bytes(support::unhex(f[2]), 0, support::unhex(f[3]));
            check(name, b[0..32], support::unhex(f[4]));
        } else if kind == "aead" {
            let key = support::unhex(f[2]); let nonce = support::unhex(f[3]); let aad = support::unhex(f[4]);
            let pt = support::unhex(f[5]); let ct = support::unhex(f[6]); let tg = support::unhex(f[7]);
            var out: u8[>..] = [];
            out.resize(pt.len, 0);
            let t = aead::seal(key, nonce, aad, pt, out);
            check(name, out, ct);
            check(name, t, tg);
            var back: u8[>..] = [];
            back.resize(ct.len, 0);
            let ok = aead::open(key, nonce, aad, ct, tg, back);
            if ok { check(name, back, pt); } else { failed++; print("FAIL open ", name); }
            var bad = copy(tg);
            bad[15] ^= 1;
            if aead::open(key, nonce, aad, ct, bad, back) { failed++; print("FAIL forged tag accepted ", name); } else { passed++; }
        } else if kind == "hkdf" {
            let prk = sha256::hkdf_extract(support::unhex(f[3]), support::unhex(f[2]));
            check(name, prk, support::unhex(f[6]));
            var okm: u8[>..] = [];
            okm.resize(num(f[5]), 0);
            sha256::hkdf_expand(prk, support::unhex(f[4]), okm);
            check(name, okm, support::unhex(f[7]));
        } else if kind == "x25519" {
            let r = x25519::scalarmult(support::unhex(f[2]), support::unhex(f[3]));
            check(name, r, support::unhex(f[4]));
        } else if kind == "x25519iter" {
            let n = num(f[2]);
            if n > 1000 && !long { continue; }
            var k: u8[32] = [0; 32];
            k[0] = 9;
            var u = k;
            for i in n {
                let r = x25519::scalarmult(k, u);
                u = k;
                k = r;
            }
            check(name, k, support::unhex(f[3]));
        } else if kind == "aes" {
            check(name, aes_gcm::encrypt(support::unhex(f[2]), support::unhex(f[3])), support::unhex(f[4]));
        } else if kind == "aesgcm" {
            let key = support::unhex(f[2]); let nonce = support::unhex(f[3]); let aad = support::unhex(f[4]);
            let pt = support::unhex(f[5]); let ct = support::unhex(f[6]); let tg = support::unhex(f[7]);
            var out: u8[>..] = [];
            out.resize(pt.len, 0);
            let t = aes_gcm::seal(key, nonce, aad, pt, out);
            check(name, out, ct);
            check(name, t, tg);
            var back: u8[>..] = [];
            back.resize(ct.len, 0);
            if aes_gcm::open(key, nonce, aad, ct, tg, back) { check(name, back, pt); } else { failed++; print("FAIL open ", name); }
            var bad = copy(tg);
            bad[0] ^= 1;
            if aes_gcm::open(key, nonce, aad, ct, bad, back) { failed++; print("FAIL forged tag accepted ", name); } else { passed++; }
        } else if kind == "sha512" {
            check(name, sha512::hash512(support::unhex(f[2])), support::unhex(f[3]));
        } else if kind == "sha384" {
            check(name, sha512::hash384(support::unhex(f[2]))[0..48], support::unhex(f[3]));
        } else if kind == "sha256" {
            check(name, sha256::hash(support::unhex(f[2])), support::unhex(f[3]));
        } else if kind == "sha256rep" {
            // one million 'a', fed in uneven pieces to exercise buffering
            var s = sha256::init();
            var piece: u8[>..] = [];
            piece.resize(997, support::unhex(f[2])[0]);
            var left = num(f[3]);
            while left > 0 {
                let n = min(left, piece.len);
                sha256::update(s, piece[0..n]);
                left -= n;
            }
            check(name, sha256::finish(s), support::unhex(f[4]));
        }
    }
    print("passed ", passed, " failed ", failed);
    if failed > 0 { exit(1); }
}
