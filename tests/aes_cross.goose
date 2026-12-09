// Cross-check of the bitsliced AES-128-GCM against the slow reference (tests/aes_ref.goose) on pseudo-random keys,
// nonces, associated data and message lengths, including every length around the four-block batch (64 bytes).
import tls from "..";
import aes_ref;
import std;
import os;

var rng: u64 = 0x9e3779b97f4a7c15;
fn next() -> u64 {
    rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
    return rng;
}

fn bytes(n: i64) -> u8[>..] {
    var v: u8[>..] = [];
    for i in n { v.push((next() >> 24) as! u8); }
    return v;
}

fn main() {
    var failures = 0;
    var cases = 0;
    var lens: i64[>..] = [];
    for n in 0..140 { lens.push(n); }
    for n in [191, 192, 193, 255, 256, 257, 1000, 1500] { lens.push(n); }
    for n in lens {
        let key = bytes(16);
        let nonce = bytes(12);
        let aad = bytes((next() % 40) as! i64);
        let pt = bytes(n);
        var ct: u8[>..] = [];
        ct.resize(n, 0);
        var want: u8[>..] = [];
        want.resize(n, 0);
        let tag = aes_gcm::seal(key, nonce, aad, pt, ct);
        let want_tag = aes_ref::seal(key, nonce, aad, pt, want);
        cases++;
        if ct != want || tag[..] != want_tag[..] { failures++; print("MISMATCH seal, length ", n, "\n"); }
        var back: u8[>..] = [];
        back.resize(n, 0);
        if !aes_gcm::open(key, nonce, aad, ct, tag, back) || back != pt { failures++; print("open failed, length ", n, "\n"); }
        var bad = tag;
        bad[(next() % 16) as! i64] ^= (1 << (next() % 8)) as! u8;
        if aes_gcm::open(key, nonce, aad, ct, bad, back) { failures++; print("forged tag accepted, length ", n, "\n"); }
    }
    // Single blocks on random keys.
    for k in 40 {
        let key = bytes(16);
        let blk = bytes(16);
        cases++;
        if aes_gcm::encrypt(key, blk)[..] != aes_ref::encrypt(key, blk)[..] { failures++; print("MISMATCH block\n"); }
    }
    print(if failures == 0 { "aes cross-check: ok" } else { "aes cross-check: FAILED" }, " (", cases, " cases)\n");
    if failures > 0 { exit(1); }
}
