// Cross-check of the 2^51-limb X25519 against the old ten-limb one (tests/x25519_ref.goose) on pseudo-random scalars and
// points, including non-canonical u-coordinates (values at or above p, high bit set) and the low-order points.
import tls from "..";
import x25519_ref;
import std;
import os;

var rng: u64 = 0x2545f4914f6cdd1d;
fn next() -> u64 {
    rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
    return rng;
}

fn bytes32() -> u8[32] {
    var v: u8[32] = [0; 32];
    for i in 32 { v[i] = (next() >> 24) as! u8; }
    return v;
}

fn main() {
    var failures = 0;
    var cases = 0;
    for i in 400 {
        let k = bytes32();
        var u = bytes32();
        if i % 5 == 0 { for j in 32 { u[j] = 0xff; } }                 // 2^256 - 1: above p, bit 255 set
        if i % 5 == 1 { for j in 32 { u[j] = 0xff; } u[0] = 0xed; u[31] = 0x7f; }   // p itself
        if i % 5 == 2 { for j in 32 { u[j] = 0; } u[0] = (i % 3) as! u8; }          // 0, 1, 2: low order
        cases++;
        if x25519::scalarmult(k, u) != x25519_ref::scalarmult(k, u) {
            failures++;
            print("MISMATCH case ", i, "\n");
        }
        cases++;
        if x25519::base(k) != x25519_ref::base(k) { failures++; print("MISMATCH base ", i, "\n"); }
    }
    if failures > 0 { print(failures, " failures\n"); exit(1); }
    print("x25519 cross-check: ", cases, " cases ok\n");
}
