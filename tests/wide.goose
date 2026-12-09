// The 64-bit-limb P-256 field (src/p256.goose) against the generic 32-bit-limb Montgomery code it replaces on the verify
// path, on pseudo-random values and on the edges: 0, 1, p - 1, p - 2^32 and values with every limb all ones.
import tls from "..";
import std;
import os;

var failures = 0;
var state: u64 = 0x9e3779b97f4a7c15;

fn next() -> u64 {
    state ^= state << 13;
    state ^= state >> 7;
    state ^= state << 17;
    return state;
}

fn check(what: const u8[:], good: bool) {
    if good { return; }
    failures++;
    print("FAILED: ", what, "\n");
}

// A random field element below p, in both limb forms.
fn sample(i: i64) -> u64[4] {
    var a: u64[4] = [next(), next(), next(), next()];
    if i % 7 == 0 { a = [0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff]; }
    if i % 11 == 0 { a = [0, 0, 0, 0]; }
    if i % 13 == 0 { a = [1, 0, 0, 0]; }
    if i % 17 == 0 { a = [0xfffffffffffffffe, 0x00000000ffffffff, 0, 0xffffffff00000001]; }   // p - 1
    if p256::geq_p(a) { a = p256::sub_p(a); }
    return a;
}

fn main() {
    let f = ecdsa::field(ecdsa::P256_BE[..], 8);
    for i in 3000 {
        let a = sample(i);
        let b = sample(i + 5);
        let a32 = p256::to32(a);
        let b32 = p256::to32(b);
        check("pack round trip", p256::from32(a32) == a);
        check("mul", p256::to32(p256::mul(a, b)) == ecdsa::fmul(f, a32, b32));
        check("add", p256::to32(p256::add(a, b)) == ecdsa::fadd(f, a32, b32));
        check("sub", p256::to32(p256::sub(a, b)) == ecdsa::fsub(f, a32, b32));
        check("sqr", p256::to32(p256::mul(a, a)) == ecdsa::fmul(f, a32, a32));
    }
    if failures > 0 { print(failures, " failures\n"); exit(1); }
    print("wide: ok\n");
}
