// The P-256 field and group on four 64-bit limbs, for ECDSA verification. A product comes from `mul_wide` and the
// carries from `add_carry` and `sub_borrow`, so a field multiplication is 16 widening multiplies instead of the 64 of
// the 32-bit-limb Montgomery code in mont.goose, which stays for P-384 and the group order. Public data only: nothing
// here is constant time, and nothing in it ever sees a secret.
namespace p256;
import std;

type F = u64[4];

struct Point { x: F, y: F, z: F }

// p = 2^256 - 2^224 + 2^192 + 2^96 - 1, little-endian limbs. -p^-1 mod 2^64 is 1, so the Montgomery factor of each
// reduction step is just the low limb.
let P: F = [0xffffffffffffffff, 0x00000000ffffffff, 0x0000000000000000, 0xffffffff00000001];

// Packs eight 32-bit limbs (held in u64) into four 64-bit limbs.
fn from32(a: u64[12]) -> F {
    return [a[0] | (a[1] << 32), a[2] | (a[3] << 32), a[4] | (a[5] << 32), a[6] | (a[7] << 32)];
}

// Unpacks four 64-bit limbs into the 32-bit-limb array of the generic code (high limbs zero).
fn to32(a: F) -> u64[12] {
    var out: u64[12] = [0; 12];
    for i in 4 {
        out[2 * i] = a[i] & 0xffffffff;
        out[2 * i + 1] = a[i] >> 32;
    }
    return out;
}

fn is_zero(a: F) -> bool { return (a[0] | a[1] | a[2] | a[3]) == 0; }

// a >= p?
fn geq_p(a: F) -> bool {
    var i = 3;
    while i >= 0 {
        if a[i] != P[i] { return a[i] > P[i]; }
        i--;
    }
    return true;
}

fn sub_p(a: F) -> F {
    var out: F   = [0; 4];
    var b:   u64 = 0;
    for i in 4 {
        let d, nb = sub_borrow(a[i], P[i], b);
        out[i] = d;
        b = nb;
    }
    return out;
}

fn add(a: F, b: F) -> F {
    var out: F   = [0; 4];
    var c:   u64 = 0;
    for i in 4 {
        let s, nc = add_carry(a[i], b[i], c);
        out[i] = s;
        c = nc;
    }
    if c != 0 || geq_p(out) { return sub_p(out); }
    return out;
}

fn sub(a: F, b: F) -> F {
    var out: F   = [0; 4];
    var bw:  u64 = 0;
    for i in 4 {
        let d, nb = sub_borrow(a[i], b[i], bw);
        out[i] = d;
        bw = nb;
    }
    if bw != 0 {
        var c: u64 = 0;
        for i in 4 {
            let s, nc = add_carry(out[i], P[i], c);
            out[i] = s;
            c = nc;
        }
    }
    return out;
}

// t[0..5] += x * y (the carry out of limb 4 goes to limb 5), as one row of the multiply or of the reduction.
inline fn row(t: u64[6]&, x: F, y: u64) {
    var carry: u64 = 0;
    for j in 4 {
        let hi, lo = mul_wide(x[j], y);
        let s, c1 = add_carry(t[j], lo, 0);
        let s2, c2 = add_carry(s, carry, 0);
        t[j] = s2;
        carry = hi + c1 + c2;
    }
    let s, c = add_carry(t[4], carry, 0);
    t[4] = s;
    t[5] += c;
}

// One Montgomery reduction step by the special form of p: with m the low word of t (-p^-1 is 1 mod 2^64), (t + m p) / 2^64
// is t / 2^64 + m * (2^192 - 2^160 + 2^128 + 2^32), a few shifts and carries and no multiplication. t holds six words
// and comes back shifted down by one.
inline fn reduce_step(t: u64[6]&) {
    let m = t[0];
    let lo = m << 32;
    let hi = m >> 32;
    // u = t >> 64, plus m * 2^32 + m * 2^128 + m * 2^192 (limbs: lo, hi, m, m), minus m * 2^160 (limbs 2 and 3: lo, hi).
    let a0, c0 = add_carry(t[1], lo, 0);
    let a1, c1 = add_carry(t[2], hi, c0);
    let a2, c2 = add_carry(t[3], m, c1);
    let a3, c3 = add_carry(t[4], m, c2);
    let a4, c4 = add_carry(t[5], 0, c3);
    let b2, d2 = sub_borrow(a2, lo, 0);
    let b3, d3 = sub_borrow(a3, hi, d2);
    let b4, d4 = sub_borrow(a4, 0, d3);
    t[0] = a0; t[1] = a1; t[2] = b2; t[3] = b3; t[4] = b4;
    t[5] = c4 - d4;
}

// a * b / 2^256 mod p (Montgomery multiplication, word by word).
fn mul(a: F, b: F) -> F {
    var t: u64[6] = [0; 6];
    for i in 4 {
        row(t, a, b[i]);
        reduce_step(t);
    }
    let r: F = [t[0], t[1], t[2], t[3]];
    if t[4] != 0 || geq_p(r) { return sub_p(r); }
    return r;
}

fn double(p: Point) -> Point {
    if is_zero(p.z) { return Point { x: p.x, y: p.y, z: p.z }; }
    let delta = mul(p.z, p.z);
    let gamma = mul(p.y, p.y);
    let beta = mul(p.x, gamma);
    let t = mul(sub(p.x, delta), add(p.x, delta));
    let alpha = add(add(t, t), t);
    let beta2 = add(beta, beta);
    let beta4 = add(beta2, beta2);
    let x3 = sub(mul(alpha, alpha), add(beta4, beta4));
    let yz = add(p.y, p.z);
    let z3 = sub(sub(mul(yz, yz), gamma), delta);
    let g2 = mul(gamma, gamma);
    let g4 = add(add(g2, g2), add(g2, g2));
    let g8 = add(g4, g4);
    let y3 = sub(mul(alpha, sub(beta4, x3)), g8);
    return Point { x: x3, y: y3, z: z3 };
}

fn infinity(one: F) -> Point { return Point { x: one, y: one, z: [0; 4] }; }

fn add_points(one: F, p: Point, q: Point) -> Point {
    if is_zero(p.z) { return Point { x: q.x, y: q.y, z: q.z }; }
    if is_zero(q.z) { return Point { x: p.x, y: p.y, z: p.z }; }
    let z1z1 = mul(p.z, p.z);
    let z2z2 = mul(q.z, q.z);
    let u1 = mul(p.x, z2z2);
    let u2 = mul(q.x, z1z1);
    let s1 = mul(mul(p.y, q.z), z2z2);
    let s2 = mul(mul(q.y, p.z), z1z1);
    let h = sub(u2, u1);
    let r0 = sub(s2, s1);
    if is_zero(h) {
        if is_zero(r0) { return double(p); }
        return infinity(one);
    }
    let r = add(r0, r0);
    let h2 = add(h, h);
    let i = mul(h2, h2);
    let j = mul(h, i);
    let v = mul(u1, i);
    let x3 = sub(sub(mul(r, r), j), add(v, v));
    let s1j = mul(s1, j);
    let y3 = sub(mul(r, sub(v, x3)), add(s1j, s1j));
    let zz = add(p.z, q.z);
    let z3 = mul(sub(sub(mul(zz, zz), z1z1), z2z2), h);
    return Point { x: x3, y: y3, z: z3 };
}

fn negate(p: Point) -> Point { return Point { x: p.x, y: sub([0; 4], p.y), z: p.z }; }

// The odd multiples 1P, 3P, ..., 15P.
fn odd_multiples(one: F, p: Point) -> Point[8] {
    let p2 = double(p);
    var table: Point[8] = [Point { x: p.x, y: p.y, z: p.z }; 8];
    for i in 1..8 { table[i] = add_points(one, table[i - 1], p2); }
    return table;
}

// u1*G + u2*Q from the width-5 signed digits of both scalars (see ecdsa::wnaf5); `one` is 1 in Montgomery form.
fn double_mul(one: F, d1: const i64[400]&, g: Point, d2: const i64[400]&, q: Point) -> Point {
    let tg = odd_multiples(one, g);
    let tq = odd_multiples(one, q);
    var top: i64 = 399;
    while top >= 0 && d1[top] == 0 && d2[top] == 0 { top--; }
    var acc = infinity(one);
    var i = top;
    while i >= 0 {
        acc = double(acc);
        let a = d1[i];
        if a > 0 { acc = add_points(one, acc, tg[((a - 1) / 2) as! i64]); }
        else if a < 0 { acc = add_points(one, acc, negate(tg[((-a - 1) / 2) as! i64])); }
        let b = d2[i];
        if b > 0 { acc = add_points(one, acc, tq[((b - 1) / 2) as! i64]); }
        else if b < 0 { acc = add_points(one, acc, negate(tq[((-b - 1) / 2) as! i64])); }
        i--;
    }
    return acc;
}
