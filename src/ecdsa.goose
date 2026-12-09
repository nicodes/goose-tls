// ECDSA signature verification (FIPS 186-5) for P-256 and P-384 over public data, with fixed-size Montgomery
// arithmetic for the field and the group order (up to 12 limbs of 32 bits), Jacobian coordinates and Shamir's trick.
// Not constant time: it handles no secrets.
namespace ecdsa;
import std;
import .der;
import .mont;
import .p256;

type Fp = u64[12];

let P256_BE:  u8[48] = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
let N256_BE:  u8[48] = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51];
let B256_BE:  u8[48] = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x5a, 0xc6, 0x35, 0xd8, 0xaa, 0x3a, 0x93, 0xe7, 0xb3, 0xeb, 0xbd, 0x55, 0x76, 0x98, 0x86, 0xbc, 0x65, 0x1d, 0x06, 0xb0, 0xcc, 0x53, 0xb0, 0xf6, 0x3b, 0xce, 0x3c, 0x3e, 0x27, 0xd2, 0x60, 0x4b];
let GX256_BE: u8[48] = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96];
let GY256_BE: u8[48] = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5];
let P384_BE:  u8[48] = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff];
let N384_BE:  u8[48] = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf, 0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73];
let B384_BE:  u8[48] = [0xb3, 0x31, 0x2f, 0xa7, 0xe2, 0x3e, 0xe7, 0xe4, 0x98, 0x8e, 0x05, 0x6b, 0xe3, 0xf8, 0x2d, 0x19, 0x18, 0x1d, 0x9c, 0x6e, 0xfe, 0x81, 0x41, 0x12, 0x03, 0x14, 0x08, 0x8f, 0x50, 0x13, 0x87, 0x5a, 0xc6, 0x56, 0x39, 0x8d, 0x8a, 0x2e, 0xd1, 0x9d, 0x2a, 0x85, 0xc8, 0xed, 0xd3, 0xec, 0x2a, 0xef];
let GX384_BE: u8[48] = [0xaa, 0x87, 0xca, 0x22, 0xbe, 0x8b, 0x05, 0x37, 0x8e, 0xb1, 0xc7, 0x1e, 0xf3, 0x20, 0xad, 0x74, 0x6e, 0x1d, 0x3b, 0x62, 0x8b, 0xa7, 0x9b, 0x98, 0x59, 0xf7, 0x41, 0xe0, 0x82, 0x54, 0x2a, 0x38, 0x55, 0x02, 0xf2, 0x5d, 0xbf, 0x55, 0x29, 0x6c, 0x3a, 0x54, 0x5e, 0x38, 0x72, 0x76, 0x0a, 0xb7];
let GY384_BE: u8[48] = [0x36, 0x17, 0xde, 0x4a, 0x96, 0x26, 0x2c, 0x6f, 0x5d, 0x9e, 0x98, 0xbf, 0x92, 0x92, 0xdc, 0x29, 0xf8, 0xf4, 0x1d, 0xbd, 0x28, 0x9a, 0x14, 0x7c, 0xe9, 0xda, 0x31, 0x13, 0xb5, 0xf0, 0xb8, 0xc0, 0x0a, 0x60, 0xb1, 0xce, 0x1d, 0x7e, 0x81, 0x9d, 0x7a, 0x43, 0x1d, 0x7c, 0x90, 0xea, 0x0e, 0x5f];

struct Point { x: Fp, y: Fp, z: Fp }

// A field or order context with the Montgomery constants for its modulus; nl is the limb count (8 or 12).
struct Field { c: mont::Ctx, one: Fp, nl: i64, is_p256: bool }

// The big-endian bytes of a 256-bit or 384-bit constant stored in a 48-byte array, as nl limbs.
fn load(b: const u8[:], nl: i64) -> Fp {
    let x = mont::from_be(b[48 - 4 * nl..48], nl);
    var out: Fp = [0; 12];
    for i in nl { out[i] = x[i]; }
    return out;
}

fn fmul(f: const Field&, a: Fp, b: Fp) -> Fp {
    var out: Fp = [0; 12];
    if f.nl == 8 && f.is_p256 {
        mont::mul8_p256(out, a, b);
    } else if f.nl == 8 {
        mont::mul8(f.c, out, a, b);
    } else {
        var t: u64[14] = [0; 14];
        mont::mul(f.c, out, a, b, t);
    }
    return out;
}

fn to_mont(f: const Field&, a: Fp) -> Fp {
    var rr: Fp = [0; 12];
    for i in f.nl { rr[i] = f.c.rr[i]; }
    return fmul(f, a, rr);
}

fn from_mont(f: const Field&, a: Fp) -> Fp {
    var one: Fp = [0; 12];
    one[0] = 1;
    return fmul(f, a, one);
}

fn field(modulus: const u8[:], nl: i64) -> Field {
    let m = load(modulus, nl);
    let c = mont::init(m[0..nl]);
    var f = Field { c: c, one: [0; 12], nl: nl, is_p256: modulus == P256_BE[..] };
    var one: Fp = [0; 12];
    one[0] = 1;
    f.one = to_mont(f, one);
    return f;
}

fn is_zero(a: Fp) -> bool {
    var v: u64 = 0;
    for i in 12 { v |= a[i]; }
    return v == 0;
}

fn ge(a: Fp, b: Fp, nl: i64) -> bool { return mont::geq(a[0..nl], b[0..nl]); }

fn fadd(f: const Field&, a: Fp, b: Fp) -> Fp {
    var out:   Fp  = [0; 12];
    var carry: u64 = 0;
    for i in f.nl {
        let v = a[i] + b[i] + carry;
        out[i] = v & 0xffffffff;
        carry = v >> 32;
    }
    if carry != 0 || mont::geq(out[0..f.nl], f.c.n[0..f.nl]) { mont::sub_in(out[0..f.nl], f.c.n[0..f.nl]); }
    return out;
}

fn fsub(f: const Field&, a: Fp, b: Fp) -> Fp {
    var out:    Fp  = [0; 12];
    var borrow: u64 = 0;
    for i in f.nl {
        let d = a[i] - b[i] - borrow;
        borrow = (d >> 32) & 1;
        out[i] = d & 0xffffffff;
    }
    if borrow != 0 {
        var carry: u64 = 0;
        for i in f.nl {
            let v = out[i] + f.c.n[i] + carry;
            out[i] = v & 0xffffffff;
            carry = v >> 32;
        }
    }
    return out;
}

// a^(m-2) in Montgomery form (the inverse for a prime modulus m), from the bits of m - 2.
fn finv(f: const Field&, a: Fp, modulus: const u8[:]) -> Fp {
    var e: u8[48] = [0; 48];
    for i in 48 { e[i] = modulus[i]; }
    e[47] -= 2;     // the low byte of both primes and both orders is at least 2, so there is no borrow
    var r = f.one;
    for i in 8 * (4 * f.nl) {
        r = fmul(f, r, r);
        let at = 48 - 4 * f.nl + (i >> 3);
        if ((e[at] >> (7 - (i & 7))) & 1) == 1 { r = fmul(f, r, a); }
    }
    return r;
}

fn infinity(f: const Field&) -> Point { return Point { x: f.one, y: f.one, z: [0; 12] }; }

fn double(f: const Field&, p: Point) -> Point {
    if is_zero(p.z) { return p; }
    let delta = fmul(f, p.z, p.z);
    let gamma = fmul(f, p.y, p.y);
    let beta = fmul(f, p.x, gamma);
    let t = fmul(f, fsub(f, p.x, delta), fadd(f, p.x, delta));
    let alpha = fadd(f, fadd(f, t, t), t);
    let beta2 = fadd(f, beta, beta);
    let beta4 = fadd(f, beta2, beta2);
    let x3 = fsub(f, fmul(f, alpha, alpha), fadd(f, beta4, beta4));
    let yz = fadd(f, p.y, p.z);
    let z3 = fsub(f, fsub(f, fmul(f, yz, yz), gamma), delta);
    let g2 = fmul(f, gamma, gamma);
    let g4 = fadd(f, fadd(f, g2, g2), fadd(f, g2, g2));
    let g8 = fadd(f, g4, g4);
    let y3 = fsub(f, fmul(f, alpha, fsub(f, beta4, x3)), g8);
    return Point { x: x3, y: y3, z: z3 };
}

fn add(f: const Field&, p: Point, q: Point) -> Point {
    if is_zero(p.z) { return q; }
    if is_zero(q.z) { return p; }
    let z1z1 = fmul(f, p.z, p.z);
    let z2z2 = fmul(f, q.z, q.z);
    let u1 = fmul(f, p.x, z2z2);
    let u2 = fmul(f, q.x, z1z1);
    let s1 = fmul(f, fmul(f, p.y, q.z), z2z2);
    let s2 = fmul(f, fmul(f, q.y, p.z), z1z1);
    let h = fsub(f, u2, u1);
    let r0 = fsub(f, s2, s1);
    if is_zero(h) {
        if is_zero(r0) { return double(f, p); }
        return infinity(f);
    }
    let r = fadd(f, r0, r0);
    let h2 = fadd(f, h, h);
    let i = fmul(f, h2, h2);
    let j = fmul(f, h, i);
    let v = fmul(f, u1, i);
    let x3 = fsub(f, fsub(f, fmul(f, r, r), j), fadd(f, v, v));
    let s1j = fmul(f, s1, j);
    let y3 = fsub(f, fmul(f, r, fsub(f, v, x3)), fadd(f, s1j, s1j));
    let zz = fadd(f, p.z, q.z);
    let z3 = fmul(f, fsub(f, fsub(f, fmul(f, zz, zz), z1z1), z2z2), h);
    return Point { x: x3, y: y3, z: z3 };
}

// Width-5 signed digits of a scalar of nl 32-bit limbs: every digit is zero or odd with |d| <= 15. Public values only.
fn wnaf5(k: Fp, nl: i64, out: i64[400]&) {
    var n: u64[13] = [0; 13];
    for i in nl { n[i] = k[i]; }
    for pos in 400 {
        out[pos] = 0;
        if (n[0] & 1) == 1 {
            var d = (n[0] & 31) as i64;
            if d >= 16 { d -= 32; }
            out[pos] = d;
            if d > 0 {
                n[0] -= d as u64;
            } else {
                n[0] += (-d) as u64;
                var j = 0;
                while j < nl && (n[j] >> 32) != 0 {
                    n[j] &= 0xffffffff;
                    n[j + 1] += 1;
                    j++;
                }
            }
        }
        for j in 12 { n[j] = (n[j] >> 1) | ((n[j + 1] & 1) << 31); }
        n[12] >>= 1;
    }
}

fn negate(f: const Field&, p: Point) -> Point {
    return Point { x: p.x, y: fsub(f, [0; 12], p.y), z: p.z };
}

// The odd multiples 1P, 3P, ..., 15P.
fn odd_multiples(f: const Field&, p: Point) -> Point[8] {
    let p2 = double(f, p);
    var table: Point[8] = [p; 8];
    for i in 1..8 { table[i] = add(f, table[i - 1], p2); }
    return table;
}

// u1*G + u2*Q with width-5 signed digits for both scalars.
fn double_mul(f: const Field&, bits: i64, u1: Fp, g: Point, u2: Fp, q: Point) -> Point {
    let nl = bits / 32;
    var d1: i64[400] = [0; 400];
    var d2: i64[400] = [0; 400];
    wnaf5(u1, nl, d1);
    wnaf5(u2, nl, d2);
    let tg = odd_multiples(f, g);
    let tq = odd_multiples(f, q);
    var top: i64 = 399;
    while top >= 0 && d1[top] == 0 && d2[top] == 0 { top--; }
    var acc = infinity(f);
    var i = top;
    while i >= 0 {
        acc = double(f, acc);
        let a = d1[i];
        if a > 0 { acc = add(f, acc, tg[((a - 1) / 2) as! i64]); }
        else if a < 0 { acc = add(f, acc, negate(f, tg[((-a - 1) / 2) as! i64])); }
        let b = d2[i];
        if b > 0 { acc = add(f, acc, tq[((b - 1) / 2) as! i64]); }
        else if b < 0 { acc = add(f, acc, negate(f, tq[((-b - 1) / 2) as! i64])); }
        i--;
    }
    return acc;
}

// x / 2 mod n for x < n (n odd), in nl 32-bit limbs.
fn half_mod(x: u64[13]&, n: Fp, nl: i64) {
    if (x[0] & 1) == 1 {
        var carry: u64 = 0;
        for i in nl {
            let v = x[i] + n[i] + carry;
            x[i] = v & 0xffffffff;
            carry = v >> 32;
        }
        x[nl] = carry;
    }
    for i in nl { x[i] = (x[i] >> 1) | ((x[i + 1] & 1) << 31); }
    x[nl] = 0;
}

fn big_ge(a: u64[13]&, b: u64[13]&, nl: i64) -> bool {
    var i = nl - 1;
    while i >= 0 {
        if a[i] != b[i] { return a[i] > b[i]; }
        i--;
    }
    return true;
}

fn big_sub(a: u64[13]&, b: u64[13]&, nl: i64) {
    var borrow: u64 = 0;
    for i in nl {
        let d = a[i] - b[i] - borrow;
        borrow = (d >> 32) & 1;
        a[i] = d & 0xffffffff;
    }
}

fn big_is_one(a: u64[13]&, nl: i64) -> bool {
    if a[0] != 1 { return false; }
    for i in 1..nl { if a[i] != 0 { return false; } }
    return true;
}

// a^-1 mod n by the binary extended Euclidean algorithm (HAC 14.61). Public values only (it branches on them), n an
// odd prime and 0 < a < n.
fn inv_mod(a: Fp, n: Fp, nl: i64) -> Fp {
    var u:  u64[13] = [0; 13];
    var v:  u64[13] = [0; 13];
    var x1: u64[13] = [0; 13];
    var x2: u64[13] = [0; 13];
    var nn: u64[13] = [0; 13];
    for i in nl { u[i] = a[i]; v[i] = n[i]; nn[i] = n[i]; }
    x1[0] = 1;
    while !big_is_one(u, nl) && !big_is_one(v, nl) {
        while (u[0] & 1) == 0 {
            for i in nl { u[i] = (u[i] >> 1) | ((u[i + 1] & 1) << 31); }
            half_mod(x1, n, nl);
        }
        while (v[0] & 1) == 0 {
            for i in nl { v[i] = (v[i] >> 1) | ((v[i + 1] & 1) << 31); }
            half_mod(x2, n, nl);
        }
        if big_ge(u, v, nl) {
            big_sub(u, v, nl);
            if big_ge(x1, x2, nl) { big_sub(x1, x2, nl); } else { big_sub(x1, x2, nl); var c: u64 = 0; for i in nl { let w = x1[i] + nn[i] + c; x1[i] = w & 0xffffffff; c = w >> 32; } }
        } else {
            big_sub(v, u, nl);
            if big_ge(x2, x1, nl) { big_sub(x2, x1, nl); } else { big_sub(x2, x1, nl); var c: u64 = 0; for i in nl { let w = x2[i] + nn[i] + c; x2[i] = w & 0xffffffff; c = w >> 32; } }
        }
    }
    var out: Fp = [0; 12];
    let r = if big_is_one(u, nl) { x1 } else { x2 };
    for i in nl { out[i] = r[i]; }
    return out;
}

/// Verifies an ECDSA signature (DER-encoded) on the curve P-256 (`bits` 256) or P-384 (`bits` 384) over `digest`, the
/// message hash (the leftmost bits are used when it is longer than the curve order), with an uncompressed public key
/// point (0x04 || X || Y).
fn verify(bits: i64, point: const u8[:], digest: const u8[:], sig_der: const u8[:]) -> bool {
    if bits != 256 && bits != 384 { return false; }
    let nb = bits / 8;
    let nl = nb / 4;
    if point.len != 1 + 2 * nb || point[0] != 4 || digest.len == 0 { return false; }
    let p_be = if bits == 256 { P256_BE[..] } else { P384_BE[..] };
    let n_be = if bits == 256 { N256_BE[..] } else { N384_BE[..] };
    let b_be = if bits == 256 { B256_BE[..] } else { B384_BE[..] };
    let gx_be = if bits == 256 { GX256_BE[..] } else { GX384_BE[..] };
    let gy_be = if bits == 256 { GY256_BE[..] } else { GY384_BE[..] };

    var sr = der::reader(sig_der);
    let seq = der::expect(sr, der::SEQUENCE);
    if !sr.ok || !der::empty(sr) { return false; }
    var ir = der::reader(seq.content);
    let r_tlv = der::expect(ir, der::INTEGER);
    let s_tlv = der::expect(ir, der::INTEGER);
    if !ir.ok || !der::empty(ir) { return false; }
    let r_bytes = der::unsigned_integer(r_tlv, ir);
    let s_bytes = der::unsigned_integer(s_tlv, ir);
    if !ir.ok || r_bytes.len > nb || s_bytes.len > nb { return false; }
    var rb: u8[48] = [0; 48];
    var sb: u8[48] = [0; 48];
    for i in r_bytes.len { rb[48 - r_bytes.len + i] = r_bytes[i]; }
    for i in s_bytes.len { sb[48 - s_bytes.len + i] = s_bytes[i]; }
    let r = load(rb, nl);
    let s = load(sb, nl);
    let n = load(n_be, nl);
    let p = load(p_be, nl);
    if is_zero(r) || is_zero(s) || ge(r, n, nl) || ge(s, n, nl) { return false; }

    let fp = field(p_be, nl);
    let fo = field(n_be, nl);
    var qxb: u8[48] = [0; 48];
    var qyb: u8[48] = [0; 48];
    for i in nb { qxb[48 - nb + i] = point[1 + i]; qyb[48 - nb + i] = point[1 + nb + i]; }
    let qx = load(qxb, nl);
    let qy = load(qyb, nl);
    if ge(qx, p, nl) || ge(qy, p, nl) { return false; }
    // y^2 = x^3 - 3x + b
    let xm = to_mont(fp, qx);
    let ym = to_mont(fp, qy);
    let b = to_mont(fp, load(b_be, nl));
    let x3 = fmul(fp, fmul(fp, xm, xm), xm);
    let threex = fadd(fp, fadd(fp, xm, xm), xm);
    let rhs = fadd(fp, fsub(fp, x3, threex), b);
    if fmul(fp, ym, ym) != rhs { return false; }
    let q = Point { x: xm, y: ym, z: fp.one };
    let g = Point { x: to_mont(fp, load(gx_be, nl)), y: to_mont(fp, load(gy_be, nl)), z: fp.one };

    // e = the leftmost bits of the digest (as an integer when shorter), reduced mod n (it is below 2n).
    var eb: u8[48] = [0; 48];
    let take = if digest.len < nb { digest.len } else { nb };
    for i in take { eb[48 - take + i] = digest[i]; }      // a short digest is the integer itself, right-aligned
    var e = load(eb, nl);
    if ge(e, n, nl) { mont::sub_in(e[0..nl], n[0..nl]); }
    let w = to_mont(fo, inv_mod(s, n, nl));
    let u1 = from_mont(fo, fmul(fo, to_mont(fo, e), w));
    let u2 = from_mont(fo, fmul(fo, to_mont(fo, r), w));
    var res = Point { x: [0; 12], y: [0; 12], z: [0; 12] };
    if bits == 256 {
        // Four 64-bit limbs with wide multiplies; the Montgomery factor (2^256) is the same, so the values carry over.
        var d1: i64[400] = [0; 400];
        var d2: i64[400] = [0; 400];
        wnaf5(u1, nl, d1);
        wnaf5(u2, nl, d2);
        let one = p256::from32(fp.one);
        let pg = p256::Point { x: p256::from32(g.x), y: p256::from32(g.y), z: one };
        let pq = p256::Point { x: p256::from32(q.x), y: p256::from32(q.y), z: one };
        let r4 = p256::double_mul(one, d1, pg, d2, pq);
        res = Point { x: p256::to32(r4.x), y: p256::to32(r4.y), z: p256::to32(r4.z) };
    } else {
        res = double_mul(fp, bits, u1, g, u2, q);
    }
    if is_zero(res.z) { return false; }
    // x(R) mod n == r, with x = X / Z^2: compare X against r * Z^2 (and against (r + n) * Z^2 while that is below p).
    let z2 = fmul(fp, res.z, res.z);
    if fmul(fp, to_mont(fp, r), z2) == res.x { return true; }
    var rn:    Fp  = [0; 12];
    var carry: u64 = 0;
    for i in nl {
        let v = r[i] + n[i] + carry;
        rn[i] = v & 0xffffffff;
        carry = v >> 32;
    }
    if carry == 0 && !ge(rn, p, nl) { return fmul(fp, to_mont(fp, rn), z2) == res.x; }
    return false;
}
