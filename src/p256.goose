// ECDSA P-256 signature verification (FIPS 186-5) over public data, with fixed 8-limb Montgomery arithmetic for the
// field and the group order, Jacobian coordinates and Shamir's trick. Not constant time: it handles no secrets.
namespace p256;
import std;
import .der;
import .mont;
import .sha256;
import .sha512;

type Fp = u64[8];

let P_BE:  u8[32] = [0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
let N_BE:  u8[32] = [0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51];
let B_BE:  u8[32] = [0x5a, 0xc6, 0x35, 0xd8, 0xaa, 0x3a, 0x93, 0xe7, 0xb3, 0xeb, 0xbd, 0x55, 0x76, 0x98, 0x86, 0xbc, 0x65, 0x1d, 0x06, 0xb0, 0xcc, 0x53, 0xb0, 0xf6, 0x3b, 0xce, 0x3c, 0x3e, 0x27, 0xd2, 0x60, 0x4b];
let GX_BE: u8[32] = [0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96];
let GY_BE: u8[32] = [0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5];

struct Point { x: Fp, y: Fp, z: Fp }

// A field or order context with the Montgomery constants for its modulus.
struct Field { c: mont::Ctx, one: Fp }

fn load(b: const u8[:]) -> Fp {
    let x = mont::from_be(b, 8);
    var out: Fp = [0; 8];
    for i in 8 { out[i] = x[i]; }
    return out;
}

fn to_be(x: Fp) -> u8[32] {
    var out: u8[32] = [0; 32];
    for i in 32 { out[i] = (x[7 - (i >> 2)] >> (8 * (3 - (i & 3)))) as! u8; }
    return out;
}

fn fmul(f: const Field&, a: Fp, b: Fp) -> Fp {
    var out: Fp      = [0; 8];
    var t:   u64[10] = [0; 10];
    mont::mul(f.c, out, a, b, t);
    return out;
}

fn field(modulus: const u8[:]) -> Field {
    let m = load(modulus);
    let c = mont::init(m);
    var f = Field { c: c, one: [0; 8] };
    var one: Fp = [0; 8];
    one[0] = 1;
    f.one = to_mont(f, one);
    return f;
}

fn to_mont(f: const Field&, a: Fp) -> Fp {
    var rr: Fp = [0; 8];
    for i in 8 { rr[i] = f.c.rr[i]; }
    return fmul(f, a, rr);
}

fn from_mont(f: const Field&, a: Fp) -> Fp {
    var one: Fp = [0; 8];
    one[0] = 1;
    return fmul(f, a, one);
}

fn is_zero(a: Fp) -> bool {
    var v: u64 = 0;
    for i in 8 { v |= a[i]; }
    return v == 0;
}

fn fadd(f: const Field&, a: Fp, b: Fp) -> Fp {
    var out:   Fp  = [0; 8];
    var carry: u64 = 0;
    for i in 8 {
        let v = a[i] + b[i] + carry;
        out[i] = v & 0xffffffff;
        carry = v >> 32;
    }
    if carry != 0 || mont::geq(out[..], f.c.n[0..8]) { mont::sub_in(out[..], f.c.n[0..8]); }
    return out;
}

fn fsub(f: const Field&, a: Fp, b: Fp) -> Fp {
    var out:    Fp  = [0; 8];
    var borrow: u64 = 0;
    for i in 8 {
        let d = a[i] - b[i] - borrow;
        borrow = (d >> 32) & 1;
        out[i] = d & 0xffffffff;
    }
    if borrow != 0 {
        var carry: u64 = 0;
        for i in 8 {
            let v = out[i] + f.c.n[i] + carry;
            out[i] = v & 0xffffffff;
            carry = v >> 32;
        }
    }
    return out;
}

// a^(m-2) in Montgomery form (the inverse for a prime modulus m), from the bits of m - 2.
fn finv(f: const Field&, a: Fp, modulus: const u8[:]) -> Fp {
    var e: u8[32] = [0; 32];
    for i in 32 { e[i] = modulus[i]; }
    // subtract 2 from the big-endian number (the low byte is 0x51 or 0xff, so no borrow past it)
    e[31] -= 2;
    var r = f.one;
    for i in 256 {
        r = fmul(f, r, r);
        if ((e[i >> 3] >> (7 - (i & 7))) & 1) == 1 { r = fmul(f, r, a); }
    }
    return r;
}

fn infinity(f: const Field&) -> Point { return Point { x: f.one, y: f.one, z: [0; 8] }; }

fn double(f: const Field&, p: Point) -> Point {
    if is_zero(p.z) { return p; }
    let delta = fmul(f, p.z, p.z);
    let gamma = fmul(f, p.y, p.y);
    let beta = fmul(f, p.x, gamma);
    let t = fmul(f, fsub(f, p.x, delta), fadd(f, p.x, delta));
    let alpha = fadd(f, fadd(f, t, t), t);
    let beta4 = fadd(f, fadd(f, beta, beta), fadd(f, beta, beta));
    let x3 = fsub(f, fmul(f, alpha, alpha), fadd(f, beta4, beta4));
    let yz = fadd(f, p.y, p.z);
    let z3 = fsub(f, fsub(f, fmul(f, yz, yz), gamma), delta);
    let g2 = fmul(f, gamma, gamma);
    let g8 = fadd(f, fadd(f, fadd(f, g2, g2), fadd(f, g2, g2)), fadd(f, fadd(f, g2, g2), fadd(f, g2, g2)));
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

fn bit_of(k: Fp, i: i64) -> bool { return ((k[i >> 5] >> (i & 31)) & 1) == 1; }

// u1*G + u2*Q by Shamir's trick.
fn double_mul(f: const Field&, u1: Fp, g: Point, u2: Fp, q: Point) -> Point {
    let gq = add(f, g, q);
    var acc = infinity(f);
    var i: i64 = 255;
    while i >= 0 {
        acc = double(f, acc);
        let a = bit_of(u1, i);
        let b = bit_of(u2, i);
        if a && b { acc = add(f, acc, gq); } else if a { acc = add(f, acc, g); } else if b { acc = add(f, acc, q); }
        i--;
    }
    return acc;
}

fn less_than(a: Fp, modulus: Fp) -> bool { return !mont::geq(a[..], modulus[..]); }

/// Verifies an ECDSA P-256 signature (DER-encoded) over `digest` (the message hash, 32 bytes for SHA-256, or the
/// leftmost 32 bytes of a longer hash) with an uncompressed public key point (65 bytes, 0x04 || X || Y).
fn verify(point: const u8[:], digest: const u8[:], sig_der: const u8[:]) -> bool {
    if point.len != 65 || point[0] != 4 || digest.len < 32 { return false; }
    var sr = der::reader(sig_der);
    let seq = der::expect(sr, der::SEQUENCE);
    if !sr.ok || !der::empty(sr) { return false; }
    var ir = der::reader(seq.content);
    let r_tlv = der::expect(ir, der::INTEGER);
    let s_tlv = der::expect(ir, der::INTEGER);
    if !ir.ok || !der::empty(ir) { return false; }
    let r_bytes = der::unsigned_integer(r_tlv, ir);
    let s_bytes = der::unsigned_integer(s_tlv, ir);
    if !ir.ok || r_bytes.len > 32 || s_bytes.len > 32 { return false; }
    var rb: u8[32] = [0; 32];
    var sb: u8[32] = [0; 32];
    for i in r_bytes.len { rb[32 - r_bytes.len + i] = r_bytes[i]; }
    for i in s_bytes.len { sb[32 - s_bytes.len + i] = s_bytes[i]; }
    let r = load(rb);
    let s = load(sb);
    let n = load(N_BE);
    let p = load(P_BE);
    if is_zero(r) || is_zero(s) || !less_than(r, n) || !less_than(s, n) { return false; }

    let fp = field(P_BE);
    let fn_ = field(N_BE);
    let qx = load(point[1..33]);
    let qy = load(point[33..65]);
    if !less_than(qx, p) || !less_than(qy, p) { return false; }
    // y^2 = x^3 - 3x + b
    let xm = to_mont(fp, qx);
    let ym = to_mont(fp, qy);
    let b = to_mont(fp, load(B_BE));
    let x3 = fmul(fp, fmul(fp, xm, xm), xm);
    let threex = fadd(fp, fadd(fp, xm, xm), xm);
    let rhs = fadd(fp, fsub(fp, x3, threex), b);
    if fmul(fp, ym, ym) != rhs { return false; }
    let q = Point { x: xm, y: ym, z: fp.one };
    let g = Point { x: to_mont(fp, load(GX_BE)), y: to_mont(fp, load(GY_BE)), z: fp.one };

    // e = leftmost 256 bits of the digest, reduced mod n (it is below 2n).
    var e = load(digest[0..32]);
    if !less_than(e, n) { mont::sub_in(e[..], n[..]); }
    let w = finv(fn_, to_mont(fn_, s), N_BE);
    let u1 = from_mont(fn_, fmul(fn_, to_mont(fn_, e), w));
    let u2 = from_mont(fn_, fmul(fn_, to_mont(fn_, r), w));
    let res = double_mul(fp, u1, g, u2, q);
    if is_zero(res.z) { return false; }
    let zinv = finv(fp, res.z, P_BE);
    let zinv2 = fmul(fp, zinv, zinv);
    var x = from_mont(fp, fmul(fp, res.x, zinv2));
    if !less_than(x, n) { mont::sub_in(x[..], n[..]); }
    return x == r;
}
