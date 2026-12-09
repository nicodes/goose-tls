// Ed25519 signature verification (RFC 8032) on the X25519 field code, with extended twisted-Edwards coordinates.
// It handles only public data (public keys, messages and signatures), so it is not constant time.
namespace ed25519;
import std;
import .x25519;
import .sha512;

type Fe = x25519::Fe;

struct Point { x: Fe, y: Fe, z: Fe, t: Fe }

// The group order L = 2^252 + 27742317777372353535851937790883648493, little-endian bytes.
let L_LE: u8[32] = [0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
                    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10];
// The base point's compressed encoding: y = 4/5, even x.
let B_ENC: u8[32] = [0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
                     0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66];

fn norm(f: Fe) -> Fe { return x25519::carry(f[0], f[1], f[2], f[3], f[4], f[5], f[6], f[7], f[8], f[9]); }
fn fadd(a: Fe, b: Fe) -> Fe { return norm(x25519::add(a, b)); }
fn fsub(a: Fe, b: Fe) -> Fe { return norm(x25519::sub(a, b)); }
fn fmul(a: Fe, b: Fe) -> Fe { return x25519::mul(a, b); }

fn small(v: u64) -> Fe {
    var f: Fe = [0; 10];
    f[0] = v;
    return f;
}

fn fequal(a: Fe, b: Fe) -> bool { return x25519::to_bytes(a) == x25519::to_bytes(b); }

// d = -121665 / 121666, 2d, sqrt(-1) and the base point (x, y) in the ten-limb radix 2^25.5 form (checked in the tests).
let CURVE_D:  Fe = [56195235, 13857412, 51736253, 6949390, 114729, 24766616, 60832955, 30306712, 48412415, 21499315];
let CURVE_D2: Fe = [45281625, 27714825, 36363642, 13898781, 229458, 15978800, 54557047, 27058993, 29715967, 9444199];
let SQRT_M1:  Fe = [34513072, 25610706, 9377949, 3500415, 12389472, 33281959, 41962654, 31548777, 326685, 11406482];
let BASE_X:   Fe = [52811034, 25909283, 16144682, 17082669, 27570973, 30858332, 40966398, 8378388, 20764389, 8758491];
let BASE_Y:   Fe = [40265304, 26843545, 13421772, 20132659, 26843545, 6710886, 53687091, 13421772, 40265318, 26843545];

fn curve_d() -> Fe { return CURVE_D; }

// z^(2^252 - 3), the exponent of the square root, by the usual addition chain.
fn pow22523(z: Fe) -> Fe {
    let t0 = x25519::sq(z);                       // 2
    var t1 = x25519::sqn(t0, 2);                  // 8
    t1 = fmul(z, t1);                             // 9
    let t0b = fmul(t0, t1);                       // 11
    var t2 = x25519::sq(t0b);                     // 22
    t1 = fmul(t1, t2);                            // 2^5 - 1
    t2 = x25519::sqn(t1, 5);
    t1 = fmul(t2, t1);                            // 2^10 - 1
    t2 = x25519::sqn(t1, 10);
    t2 = fmul(t2, t1);                            // 2^20 - 1
    var t3 = x25519::sqn(t2, 20);
    t2 = fmul(t3, t2);                            // 2^40 - 1
    t2 = x25519::sqn(t2, 10);
    t1 = fmul(t2, t1);                            // 2^50 - 1
    t2 = x25519::sqn(t1, 50);
    t2 = fmul(t2, t1);                            // 2^100 - 1
    t3 = x25519::sqn(t2, 100);
    t2 = fmul(t3, t2);                            // 2^200 - 1
    t2 = x25519::sqn(t2, 50);
    t1 = fmul(t2, t1);                            // 2^250 - 1
    t1 = x25519::sqn(t1, 2);                      // 2^252 - 4
    return fmul(t1, z);                           // 2^252 - 3
}

/// Decodes a compressed point; ok is false for an invalid encoding.
fn decompress(enc: const u8[:], ok: bool&) -> Point {
    var yb: u8[32] = [0; 32];
    for i in 32 { yb[i] = enc[i]; }
    let sign = (yb[31] >> 7) as u64;
    yb[31] &= 0x7f;
    let y = x25519::from_bytes(yb);
    // The canonical form check: the re-encoding must match.
    ok = x25519::to_bytes(y) == yb;
    let y2 = x25519::sq(y);
    let u = fsub(y2, small(1));
    let v = fadd(fmul(CURVE_D, y2), small(1));
    let v3 = fmul(x25519::sq(v), v);
    let v7 = fmul(x25519::sq(v3), v);
    var x = fmul(fmul(u, v3), pow22523(fmul(u, v7)));
    let vx2 = fmul(v, x25519::sq(x));
    if !fequal(vx2, u) {
        if fequal(vx2, fsub(small(0), u)) {
            x = fmul(x, SQRT_M1);
        } else {
            ok = false;
        }
    }
    let xb = x25519::to_bytes(x);
    if (xb[0] & 1) != sign {
        if fequal(x, small(0)) { ok = false; }
        x = fsub(small(0), x);
    }
    return Point { x: x, y: y, z: small(1), t: fmul(x, y) };
}

fn identity() -> Point { return Point { x: small(0), y: small(1), z: small(1), t: small(0) }; }

// Unified addition (add-2008-hwcd-3); also correct for doubling.
fn padd(p: Point, q: Point, d2: Fe) -> Point {
    let a = fmul(fsub(p.y, p.x), fsub(q.y, q.x));
    let b = fmul(fadd(p.y, p.x), fadd(q.y, q.x));
    let c = fmul(fmul(p.t, d2), q.t);
    let zz = fmul(p.z, q.z);
    let dd = fadd(zz, zz);
    let e = fsub(b, a);
    let f = fsub(dd, c);
    let g = fadd(dd, c);
    let h = fadd(b, a);
    return Point { x: fmul(e, f), y: fmul(g, h), z: fmul(f, g), t: fmul(e, h) };
}

fn scalar_mul(k: const u8[:], p: Point, d2: Fe) -> Point {
    var acc = identity();
    var i: i64 = 255;
    while i >= 0 {
        acc = padd(acc, acc, d2);
        if ((k[i >> 3] >> (i & 7)) & 1) == 1 { acc = padd(acc, p, d2); }
        i--;
    }
    return acc;
}

fn encode(p: Point) -> u8[32] {
    let zi = x25519::invert(p.z);
    let x = fmul(p.x, zi);
    let y = fmul(p.y, zi);
    var out = x25519::to_bytes(y);
    out[31] |= (x25519::to_bytes(x)[0] & 1) << 7;
    return out;
}

// x mod L for a little-endian integer of up to 64 bytes, by shift and conditional subtract (public values only).
fn reduce_l(x: const u8[:]) -> u8[32] {
    var r: u64[9] = [0; 9];
    var l: u64[9] = [0; 9];
    for i in 32 { l[i >> 2] |= (L_LE[i] as u64) << (8 * (i & 3)); }
    var i: i64 = 8 * x.len - 1;
    while i >= 0 {
        var carry: u64 = (x[i >> 3] >> (i & 7)) & 1;
        for j in 9 {
            let v = (r[j] << 1) | carry;
            r[j] = v & 0xffffffff;
            carry = v >> 32;
        }
        var ge = true;
        var j: i64 = 8;
        while j >= 0 {
            if r[j] != l[j] { ge = r[j] > l[j]; break; }
            j--;
        }
        if ge {
            var borrow: u64 = 0;
            for k in 9 {
                let dv = r[k] - l[k] - borrow;
                borrow = (dv >> 32) & 1;
                r[k] = dv & 0xffffffff;
            }
        }
        i--;
    }
    var out: u8[32] = [0; 32];
    for k in 32 { out[k] = (r[k >> 2] >> (8 * (k & 3))) as! u8; }
    return out;
}

fn scalar_below_l(s: const u8[:]) -> bool {
    var i: i64 = 31;
    while i >= 0 {
        if s[i] != L_LE[i] { return s[i] < L_LE[i]; }
        i--;
    }
    return false;
}

// A point prepared as the second operand of an addition: y + x, y - x, 2z and 2dt.
struct Cached { ypx: Fe, ymx: Fe, z2: Fe, t2d: Fe }

fn to_cached(p: Point) -> Cached {
    return Cached { ypx: fadd(p.y, p.x), ymx: fsub(p.y, p.x), z2: fadd(p.z, p.z), t2d: fmul(p.t, CURVE_D2) };
}

// Adds (or with `negate`, subtracts) a prepared point (add-2008-hwcd-3, 9 multiplications).
fn add_cached(p: Point, q: Cached, negate: bool) -> Point {
    let a = fmul(fsub(p.y, p.x), if negate { q.ypx } else { q.ymx });
    let b = fmul(fadd(p.y, p.x), if negate { q.ymx } else { q.ypx });
    let c = fmul(p.t, q.t2d);
    let d = fmul(p.z, q.z2);
    let e = fsub(b, a);
    let h = fadd(b, a);
    let f = if negate { fadd(d, c) } else { fsub(d, c) };
    let g = if negate { fsub(d, c) } else { fadd(d, c) };
    return Point { x: fmul(e, f), y: fmul(g, h), z: fmul(f, g), t: fmul(e, h) };
}

// Doubling (dbl-2008-hwcd for a = -1): four multiplications and four squarings.
fn pdouble(p: Point) -> Point {
    let a = x25519::sq(p.x);
    let b = x25519::sq(p.y);
    let zz = x25519::sq(p.z);
    let c = fadd(zz, zz);
    let xy = x25519::add(p.x, p.y);          // below 2^27 a limb, which the squaring accepts
    let e = fsub(fsub(x25519::sq(xy), a), b);
    let g = fsub(b, a);
    let f = fsub(g, c);
    let h = fsub(small(0), fadd(a, b));
    return Point { x: fmul(e, f), y: fmul(g, h), z: fmul(f, g), t: fmul(e, h) };
}

let WINDOW_ODD: i64 = 8;   // odd multiples 1, 3, ..., 15 for width-5 signed digits

// The odd multiples 1P, 3P, ..., 15P, prepared for addition.
fn odd_table(p: Point) -> Cached[8] {
    let dbl = to_cached(pdouble(p));
    var table: Cached[8] = [to_cached(p); 8];
    var cur = p;
    for i in 1..8 {
        cur = add_cached(cur, dbl, false);
        table[i] = to_cached(cur);
    }
    return table;
}

// Width-5 signed digits of a 256-bit little-endian scalar: each digit is zero or odd with |d| <= 15, and any two
// non-zero digits are at least five places apart. Public values only.
fn wnaf5(k: const u8[:], out: i64[260]&) {
    var n: u64[9] = [0; 9];
    for i in 32 { n[i >> 2] |= (k[i] as u64) << (8 * (i & 3)); }
    for pos in 260 {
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
                while j < 8 && (n[j] >> 32) != 0 {
                    n[j] &= 0xffffffff;
                    n[j + 1] += 1;
                    j++;
                }
            }
        }
        for j in 8 { n[j] = (n[j] >> 1) | ((n[j + 1] & 1) << 31); }
        n[8] >>= 1;
    }
}

// [s]B + [h]A' for the negated public key A', in one pass over both scalars' digits.
fn double_scalar_mul(s: const u8[:], h: const u8[:], a_neg: Point) -> Point {
    var ds: i64[260] = [0; 260];
    var dh: i64[260] = [0; 260];
    wnaf5(s, ds);
    wnaf5(h, dh);
    let base = Point { x: BASE_X, y: BASE_Y, z: small(1), t: fmul(BASE_X, BASE_Y) };
    let tb = odd_table(base);
    let ta = odd_table(a_neg);
    var top: i64 = 259;
    while top >= 0 && ds[top] == 0 && dh[top] == 0 { top--; }
    var acc = identity();
    var i = top;
    while i >= 0 {
        acc = pdouble(acc);
        let d1 = ds[i];
        if d1 > 0 { acc = add_cached(acc, tb[((d1 - 1) / 2) as! i64], false); }
        else if d1 < 0 { acc = add_cached(acc, tb[((-d1 - 1) / 2) as! i64], true); }
        let d2 = dh[i];
        if d2 > 0 { acc = add_cached(acc, ta[((d2 - 1) / 2) as! i64], false); }
        else if d2 < 0 { acc = add_cached(acc, ta[((-d2 - 1) / 2) as! i64], true); }
        i--;
    }
    return acc;
}

/// Verifies an Ed25519 signature (64 bytes, R || S) over msg with a 32-byte public key.
fn verify(public_key: const u8[:], msg: const u8[:], sig: const u8[:]) -> bool {
    if public_key.len != 32 || sig.len != 64 { return false; }
    let s = sig[32..64];
    if !scalar_below_l(s) { return false; }
    var ok_a = true;
    let a = decompress(public_key, ok_a);
    if !ok_a { return false; }
    var st = sha512::init(64);
    sha512::update(st, sig[0..32]);
    sha512::update(st, public_key);
    sha512::update(st, msg);
    let digest = sha512::finish(st);
    let h = reduce_l(digest[0..64]);
    // R = [S]B - [h]A, compared by its encoding with the signature's R (so a non-canonical or invalid R never matches).
    let a_neg = Point { x: fsub(small(0), a.x), y: a.y, z: a.z, t: fsub(small(0), a.t) };
    let r = encode(double_scalar_mul(s, h[..], a_neg));
    return r[..] == sig[0..32];
}
