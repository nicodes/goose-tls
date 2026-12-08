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

// a^e for an exponent given as 32 little-endian bytes (public).
fn fpow(a: Fe, e: const u8[:]) -> Fe {
    var r = small(1);
    var i: i64 = 255;
    while i >= 0 {
        r = fmul(r, r);
        if ((e[i >> 3] >> (i & 7)) & 1) == 1 { r = fmul(r, a); }
        i--;
    }
    return r;
}

// (p - 5) / 8 = 2^252 - 3 and (p - 1) / 4 = 2^253 - 5, little-endian.
fn exp_252m3() -> u8[32] {
    var e: u8[32] = [0xff; 32];
    e[0] = 0xfd;
    e[31] = 0x0f;
    return e;
}

fn exp_253m5() -> u8[32] {
    var e: u8[32] = [0xff; 32];
    e[0] = 0xfb;
    e[31] = 0x1f;
    return e;
}

fn curve_d() -> Fe {
    // d = -121665 / 121666
    let num = fsub(small(0), small(121665));
    let inv = x25519::invert(small(121666));
    return fmul(num, inv);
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
    let d = curve_d();
    let y2 = fmul(y, y);
    let u = fsub(y2, small(1));
    let v = fadd(fmul(d, y2), small(1));
    let v3 = fmul(fmul(v, v), v);
    let v7 = fmul(fmul(v3, v3), v);
    var x = fmul(fmul(u, v3), fpow(fmul(u, v7), exp_252m3()));
    let vx2 = fmul(v, fmul(x, x));
    if !fequal(vx2, u) {
        if fequal(vx2, fsub(small(0), u)) {
            x = fmul(x, fpow(small(2), exp_253m5()));
        } else {
            ok = false;
        }
    }
    let xb = x25519::to_bytes(x);
    if (xb[0] & 1) as u64 != sign {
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

/// Verifies an Ed25519 signature (64 bytes, R || S) over msg with a 32-byte public key.
fn verify(public_key: const u8[:], msg: const u8[:], sig: const u8[:]) -> bool {
    if public_key.len != 32 || sig.len != 64 { return false; }
    let s = sig[32..64];
    if !scalar_below_l(s) { return false; }
    var ok_a = true;
    var ok_r = true;
    let a = decompress(public_key, ok_a);
    let r_point = decompress(sig[0..32], ok_r);
    if !ok_a || !ok_r { return false; }
    var st = sha512::init(64);
    sha512::update(st, sig[0..32]);
    sha512::update(st, public_key);
    sha512::update(st, msg);
    let digest = sha512::finish(st);
    let h = reduce_l(digest[0..64]);
    let d2 = fadd(curve_d(), curve_d());
    var okb = true;
    let base = decompress(B_ENC[..], okb);
    // [S]B = R + [h]A
    let lhs = encode(scalar_mul(s, base, d2));
    let rhs = encode(padd(r_point, scalar_mul(h[..], a, d2), d2));
    return lhs == rhs;
}
