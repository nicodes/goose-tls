// secret-code
// secret: scalar, k, kt, swap, x2, z2, x3, z3
// X25519 (RFC 7748) over GF(2^255 - 19), in 100% Goose.
//
// Field elements use five unsigned limbs in radix 2^51. A limb product comes from `mul_wide` (one widening multiply,
// two result words) and the sums of products are kept in a pair of words with `add_carry`, so no 128-bit type is
// needed. Everything is straight-line: the ladder is branch-free on secret data, the conditional swap is a mask and the
// scalar's bits are read at public positions. `mul_wide` and `add_carry` are single instructions (`mul`, `adc`) on
// clang and GCC 14 or later, and fixed-latency elsewhere; the per-compiler assembly audit checks each build.
namespace x25519;
import std;

type Fe = u64[5];

let M51: u64 = 0x7ffffffffffff;

// One 128-bit accumulator as (hi, lo).
inline fn mac(hi: u64&, lo: u64&, a: u64, b: u64) {
    let h, l = mul_wide(a, b);
    let s, c = add_carry(lo, l, 0);
    lo = s;
    hi += h + c;
}

// Carries a sum of products h (hi, lo) down to a 51-bit limb and the carry out as one word (below 2^64).
inline fn shr51(hi: u64, lo: u64) -> u64 { return (hi << 13) | (lo >> 51); }

// Reduces five limbs of any size below 2^63 to the loose form: every limb below 2^51 except the first two, which may
// be slightly larger. The top carry comes back as 19 * c (2^255 = 19).
fn carry(a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> Fe {
    var h0 = a0; var h1 = a1; var h2 = a2; var h3 = a3; var h4 = a4;
    var c: u64 = h0 >> 51; h0 &= M51; h1 += c;
    c = h1 >> 51; h1 &= M51; h2 += c;
    c = h2 >> 51; h2 &= M51; h3 += c;
    c = h3 >> 51; h3 &= M51; h4 += c;
    c = h4 >> 51; h4 &= M51; h0 += 19 * c;
    c = h0 >> 51; h0 &= M51; h1 += c;
    return [h0, h1, h2, h3, h4];
}

fn add(f: Fe, g: Fe) -> Fe {
    return carry(f[0] + g[0], f[1] + g[1], f[2] + g[2], f[3] + g[3], f[4] + g[4]);
}

// f - g + 2p, so no limb goes negative while g is carried.
fn sub(f: Fe, g: Fe) -> Fe {
    return carry(f[0] + 0xfffffffffffda - g[0], f[1] + 0xffffffffffffe - g[1], f[2] + 0xffffffffffffe - g[2],
                 f[3] + 0xffffffffffffe - g[3], f[4] + 0xffffffffffffe - g[4]);
}

// Five 128-bit sums to a loose five-limb element.
inline fn finish(h0hi: u64, h0lo: u64, h1hi: u64, h1lo: u64, h2hi: u64, h2lo: u64, h3hi: u64, h3lo: u64, h4hi: u64, h4lo: u64) -> Fe {
    var r0 = h0lo & M51;
    var c = shr51(h0hi, h0lo);
    let s1, k1 = add_carry(h1lo, c, 0);
    let t1hi = h1hi + k1;
    var r1 = s1 & M51;
    c = shr51(t1hi, s1);
    let s2, k2 = add_carry(h2lo, c, 0);
    let t2hi = h2hi + k2;
    var r2 = s2 & M51;
    c = shr51(t2hi, s2);
    let s3, k3 = add_carry(h3lo, c, 0);
    let t3hi = h3hi + k3;
    var r3 = s3 & M51;
    c = shr51(t3hi, s3);
    let s4, k4 = add_carry(h4lo, c, 0);
    let t4hi = h4hi + k4;
    var r4 = s4 & M51;
    c = shr51(t4hi, s4);
    r0 += 19 * c;
    c = r0 >> 51; r0 &= M51; r1 += c;
    return [r0, r1, r2, r3, r4];
}

fn mul(f: Fe, g: Fe) -> Fe {
    let g1_19 = 19 * g[1]; let g2_19 = 19 * g[2]; let g3_19 = 19 * g[3]; let g4_19 = 19 * g[4];
    var h0h: u64 = 0; var h0l: u64 = 0; var h1h: u64 = 0; var h1l: u64 = 0; var h2h: u64 = 0; var h2l: u64 = 0;
    var h3h: u64 = 0; var h3l: u64 = 0; var h4h: u64 = 0; var h4l: u64 = 0;
    mac(h0h, h0l, f[0], g[0]); mac(h0h, h0l, f[1], g4_19); mac(h0h, h0l, f[2], g3_19); mac(h0h, h0l, f[3], g2_19); mac(h0h, h0l, f[4], g1_19);
    mac(h1h, h1l, f[0], g[1]); mac(h1h, h1l, f[1], g[0]); mac(h1h, h1l, f[2], g4_19); mac(h1h, h1l, f[3], g3_19); mac(h1h, h1l, f[4], g2_19);
    mac(h2h, h2l, f[0], g[2]); mac(h2h, h2l, f[1], g[1]); mac(h2h, h2l, f[2], g[0]); mac(h2h, h2l, f[3], g4_19); mac(h2h, h2l, f[4], g3_19);
    mac(h3h, h3l, f[0], g[3]); mac(h3h, h3l, f[1], g[2]); mac(h3h, h3l, f[2], g[1]); mac(h3h, h3l, f[3], g[0]); mac(h3h, h3l, f[4], g4_19);
    mac(h4h, h4l, f[0], g[4]); mac(h4h, h4l, f[1], g[3]); mac(h4h, h4l, f[2], g[2]); mac(h4h, h4l, f[3], g[1]); mac(h4h, h4l, f[4], g[0]);
    return finish(h0h, h0l, h1h, h1l, h2h, h2l, h3h, h3l, h4h, h4l);
}

fn sq(f: Fe) -> Fe {
    let f0_2 = 2 * f[0]; let f1_2 = 2 * f[1]; let f1_38 = 38 * f[1]; let f2_38 = 38 * f[2]; let f3_38 = 38 * f[3];
    let f3_19 = 19 * f[3]; let f4_19 = 19 * f[4];
    var h0h: u64 = 0; var h0l: u64 = 0; var h1h: u64 = 0; var h1l: u64 = 0; var h2h: u64 = 0; var h2l: u64 = 0;
    var h3h: u64 = 0; var h3l: u64 = 0; var h4h: u64 = 0; var h4l: u64 = 0;
    mac(h0h, h0l, f[0], f[0]); mac(h0h, h0l, f1_38, f[4]); mac(h0h, h0l, f2_38, f[3]);
    mac(h1h, h1l, f0_2, f[1]); mac(h1h, h1l, f2_38, f[4]); mac(h1h, h1l, f3_19, f[3]);
    mac(h2h, h2l, f0_2, f[2]); mac(h2h, h2l, f[1], f[1]); mac(h2h, h2l, f3_38, f[4]);
    mac(h3h, h3l, f0_2, f[3]); mac(h3h, h3l, f1_2, f[2]); mac(h3h, h3l, f4_19, f[4]);
    mac(h4h, h4l, f0_2, f[4]); mac(h4h, h4l, f1_2, f[3]); mac(h4h, h4l, f[2], f[2]);
    return finish(h0h, h0l, h1h, h1l, h2h, h2l, h3h, h3l, h4h, h4l);
}

// f * 121665: each limb product is a widening multiply, since a limb times 2^17 can pass 2^64.
fn mul121665(f: Fe) -> Fe {
    var h0h: u64 = 0; var h0l: u64 = 0; var h1h: u64 = 0; var h1l: u64 = 0; var h2h: u64 = 0; var h2l: u64 = 0;
    var h3h: u64 = 0; var h3l: u64 = 0; var h4h: u64 = 0; var h4l: u64 = 0;
    mac(h0h, h0l, f[0], 121665);
    mac(h1h, h1l, f[1], 121665);
    mac(h2h, h2l, f[2], 121665);
    mac(h3h, h3l, f[3], 121665);
    mac(h4h, h4l, f[4], 121665);
    return finish(h0h, h0l, h1h, h1l, h2h, h2l, h3h, h3l, h4h, h4l);
}

// Swaps f and g when mask is all ones, and leaves them when it is zero, with no branch.
fn cswap(f: Fe&, g: Fe&, mask: u64) {
    // `mask` is 0 or all ones, built by the caller: a callee that is handed the 0/1 bit lets gcc's interprocedural range
    // analysis rewrite the XOR-and-mask as a select and emit cmov (seen on mingw gcc); an all-ones mask has no useful range.
    for i in 5 {
        let x = mask & (f[i] ^ g[i]);
        f[i] ^= x;
        g[i] ^= x;
    }
}

fn sqn(f: Fe, n: i64) -> Fe {
    var h = sq(f);
    for i in 1..n { h = sq(h); }
    return h;
}

// z^(p - 2), the inverse, by the usual addition chain.
fn invert(z: Fe) -> Fe {
    let t0 = sq(z);                       // 2
    var t1 = sqn(t0, 2);                  // 8
    t1 = mul(z, t1);                      // 9
    let t0b = mul(t0, t1);                // 11
    var t2 = sq(t0b);                     // 22
    t1 = mul(t1, t2);                     // 2^5 - 1
    t2 = sqn(t1, 5);
    t1 = mul(t2, t1);                     // 2^10 - 1
    t2 = sqn(t1, 10);
    t2 = mul(t2, t1);                     // 2^20 - 1
    var t3 = sqn(t2, 20);
    t2 = mul(t3, t2);                     // 2^40 - 1
    t2 = sqn(t2, 10);
    t1 = mul(t2, t1);                     // 2^50 - 1
    t2 = sqn(t1, 50);
    t2 = mul(t2, t1);                     // 2^100 - 1
    t3 = sqn(t2, 100);
    t2 = mul(t3, t2);                     // 2^200 - 1
    t2 = sqn(t2, 50);
    t1 = mul(t2, t1);                     // 2^250 - 1
    t1 = sqn(t1, 5);                      // 2^255 - 2^5
    return mul(t1, t0b);                  // 2^255 - 21
}

fn load64(b: const u8[:], o: i64) -> u64 {
    var w: u64 = 0;
    for i in 8 { w |= (b[o + i] as u64) << (8 * i); }
    return w;
}

// Little-endian bytes to limbs; bit 255 is ignored (RFC 7748 section 5). The limb positions are constants, so the
// code has no table lookups, divisions or conditions.
fn from_bytes(b: const u8[:]) -> Fe {
    let w0 = load64(b, 0);
    let w1 = load64(b, 8);
    let w2 = load64(b, 16);
    let w3 = load64(b, 24);
    return [w0 & M51, ((w0 >> 51) | (w1 << 13)) & M51, ((w1 >> 38) | (w2 << 26)) & M51,
            ((w2 >> 25) | (w3 << 39)) & M51, (w3 >> 12) & M51];
}

/// Fully reduces a carried element mod p and writes 32 little-endian bytes.
fn to_bytes(f: Fe) -> u8[32] {
    var h = carry(f[0], f[1], f[2], f[3], f[4]);
    // q = floor((h + 19) / 2^255): 1 exactly when h >= p, since h < 2p here.
    var q: u64 = (h[0] + 19) >> 51;
    for i in 1..5 { q = (h[i] + q) >> 51; }
    h[0] += 19 * q;
    for i in 0..4 {
        h[i + 1] += h[i] >> 51;
        h[i] &= M51;
    }
    h[4] &= M51;
    let w: u64[4] = [h[0] | (h[1] << 51), (h[1] >> 13) | (h[2] << 38), (h[2] >> 26) | (h[3] << 25), (h[3] >> 39) | (h[4] << 12)];
    var out: u8[32] = [0; 32];
    for i in 32 { out[i] = (w[i >> 3] >> (8 * (i & 7))) as! u8; }
    return out;
}

// X25519(k, u): the scalar is clamped as RFC 7748 section 5 says.
/// X25519 (RFC 7748): the shared secret from a 32-byte scalar and a peer public key.
fn scalarmult(scalar: const u8[:], point: const u8[:]) -> u8[32] {
    var k: u8[32] = [0; 32];
    for i in 32 { k[i] = scalar[i]; }
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    let x1 = from_bytes(point);
    let r = ladder(k, x1);
    return to_bytes(mul(r[0], invert(r[1])));
}

// The Montgomery ladder over the clamped scalar k: the secret-handling core. Returns [x2, z2].
fn ladder(k: const u8[:], x1: Fe) -> Fe[2] {
    var x2: Fe = [1, 0, 0, 0, 0];
    var z2: Fe = [0; 5];
    var x3 = x1;
    var z3:   Fe  = [1, 0, 0, 0, 0];
    var swap: u64 = 0;
    var t:    i64 = 254;
    while t >= 0 {
        let kt: u64 = (k[t >> 3] >> (t & 7)) & 1;
        swap ^= kt;
        cswap(x2, x3, 0 - swap);
        cswap(z2, z3, 0 - swap);
        swap = kt;
        let a = add(x2, z2);
        let aa = sq(a);
        let b = sub(x2, z2);
        let bb = sq(b);
        let e = sub(aa, bb);
        let c = add(x3, z3);
        let d = sub(x3, z3);
        let da = mul(d, a);
        let cb = mul(c, b);
        x3 = sq(add(da, cb));
        z3 = mul(x1, sq(sub(da, cb)));
        x2 = mul(aa, bb);
        z2 = mul(e, add(aa, mul121665(e)));
        t--;
    }
    cswap(x2, x3, 0 - swap);
    cswap(z2, z3, 0 - swap);
    var out: Fe[2] = [[0; 5], [0; 5]];
    out[0] = x2;
    out[1] = z2;
    return out;
}

/// X25519 public key for a 32-byte secret scalar.
fn base(scalar: const u8[:]) -> u8[32] {
    var nine: u8[32] = [0; 32];
    nine[0] = 9;
    return scalarmult(scalar, nine);
}
