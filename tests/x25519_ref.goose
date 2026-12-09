// The ten-limb radix 2^25.5 X25519 field and ladder goose-tls used before the 2^51 one (v0.1.1), kept as an independent
// oracle for tests/x25519_cross.goose. Not part of the library and never constant-time audited.
// X25519 (RFC 7748) over GF(2^255 - 19), in 100% Goose.
//
// Field elements use ten unsigned limbs in radix 2^25.5 (26, 25, 26, 25, ...
// bits), so every limb product is a 32x32->64 multiply and no 128-bit type
// is needed. The ladder is branch-free on secret data: the conditional swap
// is a mask, and the scalar's bits are read at public positions.
namespace x25519_ref;

type Fe = u64[10];

let M26: u64 = 0x3ffffff;
let M25: u64 = 0x1ffffff;

// Carries h0..h9 once, folding the top carry back as 19 * c (2^255 = 19).
fn carry(a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64, a7: u64, a8: u64, a9: u64) -> Fe {
    var h0 = a0; var h1 = a1; var h2 = a2; var h3 = a3; var h4 = a4;
    var h5 = a5; var h6 = a6; var h7 = a7; var h8 = a8; var h9 = a9;
    var c: u64 = h0 >> 26; h0 &= M26; h1 += c;
    c = h1 >> 25; h1 &= M25; h2 += c;
    c = h2 >> 26; h2 &= M26; h3 += c;
    c = h3 >> 25; h3 &= M25; h4 += c;
    c = h4 >> 26; h4 &= M26; h5 += c;
    c = h5 >> 25; h5 &= M25; h6 += c;
    c = h6 >> 26; h6 &= M26; h7 += c;
    c = h7 >> 25; h7 &= M25; h8 += c;
    c = h8 >> 26; h8 &= M26; h9 += c;
    c = h9 >> 25; h9 &= M25; h0 += 19 * c;
    c = h0 >> 26; h0 &= M26; h1 += c;
    return [h0, h1, h2, h3, h4, h5, h6, h7, h8, h9];
}

fn add(f: Fe, g: Fe) -> Fe {
    var h: Fe = [0; 10];
    for i in 10 { h[i] = f[i] + g[i]; }
    return h;
}

// f - g + 2p, so no limb goes negative while g is carried.
fn sub(f: Fe, g: Fe) -> Fe {
    var h: Fe = [0; 10];
    h[0] = f[0] + 0x7ffffda - g[0];
    for i in 1..10 {
        // 2p's limbs are 0x3fffffe for odd i and 0x7fffffe for even i: the difference is 0x4000000 times the parity bit.
        let odd = (i as! u64) & 1;
        h[i] = f[i] + 0x7fffffe - odd * 0x4000000 - g[i];
    }
    return h;
}

fn mul121665(f: Fe) -> Fe {
    return carry(f[0] * 121665, f[1] * 121665, f[2] * 121665, f[3] * 121665, f[4] * 121665,
                 f[5] * 121665, f[6] * 121665, f[7] * 121665, f[8] * 121665, f[9] * 121665);
}

// Swaps f and g when mask is all ones, and leaves them when it is zero, with no branch.
fn cswap(f: Fe&, g: Fe&, mask: u64) {
    // `mask` is 0 or all ones, built by the caller: a callee that is handed the 0/1 bit lets gcc's interprocedural range
    // analysis rewrite the XOR-and-mask as a select and emit cmov (seen on mingw gcc); an all-ones mask has no useful range.
    for i in 10 {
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
    let w3 = load64(b, 24) & 0x7fffffffffffffff;
    let w: u64[5] = [w0, w1, w2, w3, 0];
    var h: Fe = [0; 10];
    h[0] = w[0] & M26;
    h[1] = ((w[0] >> 26) | (w[1] << 38)) & M25;
    h[2] = ((w[0] >> 51) | (w[1] << 13)) & M26;
    h[3] = ((w[1] >> 13) | (w[2] << 51)) & M25;
    h[4] = ((w[1] >> 38) | (w[2] << 26)) & M26;
    h[5] = w[2] & M25;
    h[6] = ((w[2] >> 25) | (w[3] << 39)) & M26;
    h[7] = ((w[2] >> 51) | (w[3] << 13)) & M25;
    h[8] = ((w[3] >> 12) | (w[4] << 52)) & M26;
    h[9] = ((w[3] >> 38) | (w[4] << 26)) & M25;
    return h;
}

/// Fully reduces a carried element mod p and writes 32 little-endian bytes.
fn to_bytes(f: Fe) -> u8[32] {
    var h = carry(f[0], f[1], f[2], f[3], f[4], f[5], f[6], f[7], f[8], f[9]);
    // q = floor((h + 19) / 2^255): 1 exactly when h >= p, since h < 2p here.
    var q: u64 = (h[0] + 19) >> 26;
    for i in 1..10 { q = (h[i] + q) >> (26 - (i & 1)); }
    h[0] += 19 * q;
    for i in 0..9 {
        let sh = 26 - (i & 1);
        h[i + 1] += h[i] >> sh;
        h[i] &= (1 << sh) - 1;
    }
    h[9] &= M25;
    var w: u64[5] = [0; 5];
    w[0] |= h[0];
    w[0] |= h[1] << 26;
    w[1] |= h[1] >> 38;
    w[0] |= h[2] << 51;
    w[1] |= h[2] >> 13;
    w[1] |= h[3] << 13;
    w[2] |= h[3] >> 51;
    w[1] |= h[4] << 38;
    w[2] |= h[4] >> 26;
    w[2] |= h[5];
    w[2] |= h[6] << 25;
    w[3] |= h[6] >> 39;
    w[2] |= h[7] << 51;
    w[3] |= h[7] >> 13;
    w[3] |= h[8] << 12;
    w[4] |= h[8] >> 52;
    w[3] |= h[9] << 38;
    w[4] |= h[9] >> 26;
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
    var x2: Fe = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    var z2: Fe = [0; 10];
    var x3 = x1;
    var z3:   Fe  = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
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
    var out: Fe[2] = [[0; 10], [0; 10]];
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

// Generated by tools/gen_fe.py.
fn mul(f: Fe, g: Fe) -> Fe {
    let f0 = f[0]; let g0 = g[0];
    let f1 = f[1]; let g1 = g[1];
    let f2 = f[2]; let g2 = g[2];
    let f3 = f[3]; let g3 = g[3];
    let f4 = f[4]; let g4 = g[4];
    let f5 = f[5]; let g5 = g[5];
    let f6 = f[6]; let g6 = g[6];
    let f7 = f[7]; let g7 = g[7];
    let f8 = f[8]; let g8 = g[8];
    let f9 = f[9]; let g9 = g[9];
    let f1_2 = 2 * f1;
    let f3_2 = 2 * f3;
    let f5_2 = 2 * f5;
    let f7_2 = 2 * f7;
    let f9_2 = 2 * f9;
    let g1_19 = 19 * g1;
    let g2_19 = 19 * g2;
    let g3_19 = 19 * g3;
    let g4_19 = 19 * g4;
    let g5_19 = 19 * g5;
    let g6_19 = 19 * g6;
    let g7_19 = 19 * g7;
    let g8_19 = 19 * g8;
    let g9_19 = 19 * g9;
    let h0: u64 = f0 * g0 + f1_2 * g9_19 + f2 * g8_19 + f3_2 * g7_19 + f4 * g6_19 + f5_2 * g5_19 + f6 * g4_19 + f7_2 * g3_19 + f8 * g2_19 + f9_2 * g1_19;
    let h1: u64 = f0 * g1 + f1 * g0 + f2 * g9_19 + f3 * g8_19 + f4 * g7_19 + f5 * g6_19 + f6 * g5_19 + f7 * g4_19 + f8 * g3_19 + f9 * g2_19;
    let h2: u64 = f0 * g2 + f1_2 * g1 + f2 * g0 + f3_2 * g9_19 + f4 * g8_19 + f5_2 * g7_19 + f6 * g6_19 + f7_2 * g5_19 + f8 * g4_19 + f9_2 * g3_19;
    let h3: u64 = f0 * g3 + f1 * g2 + f2 * g1 + f3 * g0 + f4 * g9_19 + f5 * g8_19 + f6 * g7_19 + f7 * g6_19 + f8 * g5_19 + f9 * g4_19;
    let h4: u64 = f0 * g4 + f1_2 * g3 + f2 * g2 + f3_2 * g1 + f4 * g0 + f5_2 * g9_19 + f6 * g8_19 + f7_2 * g7_19 + f8 * g6_19 + f9_2 * g5_19;
    let h5: u64 = f0 * g5 + f1 * g4 + f2 * g3 + f3 * g2 + f4 * g1 + f5 * g0 + f6 * g9_19 + f7 * g8_19 + f8 * g7_19 + f9 * g6_19;
    let h6: u64 = f0 * g6 + f1_2 * g5 + f2 * g4 + f3_2 * g3 + f4 * g2 + f5_2 * g1 + f6 * g0 + f7_2 * g9_19 + f8 * g8_19 + f9_2 * g7_19;
    let h7: u64 = f0 * g7 + f1 * g6 + f2 * g5 + f3 * g4 + f4 * g3 + f5 * g2 + f6 * g1 + f7 * g0 + f8 * g9_19 + f9 * g8_19;
    let h8: u64 = f0 * g8 + f1_2 * g7 + f2 * g6 + f3_2 * g5 + f4 * g4 + f5_2 * g3 + f6 * g2 + f7_2 * g1 + f8 * g0 + f9_2 * g9_19;
    let h9: u64 = f0 * g9 + f1 * g8 + f2 * g7 + f3 * g6 + f4 * g5 + f5 * g4 + f6 * g3 + f7 * g2 + f8 * g1 + f9 * g0;
    return carry(h0, h1, h2, h3, h4, h5, h6, h7, h8, h9);
}

fn sq(f: Fe) -> Fe {
    let f0 = f[0];
    let f1 = f[1];
    let f2 = f[2];
    let f3 = f[3];
    let f4 = f[4];
    let f5 = f[5];
    let f6 = f[6];
    let f7 = f[7];
    let f8 = f[8];
    let f9 = f[9];
    let h0: u64 = f0 * f0 + 76 * f1 * f9 + 38 * f2 * f8 + 76 * f3 * f7 + 38 * f4 * f6 + 38 * f5 * f5;
    let h1: u64 = 2 * f0 * f1 + 38 * f2 * f9 + 38 * f3 * f8 + 38 * f4 * f7 + 38 * f5 * f6;
    let h2: u64 = 2 * f0 * f2 + 2 * f1 * f1 + 76 * f3 * f9 + 38 * f4 * f8 + 76 * f5 * f7 + 19 * f6 * f6;
    let h3: u64 = 2 * f0 * f3 + 2 * f1 * f2 + 38 * f4 * f9 + 38 * f5 * f8 + 38 * f6 * f7;
    let h4: u64 = 2 * f0 * f4 + 4 * f1 * f3 + f2 * f2 + 76 * f5 * f9 + 38 * f6 * f8 + 38 * f7 * f7;
    let h5: u64 = 2 * f0 * f5 + 2 * f1 * f4 + 2 * f2 * f3 + 38 * f6 * f9 + 38 * f7 * f8;
    let h6: u64 = 2 * f0 * f6 + 4 * f1 * f5 + 2 * f2 * f4 + 2 * f3 * f3 + 76 * f7 * f9 + 19 * f8 * f8;
    let h7: u64 = 2 * f0 * f7 + 2 * f1 * f6 + 2 * f2 * f5 + 2 * f3 * f4 + 38 * f8 * f9;
    let h8: u64 = 2 * f0 * f8 + 4 * f1 * f7 + 2 * f2 * f6 + 4 * f3 * f5 + f4 * f4 + 38 * f9 * f9;
    let h9: u64 = 2 * f0 * f9 + 2 * f1 * f8 + 2 * f2 * f7 + 2 * f3 * f6 + 2 * f4 * f5;
    return carry(h0, h1, h2, h3, h4, h5, h6, h7, h8, h9);
}
