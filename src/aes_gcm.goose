// secret-code
// secret: key, rk, rkp, q, ks, hb, ej0, ghash_key
// AES-128 and AES-GCM (FIPS 197, NIST SP 800-38D) in constant time: no table lookups, no secret-dependent branches.
//
// AES is bitsliced. Four blocks (64 bytes) are held as eight 64-bit words, word i holding bit i of every byte, and
// the S-box is the 113-gate Boyar-Peralta circuit applied to all 64 bytes at once. GHASH multiplies in GF(2^128)
// with 64-bit integer multiplies on operands with holes (so carries never reach the next bit), the way BearSSL's
// ghash_ctmul64 does, instead of bit by bit.
namespace aes_gcm;
import std;

// Lane L of a plane word is byte L of the 64 bytes (block L / 16, state byte L % 16 = 4 * column + row).
let LANES4: u64 = 0x0001000100010001;

inline fn le64(b: const u8[:], o: i64) -> u64 {
    return (b[o] as u64) | ((b[o + 1] as u64) << 8) | ((b[o + 2] as u64) << 16) | ((b[o + 3] as u64) << 24)
        | ((b[o + 4] as u64) << 32) | ((b[o + 5] as u64) << 40) | ((b[o + 6] as u64) << 48) | ((b[o + 7] as u64) << 56);
}

inline fn put64(b: u8[:], o: i64, v: u64) {
    b[o] = v as! u8; b[o + 1] = (v >> 8) as! u8; b[o + 2] = (v >> 16) as! u8; b[o + 3] = (v >> 24) as! u8;
    b[o + 4] = (v >> 32) as! u8; b[o + 5] = (v >> 40) as! u8; b[o + 6] = (v >> 48) as! u8; b[o + 7] = (v >> 56) as! u8;
}

// Transposes the 8x8 bit matrix held in x (bit 8 * row + column).
inline fn bit_transpose(x0: u64) -> u64 {
    var x = x0;
    var t = (x ^ (x >> 7)) & 0x00aa00aa00aa00aa;
    x = x ^ t ^ (t << 7);
    t = (x ^ (x >> 14)) & 0x0000cccc0000cccc;
    x = x ^ t ^ (t << 14);
    t = (x ^ (x >> 28)) & 0x00000000f0f0f0f0;
    return x ^ t ^ (t << 28);
}

// Byte transpose of the 8x8 matrix of bytes (word j, byte i), in three stages; an involution.
fn byte_transpose(q: u64[8]&) {
    let t0 = q[0]; let t1 = q[1]; let t2 = q[2]; let t3 = q[3]; let t4 = q[4]; let t5 = q[5]; let t6 = q[6]; let t7 = q[7];
    let a0 = (t0 & 0x00ff00ff00ff00ff) | ((t1 & 0x00ff00ff00ff00ff) << 8);
    let a1 = ((t0 >> 8) & 0x00ff00ff00ff00ff) | (t1 & 0xff00ff00ff00ff00);
    let a2 = (t2 & 0x00ff00ff00ff00ff) | ((t3 & 0x00ff00ff00ff00ff) << 8);
    let a3 = ((t2 >> 8) & 0x00ff00ff00ff00ff) | (t3 & 0xff00ff00ff00ff00);
    let a4 = (t4 & 0x00ff00ff00ff00ff) | ((t5 & 0x00ff00ff00ff00ff) << 8);
    let a5 = ((t4 >> 8) & 0x00ff00ff00ff00ff) | (t5 & 0xff00ff00ff00ff00);
    let a6 = (t6 & 0x00ff00ff00ff00ff) | ((t7 & 0x00ff00ff00ff00ff) << 8);
    let a7 = ((t6 >> 8) & 0x00ff00ff00ff00ff) | (t7 & 0xff00ff00ff00ff00);
    let b0 = (a0 & 0x0000ffff0000ffff) | ((a2 & 0x0000ffff0000ffff) << 16);
    let b2 = ((a0 >> 16) & 0x0000ffff0000ffff) | (a2 & 0xffff0000ffff0000);
    let b1 = (a1 & 0x0000ffff0000ffff) | ((a3 & 0x0000ffff0000ffff) << 16);
    let b3 = ((a1 >> 16) & 0x0000ffff0000ffff) | (a3 & 0xffff0000ffff0000);
    let b4 = (a4 & 0x0000ffff0000ffff) | ((a6 & 0x0000ffff0000ffff) << 16);
    let b6 = ((a4 >> 16) & 0x0000ffff0000ffff) | (a6 & 0xffff0000ffff0000);
    let b5 = (a5 & 0x0000ffff0000ffff) | ((a7 & 0x0000ffff0000ffff) << 16);
    let b7 = ((a5 >> 16) & 0x0000ffff0000ffff) | (a7 & 0xffff0000ffff0000);
    q[0] = (b0 & 0x00000000ffffffff) | ((b4 & 0x00000000ffffffff) << 32);
    q[4] = ((b0 >> 32) & 0x00000000ffffffff) | (b4 & 0xffffffff00000000);
    q[1] = (b1 & 0x00000000ffffffff) | ((b5 & 0x00000000ffffffff) << 32);
    q[5] = ((b1 >> 32) & 0x00000000ffffffff) | (b5 & 0xffffffff00000000);
    q[2] = (b2 & 0x00000000ffffffff) | ((b6 & 0x00000000ffffffff) << 32);
    q[6] = ((b2 >> 32) & 0x00000000ffffffff) | (b6 & 0xffffffff00000000);
    q[3] = (b3 & 0x00000000ffffffff) | ((b7 & 0x00000000ffffffff) << 32);
    q[7] = ((b3 >> 32) & 0x00000000ffffffff) | (b7 & 0xffffffff00000000);
}

// Bytes to planes: word j holds bytes 8j..8j+7 on entry; word i holds plane i (bit i of every byte, lane L = byte L)
// on exit.
fn to_planes(q: u64[8]&) {
    for j in 8 { q[j] = bit_transpose(q[j]); }
    byte_transpose(q);
}

// Planes back to bytes.
fn from_planes(q: u64[8]&) {
    byte_transpose(q);
    for j in 8 { q[j] = bit_transpose(q[j]); }
}

// The AES S-box on 64 bytes at once: the Boyar-Peralta circuit (113 gates, "A new combinational logic minimization
// technique with applications to cryptology", 2010) over the eight planes, q[0] least significant.
fn sub_bytes(q: u64[8]&) {
    let x0 = q[7]; let x1 = q[6]; let x2 = q[5]; let x3 = q[4]; let x4 = q[3]; let x5 = q[2]; let x6 = q[1]; let x7 = q[0];
    // Top linear transformation.
    let y14 = x3 ^ x5;
    let y13 = x0 ^ x6;
    let y9 = x0 ^ x3;
    let y8 = x0 ^ x5;
    let t0 = x1 ^ x2;
    let y1 = t0 ^ x7;
    let y4 = y1 ^ x3;
    let y12 = y13 ^ y14;
    let y2 = y1 ^ x0;
    let y5 = y1 ^ x6;
    let y3 = y5 ^ y8;
    let t1 = x4 ^ y12;
    let y15 = t1 ^ x5;
    let y20 = t1 ^ x1;
    let y6 = y15 ^ x7;
    let y10 = y15 ^ t0;
    let y11 = y20 ^ y9;
    let y7 = x7 ^ y11;
    let y17 = y10 ^ y11;
    let y19 = y10 ^ y8;
    let y16 = t0 ^ y11;
    let y21 = y13 ^ y16;
    let y18 = x0 ^ y16;
    // Non-linear section.
    let t2 = y12 & y15;
    let t3 = y3 & y6;
    let t4 = t3 ^ t2;
    let t5 = y4 & x7;
    let t6 = t5 ^ t2;
    let t7 = y13 & y16;
    let t8 = y5 & y1;
    let t9 = t8 ^ t7;
    let t10 = y2 & y7;
    let t11 = t10 ^ t7;
    let t12 = y9 & y11;
    let t13 = y14 & y17;
    let t14 = t13 ^ t12;
    let t15 = y8 & y10;
    let t16 = t15 ^ t12;
    let t17 = t4 ^ t14;
    let t18 = t6 ^ t16;
    let t19 = t9 ^ t14;
    let t20 = t11 ^ t16;
    let t21 = t17 ^ y20;
    let t22 = t18 ^ y19;
    let t23 = t19 ^ y21;
    let t24 = t20 ^ y18;
    let t25 = t21 ^ t22;
    let t26 = t21 & t23;
    let t27 = t24 ^ t26;
    let t28 = t25 & t27;
    let t29 = t28 ^ t22;
    let t30 = t23 ^ t24;
    let t31 = t22 ^ t26;
    let t32 = t31 & t30;
    let t33 = t32 ^ t24;
    let t34 = t23 ^ t33;
    let t35 = t27 ^ t33;
    let t36 = t24 & t35;
    let t37 = t36 ^ t34;
    let t38 = t27 ^ t36;
    let t39 = t29 & t38;
    let t40 = t25 ^ t39;
    let t41 = t40 ^ t37;
    let t42 = t29 ^ t33;
    let t43 = t29 ^ t40;
    let t44 = t33 ^ t37;
    let t45 = t42 ^ t41;
    let z0 = t44 & y15;
    let z1 = t37 & y6;
    let z2 = t33 & x7;
    let z3 = t43 & y16;
    let z4 = t40 & y1;
    let z5 = t29 & y7;
    let z6 = t42 & y11;
    let z7 = t45 & y17;
    let z8 = t41 & y10;
    let z9 = t44 & y12;
    let z10 = t37 & y3;
    let z11 = t33 & y4;
    let z12 = t43 & y13;
    let z13 = t40 & y5;
    let z14 = t29 & y2;
    let z15 = t42 & y9;
    let z16 = t45 & y14;
    let z17 = t41 & y8;
    // Bottom linear transformation.
    let t46 = z15 ^ z16;
    let t47 = z10 ^ z11;
    let t48 = z5 ^ z13;
    let t49 = z9 ^ z10;
    let t50 = z2 ^ z12;
    let t51 = z2 ^ z5;
    let t52 = z7 ^ z8;
    let t53 = z0 ^ z3;
    let t54 = z6 ^ z7;
    let t55 = z16 ^ z17;
    let t56 = z12 ^ t48;
    let t57 = t50 ^ t53;
    let t58 = z4 ^ t46;
    let t59 = z3 ^ t54;
    let t60 = t46 ^ t57;
    let t61 = z14 ^ t57;
    let t62 = t52 ^ t58;
    let t63 = t49 ^ t58;
    let t64 = z4 ^ t59;
    let t65 = t61 ^ t62;
    let t66 = z1 ^ t63;
    let s0 = t59 ^ t63;
    let s6 = t56 ^ ~t62;
    let s7 = t48 ^ ~t60;
    let t67 = t64 ^ t65;
    let s3 = t53 ^ t66;
    let s4 = t51 ^ t66;
    let s5 = t47 ^ t65;
    let s1 = t64 ^ ~s3;
    let s2 = t55 ^ ~t67;
    q[7] = s0; q[6] = s1; q[5] = s2; q[4] = s3; q[3] = s4; q[2] = s5; q[1] = s6; q[0] = s7;
}

// ShiftRows on one plane: destination lane (column c, row r) takes the source lane (column (c + r) % 4, row r).
inline fn shift_rows_plane(x: u64) -> u64 {
    return (x & 0x1111111111111111)
        | ((x >> 4) & 0x0222022202220222) | ((x << 12) & 0x2000200020002000)
        | ((x >> 8) & 0x0044004400440044) | ((x << 8) & 0x4400440044004400)
        | ((x >> 12) & 0x0008000800080008) | ((x << 4) & 0x8880888088808880);
}

// The plane with every column's rows rotated up by one (destination row r takes row r + 1).
inline fn rot1(x: u64) -> u64 { return ((x >> 1) & 0x7777777777777777) | ((x << 3) & 0x8888888888888888); }

// ... by two.
inline fn rot2(x: u64) -> u64 { return ((x >> 2) & 0x3333333333333333) | ((x << 2) & 0xcccccccccccccccc); }

// MixColumns: new[r] = 2 * a[r] ^ 3 * a[r + 1] ^ a[r + 2] ^ a[r + 3], written as xtime(t[r]) ^ a[r + 1] ^ t[r + 2]
// with t[r] = a[r] ^ a[r + 1].
fn mix_columns(q: u64[8]&) {
    let b0 = rot1(q[0]); let b1 = rot1(q[1]); let b2 = rot1(q[2]); let b3 = rot1(q[3]);
    let b4 = rot1(q[4]); let b5 = rot1(q[5]); let b6 = rot1(q[6]); let b7 = rot1(q[7]);
    let t0 = q[0] ^ b0; let t1 = q[1] ^ b1; let t2 = q[2] ^ b2; let t3 = q[3] ^ b3;
    let t4 = q[4] ^ b4; let t5 = q[5] ^ b5; let t6 = q[6] ^ b6; let t7 = q[7] ^ b7;
    // xtime on the planes of t: bit 0 comes from bit 7, and bits 1, 3 and 4 also add bit 7 (x^8 = x^4 + x^3 + x + 1).
    q[0] = t7 ^ b0 ^ rot2(t0);
    q[1] = t0 ^ t7 ^ b1 ^ rot2(t1);
    q[2] = t1 ^ b2 ^ rot2(t2);
    q[3] = t2 ^ t7 ^ b3 ^ rot2(t3);
    q[4] = t3 ^ t7 ^ b4 ^ rot2(t4);
    q[5] = t4 ^ b5 ^ rot2(t5);
    q[6] = t5 ^ b6 ^ rot2(t6);
    q[7] = t6 ^ b7 ^ rot2(t7);
}

// SubWord of the key schedule, through the same circuit: the four bytes sit in lanes 0 to 3.
fn sub_word(x: u32) -> u32 {
    var q: u64[8] = [0; 8];
    for i in 8 {
        var p: u64 = 0;
        for m in 4 { p |= (((x >> (8 * m + i)) & 1) as u64) << m; }
        q[i] = p;
    }
    sub_bytes(q);
    var out: u32 = 0;
    for m in 4 {
        for i in 8 { out |= (((q[i] >> m) & 1) as u32) << (8 * m + i); }
    }
    return out;
}

// Eleven round keys as planes, each plane word repeated for the four blocks: 11 x 8 words.
fn expand_key(key: const u8[:]) -> u64[88] {
    var rk: u8[176] = [0; 176];
    for i in 16 { rk[i] = key[i]; }
    var rcon: u32 = 1;
    for w in 4..44 {
        var t = (rk[4 * (w - 1)] as u32) | ((rk[4 * (w - 1) + 1] as u32) << 8) | ((rk[4 * (w - 1) + 2] as u32) << 16) | ((rk[4 * (w - 1) + 3] as u32) << 24);
        if w % 4 == 0 {  // public: position in the schedule
            t = sub_word((t >> 8) | (t << 24)) ^ rcon;
            rcon = ((rcon << 1) ^ (0x1b & (0 - ((rcon >> 7) & 1)))) & 0xff;
        }
        for k in 4 { rk[4 * w + k] = (rk[4 * (w - 4) + k] ^ ((t >> (8 * k)) as! u8)) as! u8; }
    }
    var out: u64[88] = [0; 88];
    for round in 11 {
        var q: u64[8] = [0; 8];
        for j in 8 { q[j] = le64(rk[16 * round..16 * round + 16], 8 * (j & 1)); }
        to_planes(q);
        for i in 8 { out[8 * round + i] = q[i]; }
    }
    return out;
}

// Encrypts the four blocks in q (as planes) with the round keys rkp.
fn encrypt_planes(rkp: const u64[:], q: u64[8]&) {
    for i in 8 { q[i] ^= rkp[i]; }
    for round in 1..10 {
        sub_bytes(q);
        for i in 8 { q[i] = shift_rows_plane(q[i]); }
        mix_columns(q);
        for i in 8 { q[i] ^= rkp[8 * round + i]; }
    }
    sub_bytes(q);
    for i in 8 { q[i] = shift_rows_plane(q[i]) ^ rkp[80 + i]; }
}

// Four blocks through AES: inp and out are 64 bytes (they may be the same buffer).
fn encrypt4(rkp: const u64[:], inp: const u8[:], out: u8[:]) {
    var q: u64[8] = [0; 8];
    for j in 8 { q[j] = le64(inp, 8 * j); }
    to_planes(q);
    encrypt_planes(rkp, q);
    from_planes(q);
    for j in 8 { put64(out, 8 * j, q[j]); }
}

// Reverses the bits inside every byte.
inline fn rev8(x0: u64) -> u64 {
    var x = x0;
    x = ((x >> 1) & 0x5555555555555555) | ((x & 0x5555555555555555) << 1);
    x = ((x >> 2) & 0x3333333333333333) | ((x & 0x3333333333333333) << 2);
    return ((x >> 4) & 0x0f0f0f0f0f0f0f0f) | ((x & 0x0f0f0f0f0f0f0f0f) << 4);
}

inline fn bswap(x0: u64) -> u64 {
    var x = x0;
    x = ((x >> 8) & 0x00ff00ff00ff00ff) | ((x & 0x00ff00ff00ff00ff) << 8);
    x = ((x >> 16) & 0x0000ffff0000ffff) | ((x & 0x0000ffff0000ffff) << 16);
    return (x >> 32) | (x << 32);
}

// Reverses all 64 bits.
inline fn rev64(x: u64) -> u64 { return bswap(rev8(x)); }

// The low 64 bits of the carry-less product of x and y. Each operand is split into four sets of bits spaced four
// apart, so the integer multiplies below add at most 16 ones per bit position and a carry never reaches a bit that
// is kept (a full 16 can only occur at position 60 to 63, whose carry leaves the word).
inline fn clmul_lo(x: u64, y: u64) -> u64 {
    let x0 = x & 0x1111111111111111; let x1 = x & 0x2222222222222222;
    let x2 = x & 0x4444444444444444; let x3 = x & 0x8888888888888888;
    let y0 = y & 0x1111111111111111; let y1 = y & 0x2222222222222222;
    let y2 = y & 0x4444444444444444; let y3 = y & 0x8888888888888888;
    let z0 = ((x0 * y0) ^ (x1 * y3) ^ (x2 * y2) ^ (x3 * y1)) & 0x1111111111111111;
    let z1 = ((x0 * y1) ^ (x1 * y0) ^ (x2 * y3) ^ (x3 * y2)) & 0x2222222222222222;
    let z2 = ((x0 * y2) ^ (x1 * y1) ^ (x2 * y0) ^ (x3 * y3)) & 0x4444444444444444;
    let z3 = ((x0 * y3) ^ (x1 * y2) ^ (x2 * y1) ^ (x3 * y0)) & 0x8888888888888888;
    return z0 | z1 | z2 | z3;
}

// The high 64 bits (bits 64 to 126) of the carry-less product, from the bit-reversed operands.
inline fn clmul_hi(xr: u64, yr: u64) -> u64 { return rev64(clmul_lo(xr, yr)) >> 1; }

// The GHASH key: H as two polynomial words (bit i of word 0 is the coefficient of x^i, word 1 starts at x^64), their
// bit reversals, and the sum of both halves for Karatsuba.
struct Ghash { h0: u64, h1: u64, h0r: u64, h1r: u64, h2: u64, h2r: u64 }

fn ghash_key(hb: const u8[:]) -> Ghash {
    let h0 = rev8(le64(hb, 0));
    let h1 = rev8(le64(hb, 8));
    let h0r = rev64(h0);
    let h1r = rev64(h1);
    return Ghash { h0: h0, h1: h1, h0r: h0r, h1r: h1r, h2: h0 ^ h1, h2r: h0r ^ h1r };
}

// y = (y + block) * H, with y and the block as polynomial words.
inline fn ghash_mul(y: u64[2]&, g: const Ghash&, a0: u64, a1: u64) {
    let a0r = rev64(a0);
    let a1r = rev64(a1);
    let a2 = a0 ^ a1;
    let a2r = a0r ^ a1r;
    let z0 = clmul_lo(a0, g.h0);
    let z1 = clmul_lo(a1, g.h1);
    let z2 = clmul_lo(a2, g.h2) ^ z0 ^ z1;
    let z0h = clmul_hi(a0r, g.h0r);
    let z1h = clmul_hi(a1r, g.h1r);
    let z2h = clmul_hi(a2r, g.h2r) ^ z0h ^ z1h;
    // The 255-bit product in four words, then reduction modulo x^128 + x^7 + x^2 + x + 1.
    var c0 = z0;
    var c1 = z0h ^ z2;
    var c2 = z1 ^ z2h;
    let c3 = z1h;
    c1 ^= c3 ^ (c3 << 1) ^ (c3 << 2) ^ (c3 << 7);
    c2 ^= (c3 >> 63) ^ (c3 >> 62) ^ (c3 >> 57);
    c0 ^= c2 ^ (c2 << 1) ^ (c2 << 2) ^ (c2 << 7);
    c1 ^= (c2 >> 63) ^ (c2 >> 62) ^ (c2 >> 57);
    y[0] = c0;
    y[1] = c1;
}

fn ghash_bytes(y: u64[2]&, g: const Ghash&, data: const u8[:]) {
    var i = 0;
    while i + 16 <= data.len {
        ghash_mul(y, g, y[0] ^ rev8(le64(data, i)), y[1] ^ rev8(le64(data, i + 8)));
        i += 16;
    }
    if i < data.len {
        var last: u8[16] = [0; 16];
        for j in data.len - i { last[j] = data[i + j]; }
        ghash_mul(y, g, y[0] ^ rev8(le64(last, 0)), y[1] ^ rev8(le64(last, 8)));
    }
}

// Everything derived from a key and nonce before the data: the GHASH key, the tag mask E(K, J0) and the keystream of
// the first two counter blocks, all from one four-block AES call (H = E(K, 0), E(K, J0), counters 2 and 3).
struct Prep { rkp: u64[88], g: Ghash, ej0: u8[16], ks0: u8[32] }

fn prepare(key: const u8[:], nonce: const u8[:]) -> Prep {
    let rkp = expand_key(key);
    var blocks: u8[64] = [0; 64];
    for i in 12 { blocks[16 + i] = nonce[i]; blocks[32 + i] = nonce[i]; blocks[48 + i] = nonce[i]; }
    blocks[31] = 1; blocks[47] = 2; blocks[63] = 3;
    encrypt4(rkp, blocks, blocks);
    var ej0: u8[16] = [0; 16];
    var ks0: u8[32] = [0; 32];
    for i in 16 { ej0[i] = blocks[16 + i]; }
    for i in 32 { ks0[i] = blocks[32 + i]; }
    return Prep { rkp: rkp, g: ghash_key(blocks[0..16]), ej0: ej0, ks0: ks0 };
}

// out = inp XOR keystream, starting at counter block 2 (the first 32 bytes use the keystream already computed).
fn ctr_xor(p: const Prep&, nonce: const u8[:], inp: const u8[:], out: u8[:]) {
    let n = inp.len;
    let head = min(n, 32);
    for i in head { out[i] = inp[i] ^ p.ks0[i]; }
    var blocks: u8[64] = [0; 64];
    var ks:     u8[64] = [0; 64];
    for k in 4 { for i in 12 { blocks[16 * k + i] = nonce[i]; } }
    var ctr: u32 = 4;
    var off = 32;
    while off < n {
        for k in 4 {
            let c = ctr + (k as u32);
            blocks[16 * k + 12] = (c >> 24) as! u8;
            blocks[16 * k + 13] = (c >> 16) as! u8;
            blocks[16 * k + 14] = (c >> 8) as! u8;
            blocks[16 * k + 15] = c as! u8;
        }
        encrypt4(p.rkp, blocks, ks);
        let m = min(64, n - off);
        for i in m { out[off + i] = inp[off + i] ^ ks[i]; }
        ctr += 4;
        off += 64;
    }
}

fn tag_of(p: const Prep&, aad: const u8[:], ct: const u8[:]) -> u8[16] {
    var y: u64[2] = [0; 2];
    ghash_bytes(y, p.g, aad);
    ghash_bytes(y, p.g, ct);
    var lens: u8[16] = [0; 16];
    let abits = (aad.len as u64) * 8;
    let cbits = (ct.len as u64) * 8;
    for i in 8 { lens[i] = (abits >> (56 - 8 * i)) as! u8; lens[8 + i] = (cbits >> (56 - 8 * i)) as! u8; }
    ghash_mul(y, p.g, y[0] ^ rev8(le64(lens, 0)), y[1] ^ rev8(le64(lens, 8)));
    // Back to bytes: the first eight bytes are the big-endian form of the bit reversal of word 0.
    let hi = rev64(y[0]);
    let lo = rev64(y[1]);
    var tag: u8[16] = [0; 16];
    for i in 8 { tag[i] = ((hi >> (56 - 8 * i)) as! u8) ^ p.ej0[i]; tag[8 + i] = ((lo >> (56 - 8 * i)) as! u8) ^ p.ej0[8 + i]; }
    return tag;
}

/// AEAD_AES_128_GCM encryption (RFC 5116): key 16 bytes, nonce 12 bytes; writes ct and returns the 16-byte tag.
fn seal(key: const u8[:], nonce: const u8[:], aad: const u8[:], pt: const u8[:], ct: u8[:]) -> u8[16] {
    let p = prepare(key, nonce);
    ctr_xor(p, nonce, pt, ct);
    return tag_of(p, aad, ct);
}

/// AEAD_AES_128_GCM decryption: checks the tag in constant time, then writes pt; false leaves pt unwritten.
fn open(key: const u8[:], nonce: const u8[:], aad: const u8[:], ct: const u8[:], tg: const u8[:], pt: u8[:]) -> bool {
    let p = prepare(key, nonce);
    let t = tag_of(p, aad, ct);
    var d: u64 = 0;
    for i in 16 { d |= t[i] ^ tg[i]; }
    if ((d - 1) >> 63) == 0 { return false; }
    ctr_xor(p, nonce, ct, pt);
    return true;
}

/// AES-128 single-block encryption (FIPS 197), used by tests and the GCM implementation.
fn encrypt(key: const u8[:], blk: const u8[:]) -> u8[16] {
    let rkp = expand_key(key);
    var buf: u8[64] = [0; 64];
    for i in 16 { buf[i] = blk[i]; }
    encrypt4(rkp, buf, buf);
    var out: u8[16] = [0; 16];
    for i in 16 { out[i] = buf[i]; }
    return out;
}
