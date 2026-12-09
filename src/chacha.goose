// secret-code
// secret: key, pt, ct, ks
// ChaCha20 (RFC 8439 section 2.3-2.4), in 100% Goose.
namespace chacha;
import std;

inline fn le32(b: const u8[:], o: i64) -> u32 {
    return b[o] | ((b[o + 1] as u32) << 8) | ((b[o + 2] as u32) << 16) | ((b[o + 3] as u32) << 24);
}

inline fn qr(x: u32[16]&, a: i64, b: i64, c: i64, d: i64) {
    x[a] += x[b]; x[d] = rotl(x[d] ^ x[a], 16);
    x[c] += x[d]; x[b] = rotl(x[b] ^ x[c], 12);
    x[a] += x[b]; x[d] = rotl(x[d] ^ x[a], 8);
    x[c] += x[d]; x[b] = rotl(x[b] ^ x[c], 7);
}

// The initial state for a key and nonce; the counter goes in word 12.
fn setup(key: const u8[:], nonce: const u8[:]) -> u32[16] {
    var s: u32[16] = [0; 16];
    s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574;
    for i in 8 { s[4 + i] = le32(key, 4 * i); }
    s[13] = le32(nonce, 0); s[14] = le32(nonce, 4); s[15] = le32(nonce, 8);
    return s;
}

// One 64-byte keystream block as sixteen words (generated: sixteen locals).
fn core(s: const u32[16]&) -> u32[16] {
    var x0 = s[0]; var x1 = s[1]; var x2 = s[2]; var x3 = s[3]; var x4 = s[4]; var x5 = s[5]; var x6 = s[6]; var x7 = s[7]; var x8 = s[8]; var x9 = s[9]; var x10 = s[10]; var x11 = s[11]; var x12 = s[12]; var x13 = s[13]; var x14 = s[14]; var x15 = s[15];
    for r in 10 {
        x0 += x4; x12 ^= x0; x12 = (x12 << 16) | (x12 >> 16);
        x8 += x12; x4 ^= x8; x4 = (x4 << 12) | (x4 >> 20);
        x0 += x4; x12 ^= x0; x12 = (x12 << 8) | (x12 >> 24);
        x8 += x12; x4 ^= x8; x4 = (x4 << 7) | (x4 >> 25);
        x1 += x5; x13 ^= x1; x13 = (x13 << 16) | (x13 >> 16);
        x9 += x13; x5 ^= x9; x5 = (x5 << 12) | (x5 >> 20);
        x1 += x5; x13 ^= x1; x13 = (x13 << 8) | (x13 >> 24);
        x9 += x13; x5 ^= x9; x5 = (x5 << 7) | (x5 >> 25);
        x2 += x6; x14 ^= x2; x14 = (x14 << 16) | (x14 >> 16);
        x10 += x14; x6 ^= x10; x6 = (x6 << 12) | (x6 >> 20);
        x2 += x6; x14 ^= x2; x14 = (x14 << 8) | (x14 >> 24);
        x10 += x14; x6 ^= x10; x6 = (x6 << 7) | (x6 >> 25);
        x3 += x7; x15 ^= x3; x15 = (x15 << 16) | (x15 >> 16);
        x11 += x15; x7 ^= x11; x7 = (x7 << 12) | (x7 >> 20);
        x3 += x7; x15 ^= x3; x15 = (x15 << 8) | (x15 >> 24);
        x11 += x15; x7 ^= x11; x7 = (x7 << 7) | (x7 >> 25);
        x0 += x5; x15 ^= x0; x15 = (x15 << 16) | (x15 >> 16);
        x10 += x15; x5 ^= x10; x5 = (x5 << 12) | (x5 >> 20);
        x0 += x5; x15 ^= x0; x15 = (x15 << 8) | (x15 >> 24);
        x10 += x15; x5 ^= x10; x5 = (x5 << 7) | (x5 >> 25);
        x1 += x6; x12 ^= x1; x12 = (x12 << 16) | (x12 >> 16);
        x11 += x12; x6 ^= x11; x6 = (x6 << 12) | (x6 >> 20);
        x1 += x6; x12 ^= x1; x12 = (x12 << 8) | (x12 >> 24);
        x11 += x12; x6 ^= x11; x6 = (x6 << 7) | (x6 >> 25);
        x2 += x7; x13 ^= x2; x13 = (x13 << 16) | (x13 >> 16);
        x8 += x13; x7 ^= x8; x7 = (x7 << 12) | (x7 >> 20);
        x2 += x7; x13 ^= x2; x13 = (x13 << 8) | (x13 >> 24);
        x8 += x13; x7 ^= x8; x7 = (x7 << 7) | (x7 >> 25);
        x3 += x4; x14 ^= x3; x14 = (x14 << 16) | (x14 >> 16);
        x9 += x14; x4 ^= x9; x4 = (x4 << 12) | (x4 >> 20);
        x3 += x4; x14 ^= x3; x14 = (x14 << 8) | (x14 >> 24);
        x9 += x14; x4 ^= x9; x4 = (x4 << 7) | (x4 >> 25);
    }
    return [x0 + s[0], x1 + s[1], x2 + s[2], x3 + s[3], x4 + s[4], x5 + s[5], x6 + s[6], x7 + s[7], x8 + s[8], x9 + s[9], x10 + s[10], x11 + s[11], x12 + s[12], x13 + s[13], x14 + s[14], x15 + s[15]];
}

// Four keystream blocks at once (counters c, c+1, c+2, c+3) with the sixteen state words kept as arrays of four
// lanes, so the C compiler can run each add, xor and rotate on a whole vector. Word i of block l is at v[4 * i + l].
inline fn qr4(v: u32[64]&, a: i64, b: i64, c: i64, d: i64) {
    for l in 4 { v[4 * a + l] += v[4 * b + l]; v[4 * d + l] ^= v[4 * a + l]; v[4 * d + l] = (v[4 * d + l] << 16) | (v[4 * d + l] >> 16); }
    for l in 4 { v[4 * c + l] += v[4 * d + l]; v[4 * b + l] ^= v[4 * c + l]; v[4 * b + l] = (v[4 * b + l] << 12) | (v[4 * b + l] >> 20); }
    for l in 4 { v[4 * a + l] += v[4 * b + l]; v[4 * d + l] ^= v[4 * a + l]; v[4 * d + l] = (v[4 * d + l] << 8) | (v[4 * d + l] >> 24); }
    for l in 4 { v[4 * c + l] += v[4 * d + l]; v[4 * b + l] ^= v[4 * c + l]; v[4 * b + l] = (v[4 * b + l] << 7) | (v[4 * b + l] >> 25); }
}

fn core4(s: const u32[16]&) -> u32[64] {
    var v: u32[64] = [0; 64];
    for i in 16 { for l in 4 { v[4 * i + l] = s[i]; } }
    for l in 4 { v[48 + l] = s[12] + l as u32; }
    for r in 10 {
        qr4(v, 0, 4, 8, 12); qr4(v, 1, 5, 9, 13); qr4(v, 2, 6, 10, 14); qr4(v, 3, 7, 11, 15);
        qr4(v, 0, 5, 10, 15); qr4(v, 1, 6, 11, 12); qr4(v, 2, 7, 8, 13); qr4(v, 3, 4, 9, 14);
    }
    for i in 16 { for l in 4 { v[4 * i + l] += s[i]; } }
    for l in 4 { v[48 + l] += l as u32; }
    return v;
}

fn block_bytes(key: const u8[:], counter: u32, nonce: const u8[:]) -> u8[64] {
    var s = setup(key, nonce);
    s[12] = counter;
    let x = core(s);
    var out: u8[64] = [0; 64];
    for i in 16 {
        out[4 * i] = x[i] as! u8; out[4 * i + 1] = (x[i] >> 8) as! u8;
        out[4 * i + 2] = (x[i] >> 16) as! u8; out[4 * i + 3] = (x[i] >> 24) as! u8;
    }
    return out;
}

// out = inp XOR keystream(key, counter, nonce); out.len must equal inp.len.
/// ChaCha20 stream cipher (RFC 8439): XORs the keystream, from the given block counter, into out.
fn xor(key: const u8[:], counter: u32, nonce: const u8[:], inp: const u8[:], out: u8[:]) {
    var s = setup(key, nonce);
    s[12] = counter;
    var off = 0;
    let n = inp.len;
    while off + 256 <= n {
        let v = core4(s);
        for l in 4 {
            for i in 16 {
                let w = le32(inp, off + 64 * l + 4 * i) ^ v[4 * i + l];
                let o = off + 64 * l + 4 * i;
                out[o] = w as! u8; out[o + 1] = (w >> 8) as! u8;
                out[o + 2] = (w >> 16) as! u8; out[o + 3] = (w >> 24) as! u8;
            }
        }
        s[12] += 4;
        off += 256;
    }
    while off + 64 <= n {
        let x = core(s);
        for i in 16 {
            let w = le32(inp, off + 4 * i) ^ x[i];
            let o = off + 4 * i;
            out[o] = w as! u8; out[o + 1] = (w >> 8) as! u8;
            out[o + 2] = (w >> 16) as! u8; out[o + 3] = (w >> 24) as! u8;
        }
        s[12] += 1;
        off += 64;
    }
    if off < n {
        let x = core(s);
        var i = 0;
        while off + i < n {
            out[off + i] = inp[off + i] ^ ((x[i / 4] >> (8 * (i % 4))) as! u8);
            i++;
        }
    }
}
