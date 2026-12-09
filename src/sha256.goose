// secret-code
// secret: key, prk, ikm
// SHA-256 (FIPS 180-4), HMAC-SHA256 (RFC 2104) and HKDF-SHA256 (RFC 5869).
namespace sha256;
import std;

let K: u32[64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

struct State { h: u32[8], buf: u8[64], n: i64, total: u64 }

/// Starts an incremental SHA-256 computation.
fn init() -> State {
    return State {
        h:   [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19],
        buf: [0; 64], n: 0, total: 0,
    };
}

// One round: kw is the round constant plus the schedule word; d and h are the two variables it updates.
inline fn round(a: u32, b: u32, c: u32, d: u32&, e: u32, f: u32, g: u32, h: u32&, kw: u32) {
    let t1 = h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + kw;
    d += t1;
    h = t1 + (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
}

fn compress(h: u32[8]&, p: const u8[:], off: i64) {
    var w: u32[64] = [0; 64];
    for i in 16 {
        let j = off + 4 * i;
        w[i] = ((p[j] as u32) << 24) | ((p[j + 1] as u32) << 16) | ((p[j + 2] as u32) << 8) | p[j + 3];
    }
    for i in 16..64 {
        let x = w[i - 15];
        let y = w[i - 2];
        let s0 = rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3);
        let s1 = rotr(y, 17) ^ rotr(y, 19) ^ (y >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    var a = h[0]; var b = h[1]; var c = h[2]; var d = h[3];
    var e = h[4]; var f = h[5]; var g = h[6]; var hh = h[7];
    // Eight rounds per pass with the variables renamed instead of shifted, so no register moves are needed.
    for j in 8 {
        let i = j * 8;
        round(a, b, c, d, e, f, g, hh, K[i] + w[i]);
        round(hh, a, b, c, d, e, f, g, K[i + 1] + w[i + 1]);
        round(g, hh, a, b, c, d, e, f, K[i + 2] + w[i + 2]);
        round(f, g, hh, a, b, c, d, e, K[i + 3] + w[i + 3]);
        round(e, f, g, hh, a, b, c, d, K[i + 4] + w[i + 4]);
        round(d, e, f, g, hh, a, b, c, K[i + 5] + w[i + 5]);
        round(c, d, e, f, g, hh, a, b, K[i + 6] + w[i + 6]);
        round(b, c, d, e, f, g, hh, a, K[i + 7] + w[i + 7]);
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

/// Feeds more bytes into an incremental SHA-256 computation.
fn update(s: State&, data: const u8[:]) {
    var i = 0;
    s.total += data.len as u64;
    if s.n > 0 {
        while s.n < 64 && i < data.len { s.buf[s.n] = data[i]; s.n++; i++; }
        if s.n == 64 { compress(s.h, s.buf, 0); s.n = 0; }
    }
    while i + 64 <= data.len { compress(s.h, data, i); i += 64; }
    while i < data.len { s.buf[s.n] = data[i]; s.n++; i++; }
}

/// Completes an incremental SHA-256 computation and returns the digest.
fn finish(s: State&) -> u8[32] {
    let bits = s.total << 3;
    s.buf[s.n] = 0x80;
    s.n++;
    if s.n > 56 {
        while s.n < 64 { s.buf[s.n] = 0; s.n++; }
        compress(s.h, s.buf, 0);
        s.n = 0;
    }
    while s.n < 56 { s.buf[s.n] = 0; s.n++; }
    for i in 8 { s.buf[56 + i] = (bits >> (56 - 8 * i)) as! u8; }
    compress(s.h, s.buf, 0);
    var out: u8[32] = [0; 32];
    for i in 8 {
        out[4 * i] = (s.h[i] >> 24) as! u8;
        out[4 * i + 1] = (s.h[i] >> 16) as! u8;
        out[4 * i + 2] = (s.h[i] >> 8) as! u8;
        out[4 * i + 3] = s.h[i] as! u8;
    }
    return out;
}

/// SHA-256 of data (FIPS 180-4).
fn hash(data: const u8[:]) -> u8[32] {
    var s = init();
    update(s, data);
    return finish(s);
}

// HMAC-SHA256 as a streaming state: the inner hash, and the outer key pad.
struct Hmac { inner: State, opad: u8[64] }

fn hmac_init(key: const u8[:]) -> Hmac {
    var k: u8[64] = [0; 64];
    if key.len > 64 {
        let d = hash(key);
        for i in 32 { k[i] = d[i]; }
    } else {
        for i in key.len { k[i] = key[i]; }
    }
    var ipad: u8[64] = [0; 64];
    var m = Hmac { inner: init(), opad: [0; 64] };
    for i in 64 { ipad[i] = k[i] ^ 0x36; m.opad[i] = k[i] ^ 0x5c; }
    update(m.inner, ipad);
    return m;
}

fn hmac_update(m: Hmac&, data: const u8[:]) { update(m.inner, data); }

fn hmac_finish(m: Hmac&) -> u8[32] {
    let ih = finish(m.inner);
    var o = init();
    update(o, m.opad);
    update(o, ih);
    return finish(o);
}

/// HMAC-SHA256 of data under key (RFC 2104).
fn hmac(key: const u8[:], data: const u8[:]) -> u8[32] {
    var m = hmac_init(key);
    hmac_update(m, data);
    return hmac_finish(m);
}

// HKDF-Extract(salt, IKM) -> PRK.
/// HKDF-Extract with SHA-256 (RFC 5869): the pseudorandom key for salt and input keying material.
fn hkdf_extract(salt: const u8[:], ikm: const u8[:]) -> u8[32] { return hmac(salt, ikm); }

// HKDF-Expand(PRK, info, L): fills out (L = out.len <= 255 * 32).
/// HKDF-Expand with SHA-256 (RFC 5869): fills out from the pseudorandom key and info.
fn hkdf_expand(prk: const u8[:], info: const u8[:], out: u8[:]) {
    var t: u8[32] = [0; 32];
    var tlen = 0;
    var done = 0;
    var ctr: u8[1] = [0];
    while done < out.len {
        ctr[0] += 1;
        var m = hmac_init(prk);
        hmac_update(m, t[0..tlen]);
        hmac_update(m, info);
        hmac_update(m, ctr);
        t = hmac_finish(m);
        tlen = 32;
        var i = 0;
        while i < 32 && done < out.len { out[done] = t[i]; done++; i++; }
    }
}
