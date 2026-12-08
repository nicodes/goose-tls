// secret-code
// secret: h, r, spad
// Poly1305 (RFC 8439 section 2.5), with five 26-bit limbs in u64 (no 128-bit
// type needed: every product is below 2^58). Branch-free on secret data.
namespace poly1305;

let M: u64 = 0x3ffffff;

struct State {
    r:   u64[5], h: u64[5], spad: u32[4],
    buf: u8[16], n: i64,
}

inline fn le32(b: const u8[:], o: i64) -> u64 {
    return b[o] | ((b[o + 1] as u64) << 8) | ((b[o + 2] as u64) << 16) | ((b[o + 3] as u64) << 24);
}

fn init(key: const u8[:]) -> State {
    var st = State { r: [0; 5], h: [0; 5], spad: [0; 4], buf: [0; 16], n: 0 };
    // r with the RFC's clamping folded into the masks.
    st.r[0] = le32(key, 0) & 0x3ffffff;
    st.r[1] = (le32(key, 3) >> 2) & 0x3ffff03;
    st.r[2] = (le32(key, 6) >> 4) & 0x3ffc0ff;
    st.r[3] = (le32(key, 9) >> 6) & 0x3f03fff;
    st.r[4] = (le32(key, 12) >> 8) & 0x00fffff;
    for i in 4 { st.spad[i] = le32(key, 16 + 4 * i) as! u32; }
    return st;
}

// Absorbs whole 16-byte blocks of m from off; hibit is 1 << 24 for a full
// block and 0 for the padded final one.
fn blocks(st: State&, m: const u8[:], off0: i64, nblocks: i64, hibit: u64) {
    let r0 = st.r[0]; let r1 = st.r[1]; let r2 = st.r[2]; let r3 = st.r[3]; let r4 = st.r[4];
    let s1 = r1 * 5; let s2 = r2 * 5; let s3 = r3 * 5; let s4 = r4 * 5;
    var h0 = st.h[0]; var h1 = st.h[1]; var h2 = st.h[2]; var h3 = st.h[3]; var h4 = st.h[4];
    var off = off0;
    for b in nblocks {
        h0 += le32(m, off) & M;
        h1 += (le32(m, off + 3) >> 2) & M;
        h2 += (le32(m, off + 6) >> 4) & M;
        h3 += (le32(m, off + 9) >> 6) & M;
        h4 += (le32(m, off + 12) >> 8) | hibit;
        let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        var d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        var d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        var d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        var d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;
        var c = d0 >> 26; h0 = d0 & M;
        d1 += c; c = d1 >> 26; h1 = d1 & M;
        d2 += c; c = d2 >> 26; h2 = d2 & M;
        d3 += c; c = d3 >> 26; h3 = d3 & M;
        d4 += c; c = d4 >> 26; h4 = d4 & M;
        h0 += c * 5; c = h0 >> 26; h0 &= M;
        h1 += c;
        off += 16;
    }
    st.h = [h0, h1, h2, h3, h4];
}

fn update(st: State&, m: const u8[:]) {
    var i = 0;
    if st.n > 0 {
        while st.n < 16 && i < m.len { st.buf[st.n] = m[i]; st.n++; i++; }
        if st.n < 16 { return; }
        blocks(st, st.buf, 0, 1, 1 << 24);
        st.n = 0;
    }
    let nb = (m.len - i) / 16;
    if nb > 0 { blocks(st, m, i, nb, 1 << 24); i += 16 * nb; }
    while i < m.len { st.buf[st.n] = m[i]; st.n++; i++; }
}

// Zero bytes up to the next multiple of 16, as the AEAD's pad16 needs.
fn pad16(st: State&) {
    if st.n > 0 {
        while st.n < 16 { st.buf[st.n] = 0; st.n++; }
        blocks(st, st.buf, 0, 1, 1 << 24);
        st.n = 0;
    }
}

fn finish(st: State&) -> u8[16] {
    if st.n > 0 {
        st.buf[st.n] = 1;
        var j = st.n + 1;
        while j < 16 { st.buf[j] = 0; j++; }
        blocks(st, st.buf, 0, 1, 0);
    }
    return reduce(st);
}

// The branch-free end of Poly1305: full reduction of h modulo 2^130 - 5, then h + pad mod 2^128.
fn reduce(st: State&) -> u8[16] {
    var h0 = st.h[0]; var h1 = st.h[1]; var h2 = st.h[2]; var h3 = st.h[3]; var h4 = st.h[4];
    var c = h1 >> 26; h1 &= M;
    h2 += c; c = h2 >> 26; h2 &= M;
    h3 += c; c = h3 >> 26; h3 &= M;
    h4 += c; c = h4 >> 26; h4 &= M;
    h0 += c * 5; c = h0 >> 26; h0 &= M;
    h1 += c;
    // g = h + 5 - 2^130; keep it when it does not go negative.
    var g0 = h0 + 5; c = g0 >> 26; g0 &= M;
    var g1 = h1 + c; c = g1 >> 26; g1 &= M;
    var g2 = h2 + c; c = g2 >> 26; g2 &= M;
    var g3 = h3 + c; c = g3 >> 26; g3 &= M;
    var g4 = h4 + c - (1 << 26);
    let mask: u64 = (g4 >> 63) - 1;          // all ones when h >= p
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    let nm = ~mask;
    h0 = (h0 & nm) | g0; h1 = (h1 & nm) | g1; h2 = (h2 & nm) | g2;
    h3 = (h3 & nm) | g3; h4 = (h4 & nm) | g4;
    // h mod 2^128, then + pad.
    let w0 = (h0 | (h1 << 26)) & 0xffffffff;
    let w1 = ((h1 >> 6) | (h2 << 20)) & 0xffffffff;
    let w2 = ((h2 >> 12) | (h3 << 14)) & 0xffffffff;
    let w3 = ((h3 >> 18) | (h4 << 8)) & 0xffffffff;
    var f:   u64    = w0 + st.spad[0];
    var out: u8[16] = [0; 16];
    let o0 = f; f = w1 + st.spad[1] + (f >> 32);
    let o1 = f; f = w2 + st.spad[2] + (f >> 32);
    let o2 = f; f = w3 + st.spad[3] + (f >> 32);
    let o3 = f;
    let ws: u64[4] = [o0, o1, o2, o3];
    for i in 4 {
        for k in 4 { out[4 * i + k] = (ws[i] >> (8 * k)) as! u8; }
    }
    return out;
}

/// Poly1305 one-time authenticator (RFC 8439) of msg under a 32-byte key.
fn mac(key: const u8[:], m: const u8[:]) -> u8[16] {
    var st = init(key);
    update(st, m);
    return finish(st);
}
