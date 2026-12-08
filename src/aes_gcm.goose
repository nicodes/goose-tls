// secret-code
// secret: key, rk, st, state, h, hh, z, v, x, y, mask, bit, tag, ks
// AES-128 and AES-GCM (FIPS 197, NIST SP 800-38D) without table lookups or secret-dependent branches.
// The S-box is computed by inversion in GF(2^8) (x^254) plus the affine map, so timing never depends on data.
// It is slow (a few hundred KB/s); it exists for servers that accept only AES-GCM. ChaCha20-Poly1305 is preferred.
namespace aes_gcm;
import std;

// Multiplication in GF(2^8) modulo x^8 + x^4 + x^3 + x + 1, branch-free.
fn gmul(a0: u32, b0: u32) -> u32 {
    var a = a0;
    var b = b0;
    var r: u32 = 0;
    for i in 8 {
        r ^= a & (0 - (b & 1));
        a = ((a << 1) ^ (0x1b & (0 - ((a >> 7) & 1)))) & 0xff;
        b >>= 1;
    }
    return r;
}

fn sbox(x: u32) -> u32 {
    // x^254 = (x^127)^2, with x^(2^k - 1) built up by square-and-multiply.
    var a = x;
    for i in 6 { a = gmul(gmul(a, a), x); }
    let inv = gmul(a, a);
    var s = inv;
    for k in 4 { s ^= ((inv << (k + 1)) | (inv >> (7 - k))) & 0xff; }
    return s ^ 0x63;
}

fn xtime(a: u32) -> u32 { return ((a << 1) ^ (0x1b & (0 - ((a >> 7) & 1)))) & 0xff; }

// Round keys: 11 x 16 bytes.
fn expand_key(key: const u8[:]) -> u8[176] {
    var rk: u8[176] = [0; 176];
    for i in 16 { rk[i] = key[i]; }
    var rcon: u32 = 1;
    for w in 4..44 {
        var t0 = rk[4 * (w - 1)] as u32;
        var t1 = rk[4 * (w - 1) + 1] as u32;
        var t2 = rk[4 * (w - 1) + 2] as u32;
        var t3 = rk[4 * (w - 1) + 3] as u32;
        if w % 4 == 0 {  // public: position in the schedule
            let u = t0;
            t0 = sbox(t1) ^ rcon;
            t1 = sbox(t2);
            t2 = sbox(t3);
            t3 = sbox(u);
            rcon = xtime(rcon);
        }
        rk[4 * w] = (rk[4 * (w - 4)] ^ t0) as! u8;
        rk[4 * w + 1] = (rk[4 * (w - 4) + 1] ^ t1) as! u8;
        rk[4 * w + 2] = (rk[4 * (w - 4) + 2] ^ t2) as! u8;
        rk[4 * w + 3] = (rk[4 * (w - 4) + 3] ^ t3) as! u8;
    }
    return rk;
}

fn encrypt_block(rk: const u8[:], inp: const u8[:]) -> u8[16] {
    var st: u8[16] = [0; 16];
    for i in 16 { st[i] = inp[i] ^ rk[i]; }
    for round in 1..11 {
        var t: u8[16] = [0; 16];
        // SubBytes and ShiftRows together: byte (row r, column c) moves to column c - r.
        for c in 4 {
            for r in 4 { t[4 * c + r] = sbox(st[4 * ((c + r) & 3) + r]) as! u8; }
        }
        if round < 10 {  // public: round number
            for c in 4 {
                let a0 = t[4 * c] as u32;
                let a1 = t[4 * c + 1] as u32;
                let a2 = t[4 * c + 2] as u32;
                let a3 = t[4 * c + 3] as u32;
                st[4 * c] = (xtime(a0) ^ (xtime(a1) ^ a1) ^ a2 ^ a3) as! u8;
                st[4 * c + 1] = (a0 ^ xtime(a1) ^ (xtime(a2) ^ a2) ^ a3) as! u8;
                st[4 * c + 2] = (a0 ^ a1 ^ xtime(a2) ^ (xtime(a3) ^ a3)) as! u8;
                st[4 * c + 3] = ((xtime(a0) ^ a0) ^ a1 ^ a2 ^ xtime(a3)) as! u8;
            }
        } else {
            st = t;
        }
        for i in 16 { st[i] ^= rk[16 * round + i]; }
    }
    return st;
}

fn load_be64(b: const u8[:], o: i64) -> u64 {
    var v: u64 = 0;
    for i in 8 { v = (v << 8) | b[o + i]; }
    return v;
}

fn store_be64(b: u8[:], o: i64, v: u64) {
    for i in 8 { b[o + i] = (v >> (56 - 8 * i)) as! u8; }
}

// Y = (Y xor blk) * H in GF(2^128), as in SP 800-38D, bit by bit with masks.
fn ghash_block(y: u64[2]&, h: const u64[:], blk: const u8[:], o: i64) {
    let x_hi = y[0] ^ load_be64(blk, o);
    let x_lo = y[1] ^ load_be64(blk, o + 8);
    var z_hi: u64 = 0;
    var z_lo: u64 = 0;
    var v_hi = h[0];
    var v_lo = h[1];
    for i in 128 {
        let bit = if i < 64 { (x_hi >> (63 - i)) & 1 } else { (x_lo >> (127 - i)) & 1 };  // public choice of word
        let mask = 0 - bit;
        z_hi ^= v_hi & mask;
        z_lo ^= v_lo & mask;
        let lsb = v_lo & 1;
        v_lo = (v_lo >> 1) | (v_hi << 63);
        v_hi = (v_hi >> 1) ^ (0xe100000000000000 & (0 - lsb));
    }
    y[0] = z_hi;
    y[1] = z_lo;
}

fn ghash_bytes(y: u64[2]&, h: const u64[:], data: const u8[:]) {
    var i = 0;
    while i + 16 <= data.len {
        ghash_block(y, h, data, i);
        i += 16;
    }
    if i < data.len {
        var last: u8[16] = [0; 16];
        for j in data.len - i { last[j] = data[i + j]; }
        ghash_block(y, h, last, 0);
    }
}

fn inc32(ctr: u8[16]&) {
    var c = (ctr[12] as u32) << 24 | (ctr[13] as u32) << 16 | (ctr[14] as u32) << 8 | ctr[15];
    c += 1;
    ctr[12] = (c >> 24) as! u8;
    ctr[13] = (c >> 16) as! u8;
    ctr[14] = (c >> 8) as! u8;
    ctr[15] = c as! u8;
}

fn ctr_xor(rk: const u8[:], ctr0: const u8[:], inp: const u8[:], out: u8[:]) {
    var ctr: u8[16] = [0; 16];
    for i in 16 { ctr[i] = ctr0[i]; }
    var i = 0;
    while i < inp.len {
        inc32(ctr);
        let ks = encrypt_block(rk, ctr);
        var j = 0;
        while j < 16 && i + j < inp.len {
            out[i + j] = inp[i + j] ^ ks[j];
            j++;
        }
        i += 16;
    }
}

fn tag_of(rk: const u8[:], nonce: const u8[:], aad: const u8[:], ct: const u8[:]) -> u8[16] {
    let zero: u8[16] = [0; 16];
    let hb = encrypt_block(rk, zero);
    var h: u64[2] = [load_be64(hb, 0), load_be64(hb, 8)];
    var y: u64[2] = [0; 2];
    ghash_bytes(y, h, aad);
    ghash_bytes(y, h, ct);
    var lens: u8[16] = [0; 16];
    store_be64(lens, 0, (aad.len as u64) * 8);
    store_be64(lens, 8, (ct.len as u64) * 8);
    ghash_block(y, h, lens, 0);
    var j0: u8[16] = [0; 16];
    for i in 12 { j0[i] = nonce[i]; }
    j0[15] = 1;
    let ek = encrypt_block(rk, j0);
    var tag: u8[16] = [0; 16];
    store_be64(tag, 0, y[0]);
    store_be64(tag, 8, y[1]);
    for i in 16 { tag[i] ^= ek[i]; }
    return tag;
}

/// AEAD_AES_128_GCM encryption (RFC 5116): key 16 bytes, nonce 12 bytes; writes ct and returns the 16-byte tag.
fn seal(key: const u8[:], nonce: const u8[:], aad: const u8[:], pt: const u8[:], ct: u8[:]) -> u8[16] {
    let rk = expand_key(key);
    var j0: u8[16] = [0; 16];
    for i in 12 { j0[i] = nonce[i]; }
    j0[15] = 1;
    ctr_xor(rk, j0, pt, ct);
    return tag_of(rk, nonce, aad, ct);
}

/// AEAD_AES_128_GCM decryption: checks the tag in constant time, then writes pt; false leaves pt unwritten.
fn open(key: const u8[:], nonce: const u8[:], aad: const u8[:], ct: const u8[:], tg: const u8[:], pt: u8[:]) -> bool {
    let rk = expand_key(key);
    let t = tag_of(rk, nonce, aad, ct);
    var d: u64 = 0;
    for i in 16 { d |= t[i] ^ tg[i]; }
    if ((d - 1) >> 63) == 0 { return false; }
    var j0: u8[16] = [0; 16];
    for i in 12 { j0[i] = nonce[i]; }
    j0[15] = 1;
    ctr_xor(rk, j0, ct, pt);
    return true;
}

/// AES-128 single-blk encryption (FIPS 197), used by tests and the GCM implementation.
fn encrypt(key: const u8[:], blk: const u8[:]) -> u8[16] {
    let rk = expand_key(key);
    return encrypt_block(rk, blk);
}
