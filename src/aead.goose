// secret-code
// secret: key, otk
// AEAD_CHACHA20_POLY1305 (RFC 8439 section 2.8) and constant-time compare.
namespace aead;
import .chacha;
import .poly1305;

// 1 when a and b are equal, 0 otherwise; time depends only on the length.
/// Constant-time equality: 1 when a and b are equal, 0 otherwise.
fn ct_eq(a: const u8[:], b: const u8[:]) -> u64 {
    var d: u64 = 0;
    for i in a.len { d |= a[i] ^ b[i]; }
    // d is 0..255: (d - 1) >> 63 is 1 only for d == 0.
    return (d - 1) >> 63;
}

fn le64(st: poly1305::State&, v: u64) {
    var b: u8[8] = [0; 8];
    for i in 8 { b[i] = (v >> (8 * i)) as! u8; }
    poly1305::update(st, b);
}

fn tag(otk: const u8[:], aad: const u8[:], ct: const u8[:]) -> u8[16] {
    var st = poly1305::init(otk);
    poly1305::update(st, aad);
    poly1305::pad16(st);
    poly1305::update(st, ct);
    poly1305::pad16(st);
    le64(st, aad.len as u64);
    le64(st, ct.len as u64);
    return poly1305::finish(st);
}

// Encrypts pt into ct (same length) and returns the 16-byte tag.
/// AEAD_CHACHA20_POLY1305 encryption (RFC 8439): writes the ciphertext into ct and returns the 16-byte tag.
fn seal(key: const u8[:], nonce: const u8[:], aad: const u8[:], pt: const u8[:], ct: u8[:]) -> u8[16] {
    let otk = chacha::block_bytes(key, 0, nonce);
    chacha::xor(key, 1, nonce, pt, ct);
    return tag(otk[0..32], aad, ct);
}

// Checks the tag in constant time, then decrypts; false leaves pt unwritten.
/// AEAD_CHACHA20_POLY1305 decryption: checks the tag in constant time, then writes the plaintext; false leaves pt unwritten.
fn open(key: const u8[:], nonce: const u8[:], aad: const u8[:], ct: const u8[:], tg: const u8[:], pt: u8[:]) -> bool {
    let otk = chacha::block_bytes(key, 0, nonce);
    let t = tag(otk[0..32], aad, ct);
    if ct_eq(t, tg) == 0 { return false; }
    chacha::xor(key, 1, nonce, ct, pt);
    return true;
}
