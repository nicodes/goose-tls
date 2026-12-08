// RSA signature verification (RFC 8017): PKCS#1 v1.5 and PSS, for public keys and public messages only.
namespace rsa;
import std;
import .der;
import .mont;
import .sha256;
import .sha512;

/// The digest of data for a SHA-2 size (256, 384 or 512), in the first digest_len bytes.
fn digest(alg: i64, data: const u8[:]) -> u8[64] {
    var out: u8[64] = [0; 64];
    if alg == 256 {
        let d = sha256::hash(data);
        for i in 32 { out[i] = d[i]; }
        return out;
    }
    if alg == 384 { return sha512::hash384(data); }
    return sha512::hash512(data);
}

/// The digest length in bytes for a SHA-2 size.
fn digest_len(alg: i64) -> i64 { return if alg == 256 { 32 } else if alg == 384 { 48 } else { 64 }; }

// s^e mod n for an RSAPublicKey (SEQUENCE { n, e }); returns the encoded message of the modulus length, or empty.
fn raw_verify(spki_key: const u8[:], sig: const u8[:], mod_bits: i64&) -> u8[>..] {
    var none: u8[>..] = [];
    var r = der::reader(spki_key);
    let seq = der::expect(r, der::SEQUENCE);
    var kr = der::reader(seq.content);
    let n_tlv = der::expect(kr, der::INTEGER);
    let e_tlv = der::expect(kr, der::INTEGER);
    if !r.ok || !kr.ok || !der::empty(kr) { return none; }
    let n = der::unsigned_integer(n_tlv, kr);
    let e = der::unsigned_integer(e_tlv, kr);
    if !kr.ok || n.len < 64 || n.len > 512 || (n[n.len - 1] & 1) == 0 || e.len > 4 || e.len == 0 { return none; }
    if sig.len != n.len { return none; }
    var ev: u64 = 0;
    for i in e.len { ev = (ev << 8) | e[i]; }
    if ev < 3 || (ev & 1) == 0 { return none; }
    let limbs = (n.len + 3) / 4;
    let nl = mont::from_be(n, limbs);
    let sl = mont::from_be(sig, limbs);
    if mont::geq(sl, nl) { return none; }
    let ctx = mont::init(nl);
    let m = mont::pow_small(ctx, sl, ev);
    var top = 0;
    var first = n[0];
    while first != 0 { top++; first >>= 1; }
    mod_bits = 8 * (n.len - 1) + top;
    return mont::to_be(m, n.len);
}

let PREFIX_256: u8[19] = [0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20];
let PREFIX_384: u8[19] = [0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30];
let PREFIX_512: u8[19] = [0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40];

fn digest_info_prefix(alg: i64) -> const u8[:] {
    if alg == 256 { return PREFIX_256[..]; }
    if alg == 384 { return PREFIX_384[..]; }
    return PREFIX_512[..];
}

/// Verifies an RSASSA-PKCS1-v1_5 signature over msg with the SHA-2 size `alg` (256, 384 or 512).
/// `spki_key` is the DER RSAPublicKey from a SubjectPublicKeyInfo.
fn verify_pkcs1(spki_key: const u8[:], alg: i64, msg: const u8[:], sig: const u8[:]) -> bool {
    var bits: i64 = 0;
    let em = raw_verify(spki_key, sig, bits);
    if em.len == 0 { return false; }
    let d = digest(alg, msg);
    var want: u8[>..] = [];
    want.push(0);
    want.push(1);
    let prefix = digest_info_prefix(alg);
    let fill = em.len - 3 - prefix.len - digest_len(alg);
    if fill < 8 { return false; }
    for i in fill { want.push(0xff); }
    want.push(0);
    want.append(prefix);
    want.append(d[0..digest_len(alg)]);
    return em[..] == want[..];
}

// MGF1 (RFC 8017 B.2).
fn mgf1(alg: i64, seed: const u8[:], len: i64) -> u8[>..] {
    var out: u8[>..] = [];
    var counter = 0;
    while out.len < len {
        var chunk: u8[>..] = [];
        chunk.append(seed);
        for i in 4 { chunk.push((counter >> (24 - 8 * i)) as! u8); }
        let d = digest(alg, chunk);
        out.append(d[0..digest_len(alg)]);
        counter++;
    }
    out.resize(len, 0);
    return out;
}

/// Verifies an RSASSA-PSS signature (MGF1 with the same hash, salt as long as the digest, as TLS 1.3 requires).
fn verify_pss(spki_key: const u8[:], alg: i64, msg: const u8[:], sig: const u8[:]) -> bool {
    var bits: i64 = 0;
    let em = raw_verify(spki_key, sig, bits);
    if em.len == 0 { return false; }
    let h_len = digest_len(alg);
    let em_bits = bits - 1;
    let em_len = (em_bits + 7) / 8;
    // em has the modulus length; when em_bits is a multiple of 8 the encoded message drops its leading zero byte.
    var enc: u8[>..] = [];
    enc.append(em[em.len - em_len..em.len]);
    if em.len > em_len && em[0] != 0 { return false; }
    if em_len < h_len + h_len + 2 || enc[em_len - 1] != 0xbc { return false; }
    let db_len = em_len - h_len - 1;
    let masked = enc[0..db_len];
    let h = enc[db_len..db_len + h_len];
    let top_zero = 8 * em_len - em_bits;
    if (masked[0] >> (8 - top_zero)) != 0 && top_zero > 0 { return false; }
    let mask = mgf1(alg, h, db_len);
    var db: u8[>..] = [];
    for i in db_len { db.push(masked[i] ^ mask[i]); }
    if top_zero > 0 { db[0] &= 0xff >> top_zero; }
    let pad_len = db_len - h_len - 1;
    for i in pad_len { if db[i] != 0 { return false; } }
    if db[pad_len] != 1 { return false; }
    let salt = db[pad_len + 1..db_len];
    var m2: u8[>..] = [];
    for i in 8 { m2.push(0); }
    let mh = digest(alg, msg);
    m2.append(mh[0..h_len]);
    m2.append(salt);
    let h2 = digest(alg, m2);
    return h2[0..h_len] == h[..];
}
