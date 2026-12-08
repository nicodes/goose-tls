// The TLS 1.3 record layer: framing, AEAD protection and unprotection (RFC 8446 section 5).
namespace tls;
import std;

/// TLS_AES_128_GCM_SHA256.
let TLS_AES_128_GCM_SHA256: i64 = 0x1301;
/// TLS_CHACHA20_POLY1305_SHA256.
let TLS_CHACHA20_POLY1305_SHA256: i64 = 0x1303;

let DETAIL_CT_CHANGE_CIPHER_SPEC: i64 = 20;
let DETAIL_CT_ALERT:              i64 = 21;
let DETAIL_CT_HANDSHAKE:          i64 = 22;
let DETAIL_CT_APPLICATION_DATA:   i64 = 23;
let DETAIL_MAX_PLAINTEXT:         i64 = 16384;

// Traffic keys for one direction.
struct DetailKeys {
    active: bool   = false,
    suite:  i64    = 0,
    key:    u8[32] = [0; 32],
    iv:     u8[12] = [0; 12],
    seq:    u64    = 0,
}

fn detail_key_len(suite: i64) -> i64 { return if suite == TLS_AES_128_GCM_SHA256 { 16 } else { 32 }; }

// Installs the keys for a traffic secret.
fn detail_install_keys(keys: DetailKeys&, suite: i64, secret: const u8[:]) {
    let n = detail_key_len(suite);
    var k: u8[32] = [0; 32];
    detail_expand_label(secret, "key", "", k[0..n]);
    var iv: u8[12] = [0; 12];
    detail_expand_label(secret, "iv", "", iv);
    keys.active = true;
    keys.suite = suite;
    keys.key = k;
    keys.iv = iv;
    keys.seq = 0;
}

fn detail_nonce(keys: const DetailKeys&) -> u8[12] {
    var n = keys.iv;
    for i in 8 { n[4 + i] ^= (keys.seq >> (56 - 8 * i)) as! u8; }
    return n;
}

// Appends a plaintext record.
fn detail_plain_record(out: u8[>..]&, content_type: i64, version: i64, payload: const u8[:]) {
    detail_put_u8(out, content_type);
    detail_put_u16(out, version);
    detail_put_u16(out, payload.len);
    out.append(payload);
}

// Appends one protected record carrying `data` (at most 16384 bytes) with the given inner content type.
fn detail_protect(out: u8[>..]&, keys: DetailKeys&, content_type: i64, data: const u8[:]) {
    var inner: u8[>..] = [];
    inner.append(data);
    inner.push(content_type as! u8);
    let total = inner.len + 16;
    var header: u8[5]   = [DETAIL_CT_APPLICATION_DATA as! u8, 3, 3, (total >> 8) as! u8, total as! u8];
    var ct:     u8[>..] = [];
    ct.resize(inner.len, 0);
    let nonce = detail_nonce(keys);
    var tag: u8[16] = [0; 16];
    if keys.suite == TLS_AES_128_GCM_SHA256 {
        tag = aes_gcm::seal(keys.key[0..16], nonce, header, inner, ct);
    } else {
        tag = aead::seal(keys.key, nonce, header, inner, ct);
    }
    keys.seq += 1;
    out.append(header);
    out.append(ct);
    out.append(tag);
}

// Decrypts a protected record body (the bytes after the 5-byte header) into its inner content type and data.
// Returns false when authentication fails or the padding is malformed.
fn detail_unprotect(keys: DetailKeys&, header: const u8[:], body: const u8[:], data: u8[>..]&, content_type: i64&) -> bool {
    if body.len < 17 { return false; }
    let ct = body[0..body.len - 16];
    let tag = body[body.len - 16..body.len];
    var pt: u8[>..] = [];
    pt.resize(ct.len, 0);
    let nonce = detail_nonce(keys);
    var good = false;
    if keys.suite == TLS_AES_128_GCM_SHA256 {
        good = aes_gcm::open(keys.key[0..16], nonce, header, ct, tag, pt);
    } else {
        good = aead::open(keys.key, nonce, header, ct, tag, pt);
    }
    if !good { return false; }
    keys.seq += 1;
    var end = pt.len;
    while end > 0 && pt[end - 1] == 0 { end -= 1; }
    if end == 0 { return false; }
    content_type = pt[end - 1];
    data.clear();
    data.append(pt[0..end - 1]);
    return true;
}
