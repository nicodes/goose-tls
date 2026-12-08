// The TLS 1.3 key schedule for SHA-256 cipher suites (RFC 8446 section 7.1).
namespace tls;
import std;

let DETAIL_ZERO32: u8[32] = [0; 32];

// HKDF-Expand-Label(secret, label, context, out.len): out is filled.
fn detail_expand_label(secret: const u8[:], label: const u8[:], context: const u8[:], out: u8[:]) {
    var info: u8[>..] = [];
    detail_put_u16(info, out.len);
    detail_put_u8(info, 6 + label.len);
    info.append("tls13 ");
    info.append(label);
    detail_put_u8(info, context.len);
    info.append(context);
    sha256::hkdf_expand(secret, info, out);
}

// Derive-Secret(secret, label, transcript_hash).
fn detail_derive_secret(secret: const u8[:], label: const u8[:], transcript_hash: const u8[:]) -> u8[32] {
    var out: u8[32] = [0; 32];
    detail_expand_label(secret, label, transcript_hash, out);
    return out;
}

// The hash of the transcript so far, leaving the running hash untouched.
fn detail_snapshot(st: sha256::State) -> u8[32] {
    var copy_of = st;
    return sha256::finish(copy_of);
}

// The finished verify_data for a base key and transcript hash.
fn detail_finished_mac(base_key: const u8[:], transcript_hash: const u8[:]) -> u8[32] {
    var key: u8[32] = [0; 32];
    detail_expand_label(base_key, "finished", "", key);
    return sha256::hmac(key, transcript_hash);
}

// The secret that follows `secret` once `ikm` is mixed in, via the "derived" step (RFC 8446 figure 1).
fn detail_next_secret(secret: const u8[:], ikm: const u8[:]) -> u8[32] {
    let empty_hash = sha256::hash("");
    let derived = detail_derive_secret(secret, "derived", empty_hash);
    return sha256::hkdf_extract(derived, ikm);
}
