// Certificate chain validation (RFC 5280 basics, RFC 6125 names): builds a path from the server's chain to a trust
// anchor, checking signatures, validity dates, CA constraints and the server name. Public data only.
namespace chain;
import std;
import .der;
import .x509;
import .rsa;
import .ecdsa;
import .ed25519;
import .sha256;
import .sha512;

/// Why a chain was accepted or refused.
enum Reason {
    Ok,
    Malformed,
    TooLong,
    NameMismatch,
    NotYetValid,
    Expired,
    UnknownIssuer,
    BadSignature,
    NotCa,
    PathLength,
    KeyUsage,
    Unsupported,
}

/// A short description of a Reason.
fn describe(r: Reason) -> const u8[:] {
    if r == Reason.Ok { return "ok"; }
    if r == Reason.Malformed { return "malformed certificate"; }
    if r == Reason.TooLong { return "certificate chain too long"; }
    if r == Reason.NameMismatch { return "certificate is not valid for this server name"; }
    if r == Reason.NotYetValid { return "certificate is not yet valid"; }
    if r == Reason.Expired { return "certificate has expired"; }
    if r == Reason.UnknownIssuer { return "certificate issuer is not trusted"; }
    if r == Reason.BadSignature { return "certificate signature does not verify"; }
    if r == Reason.NotCa { return "issuer is not a certificate authority"; }
    if r == Reason.PathLength { return "path length constraint exceeded"; }
    if r == Reason.KeyUsage { return "certificate key usage does not allow this use"; }
    return "unsupported certificate algorithm";
}

let MAX_CHAIN: i64 = 8;

fn lower(c: u8) -> u8 { return if c >= 'A' && c <= 'Z' { c + 32 } else { c }; }

fn equal_fold(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    for i in a.len { if lower(a[i]) != lower(b[i]) { return false; } }
    return true;
}

// Parses "a.b.c.d" into four bytes; ok is false for anything else.
fn parse_ipv4(host: const u8[:], out: u8[4]&) -> bool {
    var part = 0;
    var digits = 0;
    var n = 0;
    for i in host.len {
        let c = host[i];
        if c == '.' {
            if digits == 0 || n >= 3 { return false; }
            out[n] = part as! u8;
            n++;
            part = 0;
            digits = 0;
        } else if c >= '0' && c <= '9' {
            part = part * 10 + (c - '0');
            digits++;
            if part > 255 || digits > 3 { return false; }
        } else {
            return false;
        }
    }
    if digits == 0 || n != 3 { return false; }
    out[3] = part as! u8;
    return true;
}

/// RFC 6125 matching of a DNS name against a certificate name: case-insensitive, and a leading "*." matches exactly one label.
fn dns_match(pattern: const u8[:], host: const u8[:]) -> bool {
    if pattern.len == 0 || host.len == 0 { return false; }
    if pattern.len > 2 && pattern[0] == '*' && pattern[1] == '.' {
        var dot = -1;
        for i in host.len { if host[i] == '.' { dot = i; break; } }
        if dot <= 0 { return false; }
        return equal_fold(pattern[1..pattern.len], host[dot..host.len]);
    }
    return equal_fold(pattern, host);
}

/// True when the certificate's subjectAltName covers `host` (a dNSName, or an iPAddress for a dotted IPv4 literal).
fn name_matches(c: const x509::Cert&, host: const u8[:]) -> bool {
    var ip: u8[4] = [0; 4];
    let is_ip = parse_ipv4(host, ip);
    var r = der::reader(c.san);
    while !der::empty(r) {
        let e = der::next(r);
        if !r.ok { return false; }
        if e.tag == 0x82 && !is_ip && dns_match(e.content, host) { return true; }
        if e.tag == 0x87 && is_ip && e.content.len == 4 && e.content == ip[..] { return true; }
    }
    return false;
}

fn same_oid(a: const u8[:], b: const u8[:]) -> bool { return a == b; }

// Verifies `cert`'s signature with the issuer's public key.
fn signature_ok(issuer: const x509::Cert&, cert: const x509::Cert&) -> Reason {
    let alg = cert.sig_alg;
    var rsa_bits = 0;
    if same_oid(alg, x509::OID_SHA256_RSA[..]) { rsa_bits = 256; }
    if same_oid(alg, x509::OID_SHA384_RSA[..]) { rsa_bits = 384; }
    if same_oid(alg, x509::OID_SHA512_RSA[..]) { rsa_bits = 512; }
    if rsa_bits != 0 {
        if !same_oid(issuer.spki_alg, x509::OID_RSA_ENCRYPTION[..]) { return Reason.Unsupported; }
        return if rsa::verify_pkcs1(issuer.spki_key, rsa_bits, cert.tbs, cert.signature) { Reason.Ok } else { Reason.BadSignature };
    }
    var hash_bits = 0;
    if same_oid(alg, x509::OID_ECDSA_SHA256[..]) { hash_bits = 256; }
    if same_oid(alg, x509::OID_ECDSA_SHA384[..]) { hash_bits = 384; }
    if same_oid(alg, x509::OID_ECDSA_SHA512[..]) { hash_bits = 512; }
    if hash_bits != 0 {
        let curve = x509::ec_bits(issuer.spki_params);
        if !same_oid(issuer.spki_alg, x509::OID_EC_PUBLIC_KEY[..]) || curve == 0 { return Reason.Unsupported; }
        let d = rsa::digest(hash_bits, cert.tbs);
        return if ecdsa::verify(curve, issuer.spki_key, d[0..rsa::digest_len(hash_bits)], cert.signature) { Reason.Ok } else { Reason.BadSignature };
    }
    if same_oid(alg, x509::OID_ED25519[..]) {
        if !same_oid(issuer.spki_alg, x509::OID_ED25519[..]) { return Reason.Unsupported; }
        return if ed25519::verify(issuer.spki_key, cert.tbs, cert.signature) { Reason.Ok } else { Reason.BadSignature };
    }
    return Reason.Unsupported;
}

fn valid_at(c: const x509::Cert&, now: i64) -> Reason {
    if now < c.not_before { return Reason.NotYetValid; }
    if now > c.not_after { return Reason.Expired; }
    return Reason.Ok;
}

// Checks that `ca` may issue certificates with `below` intermediates between it and the leaf.
fn ca_ok(ca: const x509::Cert&, below: i64, now: i64) -> Reason {
    if !ca.has_basic || !ca.is_ca { return Reason.NotCa; }
    if !x509::can_sign_certs(ca) { return Reason.KeyUsage; }
    if ca.path_len >= 0 && below > ca.path_len { return Reason.PathLength; }
    return valid_at(ca, now);
}

/// Reads the next entry of a list of certificates, each a 3-byte big-endian length followed by its DER.
fn next_entry(list: const u8[:], pos: i64&) -> const u8[:] {
    let none = list[0..0];
    if pos + 3 > list.len { pos = list.len + 1; return none; }
    let n = (list[pos] as i64) * 65536 + (list[pos + 1] as i64) * 256 + (list[pos + 2] as i64);
    if n == 0 || pos + 3 + n > list.len { pos = list.len + 1; return none; }
    let out = list[pos + 3..pos + 3 + n];
    pos += 3 + n;
    return out;
}

// Finds a trust anchor that is exactly this certificate, or that issued it. `result` records the best failure seen.
fn anchored(list: const u8[:], cert: const x509::Cert&, below: i64, now: i64, result: Reason&) -> bool {
    var pos = 0;
    while pos < list.len {
        let der_bytes = next_entry(list, pos);
        if pos > list.len { return false; }
        if der_bytes == cert.der { return true; }
        let a = x509::parse(der_bytes);
        if !a.ok || a.subject != cert.issuer { continue; }
        let ca = ca_ok(a, below, now);
        if ca != Reason.Ok { result = ca; continue; }
        let sig = signature_ok(a, cert);
        if sig == Reason.Ok { return true; }
        result = sig;
    }
    return false;
}

/// Validates the server's certificate chain.
///
/// `peer` is the chain as the server sent it (each certificate as a 3-byte length then DER, the leaf first), `host`
/// the name the client meant to reach, `now` the current time in seconds since the Unix epoch, and `roots` and
/// `extra_roots` two lists of trust anchors in the same layout. The leaf must cover `host` in its subjectAltName and
/// carry no serverAuth-excluding extended key usage; every CA on the path must be a CA with a usable key and path length.
fn verify(peer: const u8[:], host: const u8[:], now: i64, roots: const u8[:], extra_roots: const u8[:]) -> Reason {
    var certs: x509::Cert[..8] = [];
    var pos = 0;
    while pos < peer.len {
        let der_bytes = next_entry(peer, pos);
        if pos > peer.len { return Reason.Malformed; }
        if certs.len >= MAX_CHAIN { return Reason.TooLong; }
        let c = x509::parse(der_bytes);
        if !c.ok { return Reason.Malformed; }
        certs.push(c);
    }
    if certs.len == 0 { return Reason.Malformed; }
    let leaf = certs[0];
    if !name_matches(leaf, host) { return Reason.NameMismatch; }
    if leaf.has_eku && !leaf.eku_server { return Reason.KeyUsage; }
    if leaf.key_usage >= 0 && (leaf.key_usage & 0x80) == 0 { return Reason.KeyUsage; }
    let valid = valid_at(leaf, now);
    if valid != Reason.Ok { return valid; }

    var used: bool[8] = [false; 8];
    used[0] = true;
    var cur = leaf;
    var below = 0;
    var failure = Reason.UnknownIssuer;
    for step in MAX_CHAIN + 1 {
        if anchored(roots, cur, below, now, failure) || anchored(extra_roots, cur, below, now, failure) { return Reason.Ok; }
        var found = false;
        for j in certs.len {
            if used[j] { continue; }
            let cand = certs[j];
            if cand.subject != cur.issuer { continue; }
            let ca = ca_ok(cand, below, now);
            if ca != Reason.Ok { failure = ca; continue; }
            let sig = signature_ok(cand, cur);
            if sig != Reason.Ok { failure = sig; continue; }
            used[j] = true;
            cur = cand;
            below++;
            found = true;
            break;
        }
        if !found { return failure; }
    }
    return Reason.TooLong;
}
