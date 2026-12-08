// X.509 certificate parsing (RFC 5280): the fields chain validation needs, as slices into the DER bytes.
namespace x509;
import std;
import .der;

// Object identifiers, as their DER content bytes.
let OID_RSA_ENCRYPTION: u8[9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
let OID_SHA256_RSA:     u8[9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
let OID_SHA384_RSA:     u8[9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];
let OID_SHA512_RSA:     u8[9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d];
let OID_EC_PUBLIC_KEY:  u8[7] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
// The DER of the namedCurve parameter: P-256 (prime256v1) and P-384 (secp384r1).
let PARAMS_P256: u8[10] = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
let PARAMS_P384: u8[7]  = [0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];

/// The curve size (256 or 384) of an EC public key's parameters, or 0 for another curve.
fn ec_bits(params: const u8[:]) -> i64 {
    if params == PARAMS_P256[..] { return 256; }
    if params == PARAMS_P384[..] { return 384; }
    return 0;
}
let OID_ECDSA_SHA256:      u8[8] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
let OID_ECDSA_SHA384:      u8[8] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
let OID_ECDSA_SHA512:      u8[8] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04];
let OID_ED25519:           u8[3] = [0x2b, 0x65, 0x70];
let OID_BASIC_CONSTRAINTS: u8[3] = [0x55, 0x1d, 0x13];
let OID_KEY_USAGE:         u8[3] = [0x55, 0x1d, 0x0f];
let OID_SAN:               u8[3] = [0x55, 0x1d, 0x11];
let OID_EKU:               u8[3] = [0x55, 0x1d, 0x25];
let OID_NAME_CONSTRAINTS:  u8[3] = [0x55, 0x1d, 0x1e];
let OID_SKI:               u8[3] = [0x55, 0x1d, 0x0e];
let OID_AKI:               u8[3] = [0x55, 0x1d, 0x23];
let OID_POLICIES:          u8[3] = [0x55, 0x1d, 0x20];
let OID_CRL_DP:            u8[3] = [0x55, 0x1d, 0x1f];
let OID_AIA:               u8[8] = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01];
let OID_SERVER_AUTH:       u8[8] = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
let OID_ANY_EKU:           u8[4] = [0x55, 0x1d, 0x25, 0x00];

/// A parsed certificate. Every slice points into the DER bytes passed to parse.
struct Cert {
    der:         const u8[:],
    tbs:         const u8[:],
    issuer:      const u8[:],
    subject:     const u8[:],
    spki_alg:    const u8[:],
    spki_params: const u8[:],
    spki_key:    const u8[:],
    sig_alg:     const u8[:],
    signature:   const u8[:],
    san:         const u8[:],
    not_before:  i64  = 0,
    not_after:   i64  = 0,
    has_basic:   bool = false,
    is_ca:       bool = false,
    path_len:    i64  = -1,
    key_usage:   i64  = -1,
    has_eku:     bool = false,
    eku_server:  bool = false,
    ok:          bool = false,
}

/// A Cert with every field empty, over the given bytes.
fn blank(data: const u8[:]) -> Cert {
    let z = data[0..0];
    return Cert { der: data, tbs: z, issuer: z, subject: z, spki_alg: z, spki_params: z, spki_key: z, sig_alg: z, signature: z, san: z };
}

// Days from 1970-01-01 to a civil date (Howard Hinnant's algorithm).
fn days_from_civil(y0: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y0 - 1 } else { y0 };
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
}

fn digits(s: const u8[:], at: i64, n: i64, ok: bool&) -> i64 {
    var v = 0;
    for i in n {
        let c = s[at + i];
        if c < '0' || c > '9' { ok = false; return 0; }
        v = v * 10 + (c - '0');
    }
    return v;
}

/// Seconds since the Unix epoch for a DER UTCTime or GeneralizedTime in the form that RFC 5280 requires (ending in Z).
fn parse_time(t: der::Tlv, ok: bool&) -> i64 {
    let c = t.content;
    var year = 0;
    var at = 0;
    if t.tag == der::UTC_TIME && c.len == 13 {
        let yy = digits(c, 0, 2, ok);
        year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
        at = 2;
    } else if t.tag == der::GENERALIZED_TIME && c.len == 15 {
        year = digits(c, 0, 4, ok);
        at = 4;
    } else {
        ok = false;
        return 0;
    }
    let month = digits(c, at, 2, ok);
    let day = digits(c, at + 2, 2, ok);
    let hour = digits(c, at + 4, 2, ok);
    let minute = digits(c, at + 6, 2, ok);
    let second = digits(c, at + 8, 2, ok);
    if c[c.len - 1] != 'Z' || month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 60 {
        ok = false;
        return 0;
    }
    return days_from_civil(year, month, day) * 86400 + hour * 3600 + minute * 60 + second;
}

fn same(a: const u8[:], b: const u8[:]) -> bool { return a == b; }

/// Parses one DER certificate. The result's ok flag is false when anything is malformed or an unknown critical
/// extension, or a name constraint, is present (name constraints are not supported, so such a chain is refused).
fn parse(data: const u8[:]) -> Cert {
    var c = blank(data);
    var top = der::reader(data);
    let cert = der::expect(top, der::SEQUENCE);
    if !top.ok || !der::empty(top) { return c; }
    var r = der::reader(cert.content);
    let tbs = der::expect(r, der::SEQUENCE);
    let sig_alg = der::expect(r, der::SEQUENCE);
    let sig = der::expect(r, der::BIT_STRING);
    if !r.ok || !der::empty(r) || sig.content.len < 1 || sig.content[0] != 0 { return c; }
    c.tbs = tbs.raw;
    c.signature = sig.content[1..sig.content.len];
    var sr = der::reader(sig_alg.content);
    c.sig_alg = der::expect(sr, der::OID).content;
    if !sr.ok { return c; }

    var t = der::reader(tbs.content);
    var version = 1;
    let first = der::next(t);
    var serial = first;
    if first.tag == 0xa0 {
        var vr = der::reader(first.content);
        let v = der::expect(vr, der::INTEGER);
        if !vr.ok || v.content.len != 1 { return c; }
        version = v.content[0] + 1;
        serial = der::next(t);
    }
    if !t.ok || serial.tag != der::INTEGER || version < 1 || version > 3 { return c; }
    let inner_alg = der::expect(t, der::SEQUENCE);
    let issuer = der::expect(t, der::SEQUENCE);
    let validity = der::expect(t, der::SEQUENCE);
    let subject = der::expect(t, der::SEQUENCE);
    let spki = der::expect(t, der::SEQUENCE);
    if !t.ok || inner_alg.content != sig_alg.content { return c; }
    c.issuer = issuer.raw;
    c.subject = subject.raw;
    var vr2 = der::reader(validity.content);
    var time_ok = true;
    c.not_before = parse_time(der::next(vr2), time_ok);
    c.not_after = parse_time(der::next(vr2), time_ok);
    if !time_ok || !vr2.ok || !der::empty(vr2) { return c; }
    var kr = der::reader(spki.content);
    let alg = der::expect(kr, der::SEQUENCE);
    let key = der::expect(kr, der::BIT_STRING);
    if !kr.ok || !der::empty(kr) || key.content.len < 1 || key.content[0] != 0 { return c; }
    var ar = der::reader(alg.content);
    c.spki_alg = der::expect(ar, der::OID).content;
    c.spki_params = alg.content[ar.pos..alg.content.len];
    c.spki_key = key.content[1..key.content.len];
    if !ar.ok { return c; }

    // Optional issuerUniqueID [1], subjectUniqueID [2], extensions [3].
    while !der::empty(t) {
        let e = der::next(t);
        if !t.ok { return c; }
        if e.tag == 0xa3 {
            if version != 3 { return c; }
            var er = der::reader(e.content);
            let list = der::expect(er, der::SEQUENCE);
            if !er.ok || !der::empty(er) { return c; }
            var lr = der::reader(list.content);
            while !der::empty(lr) {
                let ext = der::expect(lr, der::SEQUENCE);
                if !lr.ok { return c; }
                var xr = der::reader(ext.content);
                let oid = der::expect(xr, der::OID).content;
                var critical = false;
                var val = der::next(xr);
                if val.tag == der::BOOLEAN {
                    if val.content.len != 1 { return c; }
                    critical = val.content[0] != 0;
                    val = der::next(xr);
                }
                if !xr.ok || val.tag != der::OCTET_STRING || !der::empty(xr) { return c; }
                if !parse_extension(c, oid, critical, val.content) { return c; }
            }
        }
    }
    c.ok = true;
    return c;
}

fn empty_tlv() -> der::Tlv {
    let none: const u8[:] = "";
    return der::Tlv { tag: 0, content: none, raw: none };
}

fn parse_extension(c: Cert&, oid: const u8[:], critical: bool, body: const u8[:]) -> bool {
    if same(oid, OID_BASIC_CONSTRAINTS[..]) {
        var r = der::reader(body);
        let seq = der::expect(r, der::SEQUENCE);
        if !r.ok { return false; }
        var sr = der::reader(seq.content);
        c.has_basic = true;
        c.is_ca = false;
        c.path_len = -1;
        if !der::empty(sr) {
            var x = der::next(sr);
            if x.tag == der::BOOLEAN {
                c.is_ca = x.content.len == 1 && x.content[0] != 0;
                if !der::empty(sr) { x = der::next(sr); } else { x = empty_tlv(); }
            }
            if sr.ok && x.tag == der::INTEGER && x.content.len == 1 { c.path_len = x.content[0]; }
        }
        return sr.ok;
    }
    if same(oid, OID_KEY_USAGE[..]) {
        var r = der::reader(body);
        let bits = der::expect(r, der::BIT_STRING);
        if !r.ok || bits.content.len < 2 { return false; }
        // Bit 0 is the most significant bit of the first byte after the unused-bits count.
        var v = bits.content[1] as i64;
        if bits.content.len > 2 { v |= (bits.content[2] as i64) << 8; }
        c.key_usage = v;
        return true;
    }
    if same(oid, OID_SAN[..]) {
        var r = der::reader(body);
        let seq = der::expect(r, der::SEQUENCE);
        if !r.ok { return false; }
        c.san = seq.content;
        return true;
    }
    if same(oid, OID_EKU[..]) {
        var r = der::reader(body);
        let seq = der::expect(r, der::SEQUENCE);
        if !r.ok { return false; }
        c.has_eku = true;
        var lr = der::reader(seq.content);
        while !der::empty(lr) {
            let o = der::expect(lr, der::OID);
            if !lr.ok { return false; }
            if same(o.content, OID_SERVER_AUTH[..]) || same(o.content, OID_ANY_EKU[..]) { c.eku_server = true; }
        }
        return true;
    }
    if same(oid, OID_NAME_CONSTRAINTS[..]) { return false; }
    if same(oid, OID_SKI[..]) || same(oid, OID_AKI[..]) || same(oid, OID_POLICIES[..]) || same(oid, OID_CRL_DP[..]) || same(oid, OID_AIA[..]) {
        return true;
    }
    return !critical;
}

/// True when the certificate's key may sign certificates (keyCertSign, bit 5, if a key usage is present).
fn can_sign_certs(c: const Cert&) -> bool { return c.key_usage < 0 || (c.key_usage & 0x04) != 0; }
