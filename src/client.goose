// The TLS 1.3 client handshake state machine. Sans-IO: the caller feeds received bytes in with read_tls and
// takes the bytes to send out with write_tls. Nothing here touches a socket.
namespace tls;
import std;

let DETAIL_EXT_SERVER_NAME:            i64 = 0;
let DETAIL_EXT_SUPPORTED_GROUPS:       i64 = 10;
let DETAIL_EXT_SIGNATURE_ALGORITHMS:   i64 = 13;
let DETAIL_EXT_ALPN:                   i64 = 16;
let DETAIL_EXT_PSK_KEY_EXCHANGE_MODES: i64 = 45;
let DETAIL_EXT_SUPPORTED_VERSIONS:     i64 = 43;
let DETAIL_EXT_KEY_SHARE:              i64 = 51;
let DETAIL_EXT_RECORD_SIZE_LIMIT:      i64 = 28;
let DETAIL_EXT_SESSION_TICKET:         i64 = 35;
let DETAIL_EXT_RENEGOTIATION_INFO:     i64 = 0xff01;

let DETAIL_HS_CLIENT_HELLO:         i64 = 1;
let DETAIL_HS_SERVER_HELLO:         i64 = 2;
let DETAIL_HS_NEW_SESSION_TICKET:   i64 = 4;
let DETAIL_HS_ENCRYPTED_EXTENSIONS: i64 = 8;
let DETAIL_HS_CERTIFICATE:          i64 = 11;
let DETAIL_HS_CERTIFICATE_REQUEST:  i64 = 13;
let DETAIL_HS_CERTIFICATE_VERIFY:   i64 = 15;
let DETAIL_HS_FINISHED:             i64 = 20;
let DETAIL_HS_KEY_UPDATE:           i64 = 24;

let DETAIL_HELLO_RETRY_REQUEST_RANDOM: u8[32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

/// What a client offers in its ClientHello and how it treats the server's certificate.
struct Config {
    /// Cipher suites in preference order: TLS_CHACHA20_POLY1305_SHA256 and TLS_AES_128_GCM_SHA256 are supported.
    cipher_suites: i64[..8] = [],
    /// Supported groups (only 0x001d, x25519, can be negotiated).
    groups: i64[..16] = [],
    /// Signature schemes offered for the server's CertificateVerify.
    signature_schemes: i64[..32] = [],
    /// The extensions to send, by extension type, in order.
    extensions: i64[..24] = [],
    /// Application protocols for ALPN, comma separated, such as "h2,http/1.1"; empty to omit.
    alpn: u8[..128] = [],
    /// psk_key_exchange_modes values to send (1 is psk_dhe_ke).
    psk_modes: i64[..4] = [],
    /// The record_size_limit value to send when that extension is listed.
    record_size_limit: i64 = 16385,
    /// Send a 32-byte legacy session id and a dummy change_cipher_spec record before the client Finished, as middleboxes expect.
    compatibility_mode: bool = false,
    /// The current time in seconds since the Unix epoch, for certificate validity dates. Required unless verification is skipped.
    now: i64 = 0,
    /// Trust Mozilla's bundled root certificates (see client_add_trust_anchor for more).
    bundled_roots: bool = true,
    /// Keep the server's certificate chain after the handshake so peer_certificates can return it. Off by default: the
    /// chain is several kilobytes per connection that nothing else needs once it has been verified.
    keep_peer_certificates: bool = false,
    /// Skip checking the server's certificate chain and signature. Insecure: only for protocol tests.
    insecure_skip_certificate_verification: bool = false,
}

/// The default configuration: ChaCha20-Poly1305 and AES-128-GCM, x25519, and the usual extensions.
fn config_default() -> Config {
    var c = Config {};
    c.cipher_suites.push(TLS_CHACHA20_POLY1305_SHA256);
    c.cipher_suites.push(TLS_AES_128_GCM_SHA256);
    c.groups.push(0x001d);
    for s in [0x0403, 0x0503, 0x0804, 0x0805, 0x0806, 0x0807] { c.signature_schemes.push(s); }
    for e in [DETAIL_EXT_SERVER_NAME, DETAIL_EXT_SUPPORTED_GROUPS, DETAIL_EXT_SIGNATURE_ALGORITHMS, DETAIL_EXT_SUPPORTED_VERSIONS, DETAIL_EXT_KEY_SHARE, DETAIL_EXT_PSK_KEY_EXCHANGE_MODES, DETAIL_EXT_ALPN] {
        c.extensions.push(e);
    }
    c.psk_modes.push(1);
    return c;
}

enum DetailState {
    WaitServerHello,
    WaitEncryptedExtensions,
    WaitCertificate,
    WaitCertificateVerify,
    WaitFinished,
    Connected,
    Failed,
}

/// A client connection: feed received bytes to read_tls, send what write_tls returns. Declare it as a local or
/// global `var conn = ClientConnection { .. };` and start it with client_init.
root struct ClientConnection {
    config:             Config        = Config {},
    server_name:        u8[..255]     = [],
    state:              DetailState   = DetailState.WaitServerHello,
    suite:              i64           = 0,
    inbuf:              u8[>..]       = [],
    hs_buf:             u8[>..]       = [],
    outbuf:             u8[>..]       = [],
    app_in:             u8[>..]       = [],
    transcript:         sha256::State = sha256::init(),
    client_random:      u8[32]        = [0; 32],
    session_id:         u8[..32]      = [],
    kx_secret:          u8[32]        = [0; 32],
    handshake_secret:   u8[32]        = [0; 32],
    client_hs_secret:   u8[32]        = [0; 32],
    server_hs_secret:   u8[32]        = [0; 32],
    client_ap_secret:   u8[32]        = [0; 32],
    server_ap_secret:   u8[32]        = [0; 32],
    read_keys:          DetailKeys    = DetailKeys {},
    write_keys:         DetailKeys    = DetailKeys {},
    kept_certs:         u8[>..]       = [],
    extra_roots:        u8[>..]       = [],
    verify_scheme:      i64           = 0,
    verify_sig:         u8[..1024]    = [],
    verify_hash:        u8[32]        = [0; 32],
    alpn_selected:      u8[..255]     = [],
    peer_closed_notify: bool          = false,
    error:              Error         = Error {},
    out_pos:            i64           = 0,
    out_sent:           i64           = 0,
    tx:                 u8[4096]      = [0; 4096],
    rx:                 u8[8192]      = [0; 8192],
}

fn detail_sni(out: u8[>..]&, name: const u8[:]) {
    let a = detail_begin_len(out, 2);
    detail_put_u8(out, 0);
    let b = detail_begin_len(out, 2);
    out.append(name);
    detail_end_len(out, b, 2);
    detail_end_len(out, a, 2);
}

fn detail_build_client_hello(conn: ClientConnection&, random: const u8[:]) -> u8[>..] {
    var m: u8[>..] = [];
    detail_put_u8(m, DETAIL_HS_CLIENT_HELLO);
    let hs_len = detail_begin_len(m, 3);
    detail_put_u16(m, 0x0303);
    m.append(random[0..32]);
    if conn.config.compatibility_mode {
        detail_put_u8(m, 32);
        m.append(conn.session_id);
    } else {
        detail_put_u8(m, 0);
    }
    detail_put_u16(m, conn.config.cipher_suites.len * 2);
    for s in conn.config.cipher_suites { detail_put_u16(m, s); }
    detail_put_u8(m, 1);
    detail_put_u8(m, 0);
    let ext_len = detail_begin_len(m, 2);
    for ext in conn.config.extensions {
        if ext == DETAIL_EXT_ALPN && conn.config.alpn.len == 0 { continue; }   // an empty protocol list is malformed
        detail_put_u16(m, ext);
        let body = detail_begin_len(m, 2);
        if ext == DETAIL_EXT_SERVER_NAME {
            detail_sni(m, conn.server_name);
        } else if ext == DETAIL_EXT_SUPPORTED_GROUPS {
            detail_put_u16(m, conn.config.groups.len * 2);
            for g in conn.config.groups { detail_put_u16(m, g); }
        } else if ext == DETAIL_EXT_SIGNATURE_ALGORITHMS {
            detail_put_u16(m, conn.config.signature_schemes.len * 2);
            for s in conn.config.signature_schemes { detail_put_u16(m, s); }
        } else if ext == DETAIL_EXT_SUPPORTED_VERSIONS {
            detail_put_u8(m, 2);
            detail_put_u16(m, 0x0304);
        } else if ext == DETAIL_EXT_KEY_SHARE {
            let pub = x25519::base(conn.kx_secret);
            detail_put_u16(m, 36);
            detail_put_u16(m, 0x001d);
            detail_put_u16(m, 32);
            m.append(pub);
        } else if ext == DETAIL_EXT_PSK_KEY_EXCHANGE_MODES {
            detail_put_u8(m, conn.config.psk_modes.len);
            for p in conn.config.psk_modes { detail_put_u8(m, p); }
        } else if ext == DETAIL_EXT_ALPN {
            let list = detail_begin_len(m, 2);
            var start = 0;
            let a = conn.config.alpn;
            for i in a.len + 1 {
                if i == a.len || a[i] == ',' {
                    detail_put_u8(m, i - start);
                    m.append(a[start..i]);
                    start = i + 1;
                }
            }
            detail_end_len(m, list, 2);
        } else if ext == DETAIL_EXT_RENEGOTIATION_INFO {
            detail_put_u8(m, 0);
        } else if ext == DETAIL_EXT_RECORD_SIZE_LIMIT {
            detail_put_u16(m, conn.config.record_size_limit);
        }
        // session_ticket (35) is an empty extension.
        detail_end_len(m, body, 2);
    }
    detail_end_len(m, ext_len, 2);
    detail_end_len(m, hs_len, 3);
    return m;
}

/// Starts a client connection to `server_name` in `c`. `random` holds 64 bytes from a cryptographically secure
/// source: the 32-byte ClientHello random, then the 32-byte X25519 secret; compatibility mode needs 32 more for the
/// session id. The ClientHello is queued for write_tls straight away.
fn client_init(c: ClientConnection&, config: Config, server_name: const u8[:], random: const u8[:]) -> Error {
    c.config = config;
    if random.len < 64 || (config.compatibility_mode && random.len < 96) {
        return detail_error(ErrorKind.InvalidInput, "random must hold 64 bytes (96 in compatibility mode)");
    }
    if config.cipher_suites.len == 0 { return detail_error(ErrorKind.InvalidInput, "no cipher suites"); }
    if config.now == 0 && !config.insecure_skip_certificate_verification {
        return detail_error(ErrorKind.CertificateNotVerified, "set Config.now to the current Unix time");
    }
    if server_name.len > 255 { return detail_error(ErrorKind.InvalidInput, "server name too long"); }
    if server_name.len == 0 && !config.insecure_skip_certificate_verification {
        return detail_error(ErrorKind.InvalidInput, "a server name is required to verify the certificate");
    }
    c.server_name.append(server_name);
    for i in 32 { c.client_random[i] = random[i]; }
    for i in 32 { c.kx_secret[i] = random[32 + i]; }
    if config.compatibility_mode { c.session_id.append(random[64..96]); }
    let hello = detail_build_client_hello(c, random);
    sha256::update(c.transcript, hello);
    detail_plain_record(c.outbuf, DETAIL_CT_HANDSHAKE, 0x0301, hello);
    return Error {};
}

// Queues an alert and fails the connection.
fn detail_fail(c: ClientConnection&, kind: ErrorKind, detail: const u8[:], alert: i64) -> Error {
    if c.state != DetailState.Failed {
        let body: u8[2] = [2, alert as! u8];
        if c.write_keys.active {
            detail_protect(c.outbuf, c.write_keys, DETAIL_CT_ALERT, body);
        } else {
            detail_plain_record(c.outbuf, DETAIL_CT_ALERT, 0x0303, body);
        }
    }
    c.state = DetailState.Failed;
    c.error = detail_error(kind, detail);
    return c.error;
}

fn detail_install_handshake_keys(c: ClientConnection&, shared: const u8[:]) {
    c.handshake_secret = detail_next_secret(sha256::hkdf_extract(DETAIL_ZERO32, DETAIL_ZERO32), shared);
    let h = detail_snapshot(c.transcript);
    c.client_hs_secret = detail_derive_secret(c.handshake_secret, "c hs traffic", h);
    c.server_hs_secret = detail_derive_secret(c.handshake_secret, "s hs traffic", h);
    detail_install_keys(c.read_keys, c.suite, c.server_hs_secret);
    detail_install_keys(c.write_keys, c.suite, c.client_hs_secret);
}

fn detail_suite_offered(c: ClientConnection&, suite: i64) -> bool {
    for s in c.config.cipher_suites { if s == suite { return true; } }
    return false;
}

fn detail_server_hello(c: ClientConnection&, msg: const u8[:]) -> Error {
    var r = detail_reader(msg[4..msg.len]);
    if detail_get_u16(r) != 0x0303 { return detail_fail(c, ErrorKind.Decode, "ServerHello legacy_version", 47); }
    let random = detail_get_bytes(r, 32);
    if random == DETAIL_HELLO_RETRY_REQUEST_RANDOM[..] {
        return detail_fail(c, ErrorKind.Unsupported, "HelloRetryRequest is not supported", 40);
    }
    let sid_len = detail_get_u8(r);
    let sid = detail_get_bytes(r, sid_len);
    let suite = detail_get_u16(r);
    let compression = detail_get_u8(r);
    if !r.ok || compression != 0 { return detail_fail(c, ErrorKind.Decode, "ServerHello", 50); }
    if sid != c.session_id[..] { return detail_fail(c, ErrorKind.Decode, "ServerHello session id echo", 47); }
    if !detail_suite_offered(c, suite) || (suite != TLS_AES_128_GCM_SHA256 && suite != TLS_CHACHA20_POLY1305_SHA256) {
        return detail_fail(c, ErrorKind.Unsupported, "cipher suite not offered or not supported", 47);
    }
    let ext_total = detail_get_u16(r);
    var er = detail_reader(detail_get_bytes(r, ext_total));
    if !r.ok || detail_left(r) != 0 { return detail_fail(c, ErrorKind.Decode, "ServerHello extensions", 50); }
    var version_ok = false;
    var share = msg[0..0];
    while detail_left(er) > 0 {
        let typ = detail_get_u16(er);
        let len = detail_get_u16(er);
        let data = detail_get_bytes(er, len);
        if !er.ok { return detail_fail(c, ErrorKind.Decode, "ServerHello extension", 50); }
        if typ == DETAIL_EXT_SUPPORTED_VERSIONS {
            if data.len != 2 || data[0] != 3 || data[1] != 4 { return detail_fail(c, ErrorKind.Unsupported, "not TLS 1.3", 70); }
            version_ok = true;
        } else if typ == DETAIL_EXT_KEY_SHARE {
            var kr = detail_reader(data);
            let group = detail_get_u16(kr);
            let klen = detail_get_u16(kr);
            share = detail_get_bytes(kr, klen);
            if !kr.ok || group != 0x001d || share.len != 32 { return detail_fail(c, ErrorKind.Unsupported, "key share group", 47); }
        } else {
            return detail_fail(c, ErrorKind.UnexpectedMessage, "unsolicited ServerHello extension", 110);
        }
    }
    if !version_ok || share.len != 32 { return detail_fail(c, ErrorKind.Decode, "ServerHello lacks version or key share", 109); }
    c.suite = suite;
    let shared = x25519::scalarmult(c.kx_secret, share);
    var all_zero: u8 = 0;
    for i in 32 { all_zero |= shared[i]; }
    if all_zero == 0 { return detail_fail(c, ErrorKind.BadKeyExchange, "all-zero shared secret", 47); }
    sha256::update(c.transcript, msg);
    detail_install_handshake_keys(c, shared);
    c.state = DetailState.WaitEncryptedExtensions;
    return Error {};
}

fn detail_encrypted_extensions(c: ClientConnection&, msg: const u8[:]) -> Error {
    var r = detail_reader(msg[4..msg.len]);
    let total = detail_get_u16(r);
    var er = detail_reader(detail_get_bytes(r, total));
    if !r.ok || detail_left(r) != 0 { return detail_fail(c, ErrorKind.Decode, "EncryptedExtensions", 50); }
    while detail_left(er) > 0 {
        let typ = detail_get_u16(er);
        let len = detail_get_u16(er);
        let data = detail_get_bytes(er, len);
        if !er.ok { return detail_fail(c, ErrorKind.Decode, "EncryptedExtensions extension", 50); }
        if typ == DETAIL_EXT_ALPN {
            var ar = detail_reader(data);
            let list_len = detail_get_u16(ar);
            let nlen = detail_get_u8(ar);
            let name = detail_get_bytes(ar, nlen);
            if !ar.ok || list_len != nlen + 1 || detail_left(ar) != 0 { return detail_fail(c, ErrorKind.Decode, "ALPN", 50); }
            c.alpn_selected.clear();
            c.alpn_selected.append(name);
        }
    }
    sha256::update(c.transcript, msg);
    c.state = DetailState.WaitCertificate;
    return Error {};
}

fn detail_certificate(c: ClientConnection&, msg: const u8[:]) -> Error {
    var r = detail_reader(msg[4..msg.len]);
    let ctx_len = detail_get_u8(r);
    detail_get_bytes(r, ctx_len);
    let total = detail_get_u24(r);
    var lr = detail_reader(detail_get_bytes(r, total));
    if !r.ok || detail_left(r) != 0 || ctx_len != 0 { return detail_fail(c, ErrorKind.Decode, "Certificate", 50); }
    c.app_in.clear();
    while detail_left(lr) > 0 {
        let n = detail_get_u24(lr);
        let der = detail_get_bytes(lr, n);
        let ext_len = detail_get_u16(lr);
        detail_get_bytes(lr, ext_len);
        if !lr.ok || n == 0 { return detail_fail(c, ErrorKind.Decode, "Certificate entry", 50); }
        detail_put_u24(c.app_in, n);
        c.app_in.append(der);
    }
    if c.app_in.len == 0 { return detail_fail(c, ErrorKind.Decode, "empty certificate list", 50); }
    sha256::update(c.transcript, msg);
    c.state = DetailState.WaitCertificateVerify;
    return Error {};
}

/// Adds a trust anchor: a DER certificate that the server's chain may end at, besides (or instead of) the bundled roots.
fn client_add_trust_anchor(c: ClientConnection&, der_certificate: const u8[:]) {
    detail_put_u24(c.extra_roots, der_certificate.len);
    c.extra_roots.append(der_certificate);
}

// Checks the chain against the trust anchors, then the CertificateVerify signature with the leaf's key.
fn detail_check_certificate(c: ClientConnection&) -> Error {
    var no_roots: u8[>..] = [];
    var reason = chain::Reason.UnknownIssuer;
    if c.config.bundled_roots {
        reason = chain::verify(c.app_in[..], c.server_name[..], c.config.now, roots::bundled(), c.extra_roots[..]);
    } else {
        reason = chain::verify(c.app_in[..], c.server_name[..], c.config.now, no_roots[..], c.extra_roots[..]);
    }
    if reason != chain::Reason.Ok { return detail_fail(c, ErrorKind.BadCertificate, chain::describe(reason), 42); }
    var offered = false;
    for s in c.config.signature_schemes { if s == c.verify_scheme { offered = true; } }
    if !offered { return detail_fail(c, ErrorKind.Unsupported, "signature scheme was not offered", 47); }
    var pos = 0;
    let leaf = x509::parse(chain::next_entry(c.app_in[..], pos));
    if !leaf.ok { return detail_fail(c, ErrorKind.BadCertificate, "malformed certificate", 42); }
    var content: u8[>..] = [];
    for i in 64 { content.push(0x20); }
    content.append("TLS 1.3, server CertificateVerify");
    content.push(0);
    content.append(c.verify_hash[..]);
    let scheme = c.verify_scheme;
    var good = false;
    var known = true;
    if scheme == 0x0804 || scheme == 0x0805 || scheme == 0x0806 {
        let bits = if scheme == 0x0804 { 256 } else if scheme == 0x0805 { 384 } else { 512 };
        good = leaf.spki_alg == x509::OID_RSA_ENCRYPTION[..] && rsa::verify_pss(leaf.spki_key, bits, content[..], c.verify_sig[..]);
    } else if scheme == 0x0403 || scheme == 0x0503 {
        let curve = if scheme == 0x0403 { 256 } else { 384 };
        let d = rsa::digest(curve, content[..]);
        good = leaf.spki_alg == x509::OID_EC_PUBLIC_KEY[..] && x509::ec_bits(leaf.spki_params) == curve
               && ecdsa::verify(curve, leaf.spki_key, d[0..rsa::digest_len(curve)], c.verify_sig[..]);
    } else if scheme == 0x0807 {
        good = leaf.spki_alg == x509::OID_ED25519[..] && ed25519::verify(leaf.spki_key, content[..], c.verify_sig[..]);
    } else {
        known = false;
    }
    if !known { return detail_fail(c, ErrorKind.Unsupported, "unsupported signature scheme", 47); }
    if !good { return detail_fail(c, ErrorKind.BadSignature, "CertificateVerify does not verify", 51); }
    return Error {};
}

fn detail_certificate_verify(c: ClientConnection&, msg: const u8[:]) -> Error {
    var r = detail_reader(msg[4..msg.len]);
    c.verify_scheme = detail_get_u16(r);
    let n = detail_get_u16(r);
    let sig = detail_get_bytes(r, n);
    if !r.ok || detail_left(r) != 0 { return detail_fail(c, ErrorKind.Decode, "CertificateVerify", 50); }
    if n > 1024 { return detail_fail(c, ErrorKind.TooLarge, "CertificateVerify signature too large", 50); }
    c.verify_sig.clear();
    c.verify_sig.append(sig);
    c.verify_hash = detail_snapshot(c.transcript);
    if !c.config.insecure_skip_certificate_verification {
        let failure = detail_check_certificate(c);
        if failure.kind != ErrorKind.Ok { return failure; }
    }
    sha256::update(c.transcript, msg);
    c.state = DetailState.WaitFinished;
    return Error {};
}

// Wipes and frees what only the handshake needed: the key-exchange and handshake secrets, the transcript hash, the
// certificate chain (unless the configuration keeps it), the CertificateVerify signature and the extra roots. A
// connection that stays open for hours then holds the traffic keys and its buffers, and nothing else.
fn detail_release_handshake_state(c: ClientConnection&) {
    c.kx_secret = [0; 32];
    c.handshake_secret = [0; 32];
    c.client_hs_secret = [0; 32];
    c.server_hs_secret = [0; 32];
    c.transcript = sha256::init();
    c.verify_hash = [0; 32];
    c.verify_scheme = 0;
    c.verify_sig.clear();
    c.extra_roots.clear();
    c.session_id.clear();
    if c.config.keep_peer_certificates { c.kept_certs.append(c.app_in); }
    c.app_in.clear();
}

fn detail_finished(c: ClientConnection&, msg: const u8[:]) -> Error {
    let expected = detail_finished_mac(c.server_hs_secret, detail_snapshot(c.transcript));
    var diff: u8 = 0;
    if msg.len != 4 + 32 { return detail_fail(c, ErrorKind.Decode, "Finished length", 50); }
    for i in 32 { diff |= msg[4 + i] ^ expected[i]; }
    if diff != 0 { return detail_fail(c, ErrorKind.BadFinished, "server Finished does not verify", 51); }
    sha256::update(c.transcript, msg);
    let h = detail_snapshot(c.transcript);
    let master = detail_next_secret(c.handshake_secret, DETAIL_ZERO32);
    c.client_ap_secret = detail_derive_secret(master, "c ap traffic", h);
    c.server_ap_secret = detail_derive_secret(master, "s ap traffic", h);
    // The client Finished goes out under the handshake keys.
    var fin: u8[>..] = [];
    detail_put_u8(fin, DETAIL_HS_FINISHED);
    detail_put_u24(fin, 32);
    fin.append(detail_finished_mac(c.client_hs_secret, h));
    // Compatibility mode: a dummy change_cipher_spec record goes out before the client's second flight.
    if c.config.compatibility_mode { detail_plain_record(c.outbuf, DETAIL_CT_CHANGE_CIPHER_SPEC, 0x0303, [1]); }
    detail_protect(c.outbuf, c.write_keys, DETAIL_CT_HANDSHAKE, fin);
    sha256::update(c.transcript, fin);
    detail_install_keys(c.write_keys, c.suite, c.client_ap_secret);
    detail_install_keys(c.read_keys, c.suite, c.server_ap_secret);
    detail_release_handshake_state(c);
    c.state = DetailState.Connected;
    return Error {};
}

fn detail_key_update(c: ClientConnection&, msg: const u8[:]) -> Error {
    if msg.len != 5 || msg[4] > 1 { return detail_fail(c, ErrorKind.Decode, "KeyUpdate", 50); }
    var next: u8[32] = [0; 32];
    detail_expand_label(c.server_ap_secret, "traffic upd", "", next);
    c.server_ap_secret = next;
    detail_install_keys(c.read_keys, c.suite, next);
    if msg[4] == 1 {
        let update: u8[5] = [DETAIL_HS_KEY_UPDATE as! u8, 0, 0, 1, 0];
        detail_protect(c.outbuf, c.write_keys, DETAIL_CT_HANDSHAKE, update);
        var mine: u8[32] = [0; 32];
        detail_expand_label(c.client_ap_secret, "traffic upd", "", mine);
        c.client_ap_secret = mine;
        detail_install_keys(c.write_keys, c.suite, mine);
    }
    return Error {};
}

fn detail_handshake_message(c: ClientConnection&, msg: const u8[:]) -> Error {
    let typ = msg[0] as i64;
    if c.state == DetailState.WaitServerHello && typ == DETAIL_HS_SERVER_HELLO { return detail_server_hello(c, msg); }
    if c.state == DetailState.WaitEncryptedExtensions && typ == DETAIL_HS_ENCRYPTED_EXTENSIONS { return detail_encrypted_extensions(c, msg); }
    if c.state == DetailState.WaitCertificate && typ == DETAIL_HS_CERTIFICATE { return detail_certificate(c, msg); }
    if c.state == DetailState.WaitCertificate && typ == DETAIL_HS_CERTIFICATE_REQUEST {
        return detail_fail(c, ErrorKind.Unsupported, "client certificates are not supported", 40);
    }
    if c.state == DetailState.WaitCertificateVerify && typ == DETAIL_HS_CERTIFICATE_VERIFY { return detail_certificate_verify(c, msg); }
    if c.state == DetailState.WaitFinished && typ == DETAIL_HS_FINISHED { return detail_finished(c, msg); }
    if c.state == DetailState.Connected {
        if typ == DETAIL_HS_NEW_SESSION_TICKET { return Error {}; }
        if typ == DETAIL_HS_KEY_UPDATE { return detail_key_update(c, msg); }
    }
    return detail_fail(c, ErrorKind.UnexpectedMessage, "unexpected handshake message", 10);
}

// Handles every complete handshake message at the start of buf and returns how many bytes it used, or -1 on error
// (the connection is then failed). Incomplete trailing bytes are left for the caller to keep.
fn detail_handshake_messages(c: ClientConnection&, buf: const u8[:]) -> i64 {
    var pos = 0;
    while buf.len - pos >= 4 {
        let n = (buf[pos + 1] as i64) * 65536 + (buf[pos + 2] as i64) * 256 + buf[pos + 3];
        if n > 65536 { detail_fail(c, ErrorKind.TooLarge, "handshake message too large", 80); return -1; }
        if buf.len - pos < 4 + n { break; }
        let before = c.state;
        let e = detail_handshake_message(c, buf[pos..pos + 4 + n]);
        if !ok(e) { return -1; }
        pos += 4 + n;
        // Keys change at ServerHello and server Finished: nothing may follow in the same record flight.
        if before == DetailState.WaitServerHello && pos != buf.len {
            detail_fail(c, ErrorKind.UnexpectedMessage, "data after ServerHello", 10);
            return -1;
        }
    }
    return pos;
}

// Takes handshake bytes from a record. Whole messages are handled straight from `data`; only a fragment of a
// message that continues in the next record is kept in hs_buf, so most connections never touch that buffer.
fn detail_drain_handshake(c: ClientConnection&, data: const u8[:]) -> Error {
    if c.hs_buf.len == 0 {
        let used = detail_handshake_messages(c, data);
        if used < 0 { return c.error; }
        if used < data.len { c.hs_buf.append(data[used..data.len]); }
        return Error {};
    }
    c.hs_buf.append(data);
    let used = detail_handshake_messages(c, c.hs_buf[..]);
    if used < 0 { return c.error; }
    if used >= c.hs_buf.len {
        c.hs_buf.clear();
    } else if used > 0 {
        var rest: u8[>..] = [];
        rest.append(c.hs_buf[used..c.hs_buf.len]);
        c.hs_buf = copy(rest);
    }
    return Error {};
}

fn detail_alert(c: ClientConnection&, body: const u8[:]) -> Error {
    if body.len != 2 { return detail_fail(c, ErrorKind.Decode, "alert", 50); }
    if body[1] == 0 {
        c.peer_closed_notify = true;
        return Error {};
    }
    c.state = DetailState.Failed;
    c.error = detail_error(ErrorKind.PeerAlert, "the peer sent a fatal alert");
    return c.error;
}

fn detail_record(c: ClientConnection&, typ: i64, header: const u8[:], body: const u8[:]) -> Error {
    if typ == DETAIL_CT_CHANGE_CIPHER_SPEC {
        if body.len != 1 || body[0] != 1 { return detail_fail(c, ErrorKind.Decode, "change_cipher_spec", 10); }
        return Error {};
    }
    if c.read_keys.active {
        if typ != DETAIL_CT_APPLICATION_DATA { return detail_fail(c, ErrorKind.UnexpectedMessage, "unprotected record after keys", 10); }
        var data:  u8[>..] = [];
        var inner: i64     = 0;
        if !detail_unprotect(c.read_keys, header, body, data, inner) {
            return detail_fail(c, ErrorKind.BadRecordMac, "record authentication failed", 20);
        }
        if inner == DETAIL_CT_HANDSHAKE {
            return detail_drain_handshake(c, data[..]);
        }
        if inner == DETAIL_CT_ALERT { return detail_alert(c, data); }
        if inner == DETAIL_CT_APPLICATION_DATA {
            if c.state != DetailState.Connected { return detail_fail(c, ErrorKind.UnexpectedMessage, "early application data", 10); }
            c.app_in.append(data);
            return Error {};
        }
        return detail_fail(c, ErrorKind.UnexpectedMessage, "unknown inner content type", 10);
    }
    if typ == DETAIL_CT_HANDSHAKE {
        return detail_drain_handshake(c, body);
    }
    if typ == DETAIL_CT_ALERT { return detail_alert(c, body); }
    return detail_fail(c, ErrorKind.UnexpectedMessage, "unexpected record type", 10);
}

// Handles every complete record at the start of buf and returns how many bytes it used, or -1 on error.
fn detail_records(c: ClientConnection&, buf: const u8[:]) -> i64 {
    var pos = 0;
    while buf.len - pos >= 5 {
        let typ = buf[pos] as i64;
        let len = (buf[pos + 3] as i64) * 256 + buf[pos + 4];
        if len > DETAIL_MAX_PLAINTEXT + 256 { detail_fail(c, ErrorKind.TooLarge, "record too large", 22); return -1; }
        if buf.len - pos < 5 + len { break; }
        var header: u8[5] = [0; 5];
        for i in 5 { header[i] = buf[pos + i]; }
        let e = detail_record(c, typ, header, buf[pos + 5..pos + 5 + len]);
        pos += 5 + len;
        if !ok(e) { return -1; }
        if c.state == DetailState.Failed { return -1; }
    }
    return pos;
}

/// Feeds bytes received from the peer into the connection and processes every complete record.
/// Returns the first error; after an error the connection is failed and a fatal alert is queued for write_tls.
fn read_tls(c: ClientConnection&, data: const u8[:]) -> Error {
    if c.state == DetailState.Failed { return c.error; }
    if c.inbuf.len == 0 {
        // The usual case: records are read straight from the caller's bytes and only a partial record is kept.
        let used = detail_records(c, data);
        if used < 0 { return c.error; }
        if used < data.len { c.inbuf.append(data[used..data.len]); }
        return Error {};
    }
    c.inbuf.append(data);
    let used = detail_records(c, c.inbuf[..]);
    if used < 0 { return c.error; }
    if used >= c.inbuf.len {
        c.inbuf.clear();
    } else if used > 0 {
        var rest: u8[>..] = [];
        rest.append(c.inbuf[used..c.inbuf.len]);
        c.inbuf = copy(rest);
    }
    return Error {};
}

/// Returns the connection to the state of a fresh `ClientConnection { .. }` and wipes its secrets and buffers, so one
/// variable can serve successive connections (a connection owner cannot be assigned as a whole). Call client_init
/// again to start the next connection.
fn client_reset(c: ClientConnection&) {
    c.config = Config {};
    c.server_name.clear();
    c.state = DetailState.WaitServerHello;
    c.suite = 0;
    c.inbuf.clear();
    c.hs_buf.clear();
    c.outbuf.clear();
    c.app_in.clear();
    c.transcript = sha256::init();
    c.client_random = [0; 32];
    c.session_id.clear();
    c.kx_secret = [0; 32];
    c.handshake_secret = [0; 32];
    c.client_hs_secret = [0; 32];
    c.server_hs_secret = [0; 32];
    c.client_ap_secret = [0; 32];
    c.server_ap_secret = [0; 32];
    c.read_keys = DetailKeys {};
    c.write_keys = DetailKeys {};
    c.kept_certs.clear();
    c.extra_roots.clear();
    c.verify_scheme = 0;
    c.verify_sig.clear();
    c.verify_hash = [0; 32];
    c.alpn_selected.clear();
    c.peer_closed_notify = false;
    c.error = Error {};
    c.out_pos = 0;
    c.out_sent = 0;
    c.rx = [0; 8192];
}

/// A buffer inside the connection for a transport to receive into: read the peer's bytes straight into it, then call
/// recv_done with the number of bytes received. It saves the transport a buffer of its own, which an Aukio task
/// cannot keep across a wait.
fn recv_buffer(c: ClientConnection&) -> u8[:] { return c.rx[..]; }

/// Processes the first `n` bytes written into recv_buffer, like read_tls. Returns the first error.
fn recv_done(c: ClientConnection&, n: i64) -> Error {
    if n < 0 || n > c.rx.len { return detail_error(ErrorKind.InvalidInput, "bad receive count"); }
    return read_tls(c, c.rx[0..n]);
}

/// Appends the bytes waiting to be sent to the peer onto `out` and clears them.
fn write_tls(c: ClientConnection&, out: u8[>..]&) {
    out.append(c.outbuf[c.out_pos + c.out_sent..c.outbuf.len]);
    c.outbuf.clear();
    c.out_pos = 0;
    c.out_sent = 0;
}

/// True while the handshake is still in progress.
fn is_handshaking(c: const ClientConnection&) -> bool {
    return c.state != DetailState.Connected && c.state != DetailState.Failed;
}

/// True when the connection has failed.
fn is_failed(c: const ClientConnection&) -> bool { return c.state == DetailState.Failed; }

/// True once the peer sent close_notify.
fn peer_closed(c: const ClientConnection&) -> bool { return c.peer_closed_notify; }

/// Queues application data for the peer, in records of at most 16384 bytes. Only valid once the handshake is done.
fn write_plaintext(c: ClientConnection&, data: const u8[:]) -> Error {
    if c.state != DetailState.Connected { return detail_error(ErrorKind.InvalidInput, "the handshake is not finished"); }
    var i = 0;
    while i < data.len {
        let n = min(DETAIL_MAX_PLAINTEXT, data.len - i);
        detail_protect(c.outbuf, c.write_keys, DETAIL_CT_APPLICATION_DATA, data[i..i + n]);
        i += n;
    }
    return Error {};
}

/// Moves the application data received so far onto `out`.
fn read_plaintext(c: ClientConnection&, out: u8[>..]&) {
    if is_handshaking(c) { return; }
    out.append(c.app_in);
    c.app_in.clear();
}

/// A window onto the bytes waiting for the peer: call send_prepare, then send the first `n` bytes of send_buffer. It
/// is the sending twin of recv_buffer, for a transport that cannot keep a growing buffer across a wait. The window is
/// a small inline buffer of its own, so that a coroutine can hold it while the queue
/// is compacted by the next send_prepare.
fn send_buffer(c: ClientConnection&) -> u8[:] { return c.tx[0..c.out_sent]; }

/// Copies up to 4096 of the bytes waiting for the peer (what write_tls would return) in send_buffer and returns how
/// many. 0 when nothing waits. Send all of them before the next call, and queue nothing with write_plaintext while
/// they are in flight.
fn send_prepare(c: ClientConnection&) -> i64 {
    c.out_pos += c.out_sent;
    c.out_sent = 0;
    if c.out_pos >= c.outbuf.len {
        c.outbuf.clear();
        c.out_pos = 0;
        return 0;
    }
    if c.out_pos >= 65536 {
        var rest: u8[>..] = [];
        rest.append(c.outbuf[c.out_pos..c.outbuf.len]);
        c.outbuf = copy(rest);
        c.out_pos = 0;
    }
    let n = min(c.tx.len, c.outbuf.len - c.out_pos);
    for i in n { c.tx[i] = c.outbuf[c.out_pos + i]; }
    c.out_sent = n;
    return n;
}

/// The number of application bytes received and not yet read.
fn plaintext_available(c: const ClientConnection&) -> i64 { return if is_handshaking(c) { 0 } else { c.app_in.len }; }

/// Copies received application data into `out`, up to its length, and returns how many bytes were copied; the rest
/// stays queued. The copying alternative to read_plaintext.
fn read_plaintext_into(c: ClientConnection&, out: u8[:]) -> i64 {
    if is_handshaking(c) { return 0; }
    let n = min(out.len, c.app_in.len);
    for i in n { out[i] = c.app_in[i]; }
    if n >= c.app_in.len {
        c.app_in.clear();
    } else if n > 0 {
        var rest: u8[>..] = [];
        rest.append(c.app_in[n..c.app_in.len]);
        c.app_in = copy(rest);
    }
    return n;
}

/// Queues a close_notify alert.
fn send_close_notify(c: ClientConnection&) {
    if c.state == DetailState.Connected {
        let body: u8[2] = [1, 0];
        detail_protect(c.outbuf, c.write_keys, DETAIL_CT_ALERT, body);
    }
}

/// The negotiated cipher suite (0x1303 is TLS_CHACHA20_POLY1305_SHA256, 0x1301 is TLS_AES_128_GCM_SHA256), 0 before the ServerHello.
fn cipher_suite(c: const ClientConnection&) -> i64 { return c.suite; }

/// The ALPN protocol the server selected, empty if none.
fn alpn_protocol(c: const ClientConnection&) -> const u8[:] { return c.alpn_selected[..]; }

/// The server's certificate chain as the peer sent it, when Config.keep_peer_certificates was set (empty otherwise): each certificate is a 3-byte big-endian length then its DER.
fn peer_certificates(c: const ClientConnection&) -> const u8[:] { return c.kept_certs[..]; }
