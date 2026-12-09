// A small test-only TLS 1.3 server drives the client through a full handshake with each cipher suite, then exercises
// application data, fragmentation, KeyUpdate and failure paths.
import tls from "..";
import support;
import std;
import os;

var failures = 0;

fn check(what: const u8[:], good: bool) {
    if good { return; }
    failures++;
    print("FAILED: ", what, "\n");
}

root struct Server {
    suite:      i64             = 0,
    transcript: sha256::State   = sha256::init(),
    secret:     u8[32]          = [0; 32],
    hs:         u8[32]          = [0; 32],
    c_hs:       u8[32]          = [0; 32],
    s_hs:       u8[32]          = [0; 32],
    master:     u8[32]          = [0; 32],
    c_ap:       u8[32]          = [0; 32],
    s_ap:       u8[32]          = [0; 32],
    read_keys:  tls::DetailKeys = tls::DetailKeys {},
    write_keys: tls::DetailKeys = tls::DetailKeys {},
    out:        u8[>..]         = [],
    app:        u8[>..]         = [],
    verified:   bool            = false,   // send the generated Ed25519 test chain and a real CertificateVerify
    bad_sig:    bool            = false,   // ... but damage the signature
}

let PKI = embed_file("data/pki.txt");

fn pki(name: const u8[:]) -> u8[>..] {
    for line in split(PKI, '\n') {
        let f = split(line, ' ');
        if f.len == 2 && f[0] == name { return support::unhex(f[1]); }
    }
    print("missing ", name, "\n");
    exit(2);
}

// Ed25519 signing (RFC 8032), for the test server only; it reuses the verifier's curve code.
fn ed_sign(seed: const u8[:], msg: const u8[:]) -> u8[64] {
    let h = sha512::hash512(seed);
    var a: u8[32] = [0; 32];
    for i in 32 { a[i] = h[i]; }
    a[0] &= 248;
    a[31] &= 127;
    a[31] |= 64;
    let d2 = ed25519::fadd(ed25519::curve_d(), ed25519::curve_d());
    var ok = true;
    let base = ed25519::decompress(ed25519::B_ENC[..], ok);
    let pub = ed25519::encode(ed25519::scalar_mul(a, base, d2));
    var st = sha512::init(64);
    sha512::update(st, h[32..64]);
    sha512::update(st, msg);
    let r = ed25519::reduce_l(sha512::finish(st)[0..64]);
    let big_r = ed25519::encode(ed25519::scalar_mul(r, base, d2));
    var st2 = sha512::init(64);
    sha512::update(st2, big_r);
    sha512::update(st2, pub);
    sha512::update(st2, msg);
    let k = ed25519::reduce_l(sha512::finish(st2)[0..64]);
    var prod: u64[65] = [0; 65];
    for i in 32 { for j in 32 { prod[i + j] += (k[i] as u64) * (a[j] as u64); } }
    for i in 32 { prod[i] += r[i]; }
    var bytes: u8[64] = [0; 64];
    var carry: u64    = 0;
    for i in 64 {
        let v = prod[i] + carry;
        bytes[i] = (v & 255) as! u8;
        carry = v >> 8;
    }
    let s_scalar = ed25519::reduce_l(bytes);
    var sig: u8[64] = [0; 64];
    for i in 32 { sig[i] = big_r[i]; sig[32 + i] = s_scalar[i]; }
    return sig;
}

fn hs_msg(typ: i64, body: const u8[:]) -> u8[>..] {
    var m: u8[>..] = [];
    tls::detail_put_u8(m, typ);
    tls::detail_put_u24(m, body.len);
    m.append(body);
    return m;
}

// Reads the client's first flight and answers with ServerHello and the encrypted flight.
fn server_flight(s: Server&, ch_record: const u8[:], suite: i64, send_ccs: bool) {
    let ch = ch_record[5..ch_record.len];
    sha256::update(s.transcript, ch);
    s.suite = suite;
    // Find the client's x25519 key share and session id.
    var r = tls::detail_reader(ch[4..ch.len]);
    tls::detail_get_u16(r);
    tls::detail_get_bytes(r, 32);
    let sid = tls::detail_get_bytes(r, tls::detail_get_u8(r));
    tls::detail_get_bytes(r, tls::detail_get_u16(r));
    tls::detail_get_bytes(r, tls::detail_get_u8(r));
    var er = tls::detail_reader(tls::detail_get_bytes(r, tls::detail_get_u16(r)));
    var client_share = ch[0..0];
    while tls::detail_left(er) > 0 {
        let typ = tls::detail_get_u16(er);
        let data = tls::detail_get_bytes(er, tls::detail_get_u16(er));
        if typ == 51 { client_share = data[6..38]; }
    }
    var secret: u8[32] = [7; 32];
    secret[0] = 0x42;
    let pub = x25519::base(secret);
    var sh: u8[>..] = [];
    tls::detail_put_u16(sh, 0x0303);
    for i in 32 { sh.push((100 + i) as! u8); }
    tls::detail_put_u8(sh, sid.len);
    sh.append(sid);
    tls::detail_put_u16(sh, suite);
    tls::detail_put_u8(sh, 0);
    tls::detail_put_u16(sh, 46);
    tls::detail_put_u16(sh, 43); tls::detail_put_u16(sh, 2); tls::detail_put_u16(sh, 0x0304);
    tls::detail_put_u16(sh, 51); tls::detail_put_u16(sh, 36); tls::detail_put_u16(sh, 0x001d); tls::detail_put_u16(sh, 32);
    sh.append(pub);
    let sh_msg = hs_msg(2, sh);
    sha256::update(s.transcript, sh_msg);
    tls::detail_plain_record(s.out, 22, 0x0303, sh_msg);
    if send_ccs { tls::detail_plain_record(s.out, 20, 0x0303, [1]); }

    let shared = x25519::scalarmult(secret, client_share);
    let early = sha256::hkdf_extract(tls::DETAIL_ZERO32, tls::DETAIL_ZERO32);
    s.hs = tls::detail_next_secret(early, shared);
    let h1 = tls::detail_snapshot(s.transcript);
    s.c_hs = tls::detail_derive_secret(s.hs, "c hs traffic", h1);
    s.s_hs = tls::detail_derive_secret(s.hs, "s hs traffic", h1);
    tls::detail_install_keys(s.write_keys, suite, s.s_hs);
    tls::detail_install_keys(s.read_keys, suite, s.c_hs);

    var flight: u8[>..] = [];
    let ee = hs_msg(8, [0, 0]);
    flight.append(ee);
    // A certificate list with one dummy entry and a CertificateVerify with a dummy signature: the client skips both.
    var cert: u8[>..] = [];
    var cv:   u8[>..] = [];
    tls::detail_put_u8(cert, 0);
    if s.verified {
        let leaf = pki("ed_leaf");
        let inter = pki("ed_inter");
        tls::detail_put_u24(cert, (3 + leaf.len + 2) + (3 + inter.len + 2));
        for c in [leaf[..], inter[..]] {
            tls::detail_put_u24(cert, c.len);
            cert.append(c);
            tls::detail_put_u16(cert, 0);
        }
    } else {
        tls::detail_put_u24(cert, 3 + 4 + 2);
        tls::detail_put_u24(cert, 4);
        cert.append([1, 2, 3, 4]);
        tls::detail_put_u16(cert, 0);
    }
    let cert_msg = hs_msg(11, cert);
    flight.append(cert_msg);
    sha256::update(s.transcript, ee);
    sha256::update(s.transcript, cert_msg);
    if s.verified {
        // CertificateVerify: Ed25519 over 64 spaces, the context string and the transcript hash so far.
        var content: u8[>..] = [];
        for i in 64 { content.push(0x20); }
        content.append("TLS 1.3, server CertificateVerify");
        content.push(0);
        content.append(tls::detail_snapshot(s.transcript));
        var sig = ed_sign(pki("ed_leaf_seed"), content);
        if s.bad_sig { sig[10] ^= 1; }
        tls::detail_put_u16(cv, 0x0807);
        tls::detail_put_u16(cv, 64);
        cv.append(sig);
    } else {
        tls::detail_put_u16(cv, 0x0804);
        tls::detail_put_u16(cv, 4);
        cv.append([9, 9, 9, 9]);
    }
    let cv_msg = hs_msg(15, cv);
    flight.append(cv_msg);
    sha256::update(s.transcript, cv_msg);
    let fin_mac = tls::detail_finished_mac(s.s_hs, tls::detail_snapshot(s.transcript));
    let fin = hs_msg(20, fin_mac);
    flight.append(fin);
    sha256::update(s.transcript, fin);
    tls::detail_protect(s.out, s.write_keys, 22, flight);

    let h2 = tls::detail_snapshot(s.transcript);
    s.master = tls::detail_next_secret(s.hs, tls::DETAIL_ZERO32);
    s.c_ap = tls::detail_derive_secret(s.master, "c ap traffic", h2);
    s.s_ap = tls::detail_derive_secret(s.master, "s ap traffic", h2);
}

// Decrypts every record in `data` with the server's read keys, returning the (type, payload) of the last one.
fn server_read(s: Server&, data: const u8[:], content_type: i64&) -> u8[>..] {
    var pos = 0;
    var last: u8[>..] = [];
    while pos + 5 <= data.len {
        let len = (data[pos + 3] as i64) * 256 + data[pos + 4];
        if data[pos] == 20 { pos += 5 + len; continue; }  // change_cipher_spec
        var plain: u8[>..] = [];
        var typ:   i64     = 0;
        let good = tls::detail_unprotect(s.read_keys, data[pos..pos + 5], data[pos + 5..pos + 5 + len], plain, typ);
        check("server decrypts the client record", good);
        content_type = typ;
        last.clear();
        last.append(plain);
        pos += 5 + len;
    }
    return last;
}

fn config_for(suite: i64, compat: bool) -> tls::Config {
    var c = tls::config_default();
    c.cipher_suites.clear();
    c.cipher_suites.push(suite);
    c.alpn.append("h2,http/1.1");
    c.compatibility_mode = compat;
    c.insecure_skip_certificate_verification = true;
    return c;
}

fn random_bytes(seed: u8) -> u8[96] {
    var r: u8[96] = [0; 96];
    for i in 96 { r[i] = (seed + i * 7) as! u8; }
    return r;
}

fn handshake(conn: tls::ClientConnection&, s: Server&, suite: i64, compat: bool) {
    let rnd = random_bytes(3);
    check("client_init", tls::ok(tls::client_init(conn, config_for(suite, compat), "example.test", rnd)));
    var sent: u8[>..] = [];
    tls::write_tls(conn, sent);
    check("ClientHello record header", sent[0] == 22 && sent[1] == 3 && sent[2] == 1);
    server_flight(s, sent, suite, compat);
    check("server flight accepted", tls::ok(tls::read_tls(conn, s.out)));
    s.out.clear();
    check("handshake finished", !tls::is_handshaking(conn));
    sent.clear();
    tls::write_tls(conn, sent);
    // The client's reply: [ccs], then Finished under the client handshake keys.
    var typ: i64 = 0;
    let fin = server_read(s, sent, typ);
    check("client Finished is a handshake record", typ == 22 && fin.len == 36 && fin[0] == 20);
    let want = tls::detail_finished_mac(s.c_hs, tls::detail_snapshot(s.transcript));
    check("client Finished verify_data", fin[4..36] == want[..]);
    tls::detail_install_keys(s.read_keys, suite, s.c_ap);
    tls::detail_install_keys(s.write_keys, suite, s.s_ap);
}

// The copy-free transport calls: bytes go into recv_buffer in pieces, plaintext comes out through read_plaintext_into
// 7 bytes at a time, and sending goes through send_prepare and send_buffer.
fn feed_buffered(conn: tls::ClientConnection&, data: const u8[:]) -> bool {
    var pos = 0;
    while pos < data.len {
        let n = min(tls::recv_buffer(conn).len, data.len - pos);
        let buf = tls::recv_buffer(conn);
        for i in n { buf[i] = data[pos + i]; }
        if !tls::ok(tls::recv_done(conn, n)) { return false; }
        pos += n;
    }
    return true;
}

fn drain_plaintext(conn: tls::ClientConnection&) -> u8[>..] {
    var text:  u8[>..] = [];
    var piece: u8[7]   = [0; 7];
    while tls::plaintext_available(conn) > 0 {
        let n = tls::read_plaintext_into(conn, piece);
        text.append(piece[0..n]);
    }
    return text;
}

fn drain_sent(conn: tls::ClientConnection&) -> u8[>..] {
    var sent: u8[>..] = [];
    var n = tls::send_prepare(conn);
    while n > 0 {
        sent.append(tls::send_buffer(conn)[0..n]);
        n = tls::send_prepare(conn);
    }
    return sent;
}

fn buffers_test() {
    // The same ClientHello comes out of write_tls and of send_prepare, and the default configuration offers no ALPN
    // extension (an empty protocol list is malformed) while an explicit list does.
    let rnd = random_bytes(5);
    var a = tls::ClientConnection { .. };
    var b = tls::ClientConnection { .. };
    var plain = tls::config_default();
    plain.insecure_skip_certificate_verification = true;
    check("client_init a", tls::ok(tls::client_init(a, plain, "example.test", rnd)));
    check("client_init b", tls::ok(tls::client_init(b, plain, "example.test", rnd)));
    var by_write: u8[>..] = [];
    tls::write_tls(a, by_write);
    check("send_prepare equals write_tls", drain_sent(b) == by_write);
    check("a drained connection has nothing left", tls::send_prepare(b) == 0);
    check("no ALPN extension by default", !has_extension(by_write, 16));
    check("the server name extension is there", has_extension(by_write, 0));
    var with_alpn = tls::ClientConnection { .. };
    check("client_init with ALPN", tls::ok(tls::client_init(with_alpn, config_for(0x1303, false), "example.test", rnd)));
    var hello: u8[>..] = [];
    tls::write_tls(with_alpn, hello);
    check("an ALPN list gives the extension", has_extension(hello, 16));
    check("recv_done refuses a bad count", !tls::ok(tls::recv_done(a, 9000)));
    // A failed connection is reusable after client_reset and behaves like a fresh one.
    check("garbage fails the connection", !tls::ok(tls::read_tls(a, "HTTP/1.1 400 Bad Request\r\n\r\n")) && tls::is_failed(a));
    tls::client_reset(a);
    check("reset clears the failure", !tls::is_failed(a) && tls::is_handshaking(a) && tls::send_prepare(a) == 0);
    check("client_init after reset", tls::ok(tls::client_init(a, plain, "example.test", rnd)));
    check("the reset connection sends the same ClientHello", drain_sent(a) == by_write);
}

// True when the ClientHello record carries extension `want`.
fn has_extension(record: const u8[:], want: i64) -> bool {
    var pos = 5 + 4 + 2 + 32;                 // record header, handshake header, version, random
    pos += 1 + record[pos];                   // session id
    pos += 2 + (record[pos] as i64) * 256 + record[pos + 1];   // cipher suites
    pos += 1 + record[pos];                   // compression methods
    let end = pos + 2 + (record[pos] as i64) * 256 + record[pos + 1];
    pos += 2;
    while pos + 4 <= end {
        let typ = (record[pos] as i64) * 256 + record[pos + 1];
        let len = (record[pos + 2] as i64) * 256 + record[pos + 3];
        if typ == want { return true; }
        pos += 4 + len;
    }
    return false;
}

fn suite_roundtrip(suite: i64, compat: bool, buffered: bool) {
    var s = Server { .. };
    var conn = tls::ClientConnection { .. };
    handshake(conn, s, suite, compat);

    // Client to server, in several records.
    var big: u8[>..] = [];
    for i in 40000 { big.push((i * 31) as! u8); }
    check("write_plaintext", tls::ok(tls::write_plaintext(conn, big)));
    var sent: u8[>..] = [];
    if buffered { sent = drain_sent(conn); } else { tls::write_tls(conn, sent); }
    var got: u8[>..] = [];
    var pos = 0;
    var records = 0;
    while pos < sent.len {
        let len = (sent[pos + 3] as i64) * 256 + sent[pos + 4];
        var plain: u8[>..] = [];
        var typ:   i64     = 0;
        check("server decrypts application record", tls::detail_unprotect(s.read_keys, sent[pos..pos + 5], sent[pos + 5..pos + 5 + len], plain, typ));
        check("application content type", typ == 23);
        got.append(plain);
        pos += 5 + len;
        records++;
    }
    check("40000 bytes arrive intact in 3 records", got == big && records == 3);

    // Server to client, with padding in the inner plaintext and a KeyUpdate asking for a reply.
    var padded: u8[>..] = [];
    padded.append("hello from the server");
    var out: u8[>..] = [];
    tls::detail_protect(out, s.write_keys, 23, padded);
    var ku: u8[>..] = [];
    ku.append(hs_msg(24, [1]));
    tls::detail_protect(out, s.write_keys, 22, ku);
    var next: u8[32] = [0; 32];
    tls::detail_expand_label(s.s_ap, "traffic upd", "", next);
    s.s_ap = next;
    tls::detail_install_keys(s.write_keys, suite, next);
    tls::detail_protect(out, s.write_keys, 23, "after the key update");
    var text: u8[>..] = [];
    if buffered {
        check("client reads the server's data", feed_buffered(conn, out));
        text = drain_plaintext(conn);
    } else {
        check("client reads the server's data", tls::ok(tls::read_tls(conn, out)));
        tls::read_plaintext(conn, text);
    }
    check("plaintext across a KeyUpdate", text == "hello from the serverafter the key update"[..]);
    sent.clear();
    if buffered { sent = drain_sent(conn); } else { tls::write_tls(conn, sent); }
    var typ: i64 = 0;
    let reply = server_read(s, sent, typ);
    check("the client answers the KeyUpdate request", typ == 22 && reply.len == 5 && reply[0] == 24 && reply[4] == 0);
    tls::detail_expand_label(s.c_ap, "traffic upd", "", next);
    tls::detail_install_keys(s.read_keys, suite, next);
    check("ALPN is not selected when the server sends none", tls::alpn_protocol(conn).len == 0);

    // The next client record uses the updated key.
    check("write after the update", tls::ok(tls::write_plaintext(conn, "ping")));
    sent.clear();
    tls::write_tls(conn, sent);
    let ping = server_read(s, sent, typ);
    check("data under updated keys", ping == "ping"[..]);
}

fn expect_failure(what: const u8[:], conn: tls::ClientConnection&, data: const u8[:], kind: tls::ErrorKind) {
    let e = tls::read_tls(conn, data);
    check(what, e.kind == kind && tls::is_failed(conn));
    var alert: u8[>..] = [];
    tls::write_tls(conn, alert);
    check("a fatal alert is queued", alert.len > 0);
    check("a failed connection stays failed", tls::read_tls(conn, data).kind == kind);
}

fn failures_test() {
    // Tampered ciphertext.
    var s = Server { .. };
    var conn = tls::ClientConnection { .. };
    let rnd = random_bytes(3);
    check("init", tls::ok(tls::client_init(conn, config_for(0x1303, false), "example.test", rnd)));
    var sent: u8[>..] = [];
    tls::write_tls(conn, sent);
    server_flight(s, sent, 0x1303, false);
    var bad = copy(s.out);
    bad[bad.len - 3] ^= 1;
    expect_failure("tampered record is rejected", conn, bad, tls::ErrorKind.BadRecordMac);

    // A Finished that does not match the transcript, correctly encrypted.
    var s2 = Server { .. };
    var conn2 = tls::ClientConnection { .. };
    check("init", tls::ok(tls::client_init(conn2, config_for(0x1301, false), "example.test", rnd)));
    sent.clear();
    tls::write_tls(conn2, sent);
    server_flight(s2, sent, 0x1301, false);
    // Re-create the flight with a wrong Finished: rebuild keys and decrypt the original.
    var dec: tls::DetailKeys = tls::DetailKeys {};
    tls::detail_install_keys(dec, 0x1301, s2.s_hs);
    let sh_len = (s2.out[3] as i64) * 256 + s2.out[4];
    let flight_at = 5 + sh_len;
    var plain: u8[>..] = [];
    var typ:   i64     = 0;
    let flight_len = (s2.out[flight_at + 3] as i64) * 256 + s2.out[flight_at + 4];
    check("decrypt for tampering", tls::detail_unprotect(dec, s2.out[flight_at..flight_at + 5], s2.out[flight_at + 5..flight_at + 5 + flight_len], plain, typ));
    plain[plain.len - 1] ^= 1;
    var enc: tls::DetailKeys = tls::DetailKeys {};
    tls::detail_install_keys(enc, 0x1301, s2.s_hs);
    var forged: u8[>..] = [];
    forged.append(s2.out[0..flight_at]);
    tls::detail_protect(forged, enc, 22, plain);
    expect_failure("wrong Finished is rejected", conn2, forged, tls::ErrorKind.BadFinished);

    // The default configuration refuses to continue without a certificate verifier.
    var s3 = Server { .. };
    var conn3 = tls::ClientConnection { .. };
    var cfg = config_for(0x1303, false);
    cfg.insecure_skip_certificate_verification = false;
    check("verification needs the current time", tls::client_init(conn3, cfg, "example.test", rnd).kind == tls::ErrorKind.CertificateNotVerified);
    cfg.now = 1800000000;
    var conn3b = tls::ClientConnection { .. };
    check("verification needs a server name", tls::client_init(conn3b, cfg, "", rnd).kind == tls::ErrorKind.InvalidInput);
    check("init", tls::ok(tls::client_init(conn3, cfg, "example.test", rnd)));
    sent.clear();
    tls::write_tls(conn3, sent);
    server_flight(s3, sent, 0x1303, false);
    expect_failure("a dummy certificate is refused by default", conn3, s3.out, tls::ErrorKind.BadCertificate);

    // A real chain: Ed25519 leaf and intermediate, trusted through an added anchor, with a real CertificateVerify.
    let leaf_der = pki("ed_leaf");
    let leaf = x509::parse(leaf_der);
    let root = pki("ed_root");
    for variant in 4 {
        // 0 accepted, 1 damaged signature, 2 wrong name, 3 anchor missing
        var sv = Server { .. };
        sv.verified = true;
        sv.bad_sig = variant == 1;
        var cv = tls::ClientConnection { .. };
        var vcfg = config_for(0x1303, false);
        vcfg.insecure_skip_certificate_verification = false;
        vcfg.bundled_roots = false;
        vcfg.now = leaf.not_before + 5000;
        vcfg.keep_peer_certificates = variant == 0;
        check("init", tls::ok(tls::client_init(cv, vcfg, if variant == 2 { "other.example" } else { "test.example" }, rnd)));
        if variant != 3 { tls::client_add_trust_anchor(cv, root); }
        var first: u8[>..] = [];
        tls::write_tls(cv, first);
        server_flight(sv, first, 0x1303, false);
        if variant == 0 {
            check("a verified handshake completes", tls::ok(tls::read_tls(cv, sv.out)) && !tls::is_handshaking(cv));
            check("the certificate chain is kept on request", tls::peer_certificates(cv).len > 3 && tls::plaintext_available(cv) == 0);
            // And released by default: the same handshake without the option keeps nothing.
            var sd = Server { .. };
            sd.verified = true;
            var cd = tls::ClientConnection { .. };
            vcfg.keep_peer_certificates = false;
            check("init default", tls::ok(tls::client_init(cd, vcfg, "test.example", rnd)));
            tls::client_add_trust_anchor(cd, root);
            var again: u8[>..] = [];
            tls::write_tls(cd, again);
            server_flight(sd, again, 0x1303, false);
            check("a default handshake completes", tls::ok(tls::read_tls(cd, sd.out)) && !tls::is_handshaking(cd));
            check("the chain is not kept by default", tls::peer_certificates(cd).len == 0);
        } else if variant == 1 {
            expect_failure("a damaged CertificateVerify is refused", cv, sv.out, tls::ErrorKind.BadSignature);
        } else {
            expect_failure("a wrong name or missing anchor is refused", cv, sv.out, tls::ErrorKind.BadCertificate);
        }
    }

    // Garbage and an unsupported HelloRetryRequest.
    var conn4 = tls::ClientConnection { .. };
    check("init", tls::ok(tls::client_init(conn4, config_for(0x1303, false), "example.test", rnd)));
    expect_failure("garbage record", conn4, [23, 3, 3, 0, 1, 0], tls::ErrorKind.UnexpectedMessage);
    var conn5 = tls::ClientConnection { .. };
    check("init", tls::ok(tls::client_init(conn5, config_for(0x1303, false), "example.test", rnd)));
    var hrr: u8[>..] = [];
    tls::detail_put_u16(hrr, 0x0303);
    hrr.append(tls::DETAIL_HELLO_RETRY_REQUEST_RANDOM);
    tls::detail_put_u8(hrr, 0);
    tls::detail_put_u16(hrr, 0x1303);
    tls::detail_put_u8(hrr, 0);
    tls::detail_put_u16(hrr, 0);
    var hrr_record: u8[>..] = [];
    tls::detail_plain_record(hrr_record, 22, 0x0303, hs_msg(2, hrr));
    expect_failure("HelloRetryRequest is unsupported", conn5, hrr_record, tls::ErrorKind.Unsupported);
    var conn6 = tls::ClientConnection { .. };
    check("a short random is refused", !tls::ok(tls::client_init(conn6, tls::config_default(), "x", [1, 2, 3])));
    var conn7 = tls::ClientConnection { .. };
    check("init", tls::ok(tls::client_init(conn7, config_for(0x1303, false), "example.test", rnd)));
    check("a peer fatal alert is reported", tls::read_tls(conn7, [21, 3, 3, 0, 2, 2, 40]).kind == tls::ErrorKind.PeerAlert);
}

fn main() {
    suite_roundtrip(0x1303, false, false);
    suite_roundtrip(0x1301, false, false);
    suite_roundtrip(0x1303, true, false);
    suite_roundtrip(0x1303, false, true);
    suite_roundtrip(0x1301, false, true);
    buffers_test();
    failures_test();
    print(if failures == 0 { "loopback: ok" } else { "loopback: FAILED" }, "\n");
    if failures > 0 { exit(1); }
}
