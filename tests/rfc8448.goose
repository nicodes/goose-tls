// RFC 8448 section 3: the simple 1-RTT handshake, reproduced byte for byte by the client.
import tls from "..";
import support;
import std;
import os;

let SIMPLE = embed_file("data/rfc8448-simple.txt");
let COMPAT = embed_file("data/rfc8448-compat.txt");

fn field(trace: const u8[:], name: const u8[:]) -> u8[>..] {
    for line in split(trace, '\n') {
        let f = split(line, ' ');
        if f.len == 2 && f[0] == name { return support::unhex(f[1]); }
    }
    print("missing trace field ", name, "\n");
    exit(2);
}

var failures = 0;

fn same(what: const u8[:], got: const u8[:], want: const u8[:]) {
    if got == want { return; }
    failures++;
    print("MISMATCH ", what, "\n  got  ", support::hex(got), "\n  want ", support::hex(want), "\n");
}

fn expect_ok(what: const u8[:], e: tls::Error) {
    if tls::ok(e) { return; }
    failures++;
    print("ERROR ", what, ": ", e.detail, "\n");
}

fn trace_config(compat: bool) -> tls::Config {
    var c = tls::Config {};
    for s in [0x1301, 0x1303, 0x1302] { c.cipher_suites.push(s); }
    for g in [0x1d, 0x17, 0x18, 0x19, 0x100, 0x101, 0x102, 0x103, 0x104] { c.groups.push(g); }
    for s in [0x0403, 0x0503, 0x0603, 0x0203, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0201, 0x0402, 0x0502, 0x0602, 0x0202] {
        c.signature_schemes.push(s);
    }
    let simple_extensions = [0, 0xff01, 10, 35, 51, 43, 13, 45, 28];
    let compat_extensions = [0, 0xff01, 10, 51, 43, 13, 45, 28];
    if compat {
        for e in compat_extensions { c.extensions.push(e); }
    } else {
        for e in simple_extensions { c.extensions.push(e); }
    }
    c.psk_modes.push(1);
    c.record_size_limit = 0x4001;
    c.compatibility_mode = compat;
    c.insecure_skip_certificate_verification = true;
    return c;
}

// Feeds `data` in pieces of `step` bytes (0 means all at once).
fn feed(conn: tls::ClientConnection&, data: const u8[:], step: i64) -> tls::Error {
    if step == 0 { return tls::read_tls(conn, data); }
    var i = 0;
    while i < data.len {
        let n = min(step, data.len - i);
        let e = tls::read_tls(conn, data[i..i + n]);
        if !tls::ok(e) { return e; }
        i += n;
    }
    return tls::Error {};
}

fn run(trace: const u8[:], name: const u8[:], compat: bool, step: i64) {
    let hello = field(trace, "client_hello");
    var random: u8[>..] = [];
    random.append(hello[6..38]);
    random.append(field(trace, "client_private"));
    if compat { random.append(hello[39..71]); }

    var conn = tls::ClientConnection { .. };
    expect_ok("client_init", tls::client_init(conn, trace_config(compat), "server", random));
    var sent: u8[>..] = [];
    tls::write_tls(conn, sent);
    same("ClientHello record", sent, field(trace, "client_hello_record"));

    expect_ok("ServerHello", feed(conn, field(trace, "server_hello_record"), step));
    if compat { expect_ok("server change_cipher_spec", feed(conn, field(trace, "server_ccs_record"), step)); }
    expect_ok("server flight", feed(conn, field(trace, "server_flight_record"), step));
    if tls::is_handshaking(conn) { failures++; print("still handshaking after the server Finished\n"); }
    sent.clear();
    tls::write_tls(conn, sent);
    var expected: u8[>..] = [];
    if compat { expected.append(field(trace, "client_ccs_record")); }
    expected.append(field(trace, "client_finished_record"));
    same("client change_cipher_spec and Finished records", sent, expected);

    if !compat {
        expect_ok("NewSessionTicket", feed(conn, field(trace, "new_session_ticket_record"), step));
        sent.clear();
        tls::write_tls(conn, sent);
        same("nothing sent after the ticket", sent, []);

        var app: u8[50] = [0; 50];
        for i in 50 { app[i] = i as! u8; }
        expect_ok("write_plaintext", tls::write_plaintext(conn, app));
        tls::write_tls(conn, sent);
        same("client application data record", sent, field(trace, "client_app_record"));

        expect_ok("server data", feed(conn, field(trace, "server_app_record"), step));
        var got: u8[>..] = [];
        tls::read_plaintext(conn, got);
        same("server application data", got, app);
    }

    tls::send_close_notify(conn);
    sent.clear();
    tls::write_tls(conn, sent);
    same("client close_notify record", sent, field(trace, "client_alert_record"));
    expect_ok("server close_notify", feed(conn, field(trace, "server_alert_record"), step));
    if !tls::peer_closed(conn) { failures++; print("close_notify not seen\n"); }
    print(name, " step ", step, if failures == 0 { ": ok" } else { ": FAILED" }, "\n");
}

fn main() {
    run(SIMPLE, "RFC 8448 section 3 (simple 1-RTT)", false, 0);
    run(SIMPLE, "RFC 8448 section 3 (simple 1-RTT)", false, 1);
    run(SIMPLE, "RFC 8448 section 3 (simple 1-RTT)", false, 7);
    run(COMPAT, "RFC 8448 section 7 (compatibility mode)", true, 0);
    run(COMPAT, "RFC 8448 section 7 (compatibility mode)", true, 1);
    if failures > 0 { exit(1); }
}
