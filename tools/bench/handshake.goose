// Client handshake benchmark by replay. The ClientHello is deterministic (fixed random), so a server flight recorded
// once from a real server (tools/bench/capture_flight.py) can be fed to the client again and again: every iteration is
// a full client handshake (key exchange, certificate chain, CertificateVerify, Finished) without any server work.
//     goose build tools/bench/handshake.goose -o handshake
//     ./handshake hello hello.bin
//     ./handshake replay flight.bin root.der [verify|skip]
import tls from "../..";
import std;
import os;

fn random_bytes() -> u8[96] {
    var r: u8[96] = [0; 96];
    for i in 96 { r[i] = (11 + i * 7) as! u8; }
    return r;
}

fn config(root_ok: bool) -> tls::Config {
    var c = tls::config_default();
    c.cipher_suites.clear();
    c.cipher_suites.push(0x1303);
    c.compatibility_mode = true;
    c.bundled_roots = false;
    c.now = time_ns() / 1000000000;
    c.insecure_skip_certificate_verification = !root_ok;
    return c;
}

fn main() {
    let a = args();
    var conn = tls::ClientConnection { .. };
    if a[1] == "hello" {
        tls::client_init(conn, config(true), "test.example", random_bytes());
        var out: u8[>..] = [];
        tls::write_tls(conn, out);
        write_file(a[2], out);
        return;
    }
    var flight: u8[>..] = [];
    var root:   u8[>..] = [];
    read_file(a[2], flight);
    read_file(a[3], root);
    let verify = a.len < 5 || a[4] != "skip";
    var sink: u8[>..] = [];
    var best = 1000000000000;
    var total = 0;
    var n = 0;
    let t0 = clock_ns();
    while clock_ns() - t0 < 800000000 {
        let t1 = clock_ns();
        tls::client_reset(conn);
        let e1 = tls::client_init(conn, config(verify), "test.example", random_bytes());
        if verify { tls::client_add_trust_anchor(conn, root); }
        sink.clear();
        tls::write_tls(conn, sink);
        let e = tls::read_tls(conn, flight);
        if !tls::ok(e) || tls::is_handshaking(conn) { print("handshake failed\n"); exit(1); }
        sink.clear();
        tls::write_tls(conn, sink);
        let dt = clock_ns() - t1;
        total += dt;
        if dt < best { best = dt; }
        n++;
    }
    print("hs_replay ", n * 1000000000.0 / total, " hs/s  min ", best / 1000, " us\n");
}
