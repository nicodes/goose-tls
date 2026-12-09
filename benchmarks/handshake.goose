// Client handshake benchmark by replay. The ClientHello is deterministic (fixed random), so a server flight recorded
// once from a real server (benchmarks/capture_flight.py) can be fed to the client again and again: every iteration is
// a full client handshake (key exchange, certificate chain, CertificateVerify, Finished) without any server work.
//     goose build benchmarks/handshake.goose -o handshake
//     ./handshake hello hello.bin
//     ./handshake replay flight.bin root.der [verify|skip]
import tls from "..";
import std;
import os;

var sink_byte: u8 = 0;

fn random_bytes() -> u8[96] {
    var r: u8[96] = [0; 96];
    for i in 96 { r[i] = (11 + i * 7) as! u8; }
    return r;
}

var suite: i64 = 0x1303;

fn config(root_ok: bool) -> tls::Config {
    var c = tls::config_default();
    c.cipher_suites.clear();
    c.cipher_suites.push(suite);
    c.compatibility_mode = true;
    c.bundled_roots = false;
    c.now = time_ns() / 1000000000;
    c.insecure_skip_certificate_verification = !root_ok;
    return c;
}

// The resident set size in pages from /proc/self/statm ("size resident shared ...").
fn rss_pages() -> i64 {
    var statm: u8[>..] = [];
    read_file("/proc/self/statm", statm);
    var field = 0;
    var v = 0;
    for i in statm.len {
        let c = statm[i];
        if c == ' ' || c == '\n' {
            if field == 1 { return v; }
            field++;
            v = 0;
        } else { v = v * 10 + (c - '0'); }
    }
    return v;
}

var c0 = tls::ClientConnection { .. };
var c1 = tls::ClientConnection { .. };
var c2 = tls::ClientConnection { .. };
var c3 = tls::ClientConnection { .. };
var c4 = tls::ClientConnection { .. };
var c5 = tls::ClientConnection { .. };
var c6 = tls::ClientConnection { .. };
var c7 = tls::ClientConnection { .. };
var c8 = tls::ClientConnection { .. };
var c9 = tls::ClientConnection { .. };
var c10 = tls::ClientConnection { .. };
var c11 = tls::ClientConnection { .. };
var c12 = tls::ClientConnection { .. };
var c13 = tls::ClientConnection { .. };
var c14 = tls::ClientConnection { .. };
var c15 = tls::ClientConnection { .. };
var c16 = tls::ClientConnection { .. };
var c17 = tls::ClientConnection { .. };
var c18 = tls::ClientConnection { .. };
var c19 = tls::ClientConnection { .. };
var c20 = tls::ClientConnection { .. };
var c21 = tls::ClientConnection { .. };
var c22 = tls::ClientConnection { .. };
var c23 = tls::ClientConnection { .. };
var c24 = tls::ClientConnection { .. };
var c25 = tls::ClientConnection { .. };
var c26 = tls::ClientConnection { .. };
var c27 = tls::ClientConnection { .. };
var c28 = tls::ClientConnection { .. };
var c29 = tls::ClientConnection { .. };
var c30 = tls::ClientConnection { .. };
var c31 = tls::ClientConnection { .. };
fn open_one(conn: tls::ClientConnection&, flight: const u8[:], root: const u8[:]) {
    tls::client_init(conn, config(true), "test.example", random_bytes());
    tls::client_add_trust_anchor(conn, root);
    var out: u8[>..] = [];
    tls::write_tls(conn, out);
    if !tls::ok(tls::read_tls(conn, flight)) { print("handshake failed\n"); exit(1); }
    out.clear();
    tls::write_tls(conn, out);
}

fn main() {
    let a = args();
    var conn = tls::ClientConnection { .. };
    if a[a.len - 1] == "aes" { suite = 0x1301; }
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
    if a[1] == "bulk" {
        var data: u8[>..] = [];
        for i in 16000 { data.push((i * 31) as! u8); }
        tls::client_init(conn, config(true), "test.example", random_bytes());
        tls::client_add_trust_anchor(conn, root);
        var out: u8[>..] = [];
        tls::write_tls(conn, out);
        if !tls::ok(tls::read_tls(conn, flight)) { print("handshake failed\n"); exit(1); }
        out.clear();
        tls::write_tls(conn, out);
        var sk = tls::DetailKeys {};
        tls::detail_install_keys(sk, conn.suite, conn.server_ap_secret);
        // Sending: write_plaintext, then drain through send_prepare and send_buffer.
        var bytes = 0;
        var t0 = clock_ns();
        while clock_ns() - t0 < 500000000 {
            tls::write_plaintext(conn, data);
            var n = tls::send_prepare(conn);
            while n > 0 { sink_byte += tls::send_buffer(conn)[0]; n = tls::send_prepare(conn); }
            bytes += data.len;
        }
        print("tls_conn_send_", if conn.suite == 0x1303 { "chacha" } else { "aes128gcm" }, " ", bytes * 1000.0 / (clock_ns() - t0), " MB/s\n");
        // Receiving: records protected by a server-side key copy (not timed), then recv_buffer, recv_done and
        // read_plaintext_into on the client (timed).
        var total_ns = 0;
        bytes = 0;
        var sinkbuf: u8[16384] = [0; 16384];
        for round in 3000 {
            var rec: u8[>..] = [];
            tls::detail_protect(rec, sk, 23, data);
            let t1 = clock_ns();
            var pos = 0;
            while pos < rec.len {
                let n = min(tls::recv_buffer(conn).len, rec.len - pos);
                let buf = tls::recv_buffer(conn);
                for i in n { buf[i] = rec[pos + i]; }
                if !tls::ok(tls::recv_done(conn, n)) { print("recv failed\n"); exit(1); }
                pos += n;
            }
            while tls::plaintext_available(conn) > 0 { tls::read_plaintext_into(conn, sinkbuf); }
            total_ns += clock_ns() - t1;
            bytes += data.len;
        }
        print("tls_conn_recv_", if conn.suite == 0x1303 { "chacha" } else { "aes128gcm" }, " ", bytes * 1000.0 / total_ns, " MB/s\n");
        return;
    }
    if a[1] == "mem" {
        // Connections are zero-initialised globals: their inline buffers (receive and send windows, keys, the
        // configuration) are touched before main, so the RSS before the first connection, minus the RSS of a program that
        // links the library and holds one connection (benchmarks/floor.goose), divided by the other 31, is the inline cost of one.
        print("mem_static_pages ", rss_pages(), " pages (all 32 connections, nothing opened)\n");
        // The first connection warms the process (static tables, allocator arenas) and is not counted.
        open_one(c0, flight, root);
        let start = rss_pages();
        open_one(c1, flight, root);
        open_one(c2, flight, root);
        open_one(c3, flight, root);
        open_one(c4, flight, root);
        open_one(c5, flight, root);
        open_one(c6, flight, root);
        open_one(c7, flight, root);
        open_one(c8, flight, root);
        open_one(c9, flight, root);
        open_one(c10, flight, root);
        open_one(c11, flight, root);
        open_one(c12, flight, root);
        open_one(c13, flight, root);
        open_one(c14, flight, root);
        open_one(c15, flight, root);
        open_one(c16, flight, root);
        open_one(c17, flight, root);
        open_one(c18, flight, root);
        open_one(c19, flight, root);
        open_one(c20, flight, root);
        open_one(c21, flight, root);
        open_one(c22, flight, root);
        open_one(c23, flight, root);
        open_one(c24, flight, root);
        open_one(c25, flight, root);
        open_one(c26, flight, root);
        open_one(c27, flight, root);
        open_one(c28, flight, root);
        open_one(c29, flight, root);
        open_one(c30, flight, root);
        open_one(c31, flight, root);
        print("mem_heap_per_connection ", (rss_pages() - start) * 4096.0 / 31, " bytes (31 connections after a warm-up one)\n");
        return;
    }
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
    print("hs_replay ", n * 1000000000.0 / total, " hs/s\n");
    print("hs_replay_best ", 1000000000.0 / best, " hs/s\n");
}
