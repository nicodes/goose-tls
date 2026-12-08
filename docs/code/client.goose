import tls from "nicodes/goose-tls@main";
import std;

// Stand-ins for your own transport: a socket, an Aukio stream or an in-memory pipe.
fn transport_send(data: const u8[:]) {}
fn transport_receive(into: u8[>..]&) -> bool { return false; }

fn main() {
    // 64 bytes from a cryptographically secure source: 32 for the ClientHello random, 32 for the key exchange.
    var random: u8[64] = [0; 64];

    // Certificates are verified by default, which needs the current time in seconds since the Unix epoch.
    var config = tls::config_default();
    config.now = 1796688000;   // replace with your clock

    var conn = tls::ClientConnection { .. };
    let started = tls::client_init(conn, config, "example.com", random);
    assert(tls::ok(started));

    var outgoing: u8[>..] = [];
    var incoming: u8[>..] = [];
    while tls::is_handshaking(conn) {
        // Send whatever the connection wants to say, then feed it whatever arrives.
        outgoing.clear();
        tls::write_tls(conn, outgoing);
        transport_send(outgoing);
        incoming.clear();
        if !transport_receive(incoming) { break; }
        let error = tls::read_tls(conn, incoming);
        if !tls::ok(error) { break; }
    }

    if !tls::is_handshaking(conn) && !tls::is_failed(conn) {
        tls::write_plaintext(conn, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
        outgoing.clear();
        tls::write_tls(conn, outgoing);
        transport_send(outgoing);
    }
}
