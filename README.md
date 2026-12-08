<!-- Generated from private documentation source. Do not edit directly. Source SHA256: 0ed6ba15f0475c1229821623b84d6c2c5b3ba019ffc275978319c0f6dd985399 -->

# goose-tls

goose-tls is TLS for [Goose](https://github.com/aardappel/goose), written entirely in Goose: no C source and no operating-system cryptography. Its shape follows Rust's `rustls`: a protocol core that never touches the network, with the cryptography behind a narrow provider interface.

goose-tls is pre-release (v0) and has not been externally audited. Do not rely on it to protect data you cannot afford to lose.

## Use

Import the library at a git ref in your program's root file, then drive a `ClientConnection` with your own transport (a socket, an Aukio stream, an in-memory pipe). goose-tls never touches the network, and the caller supplies 64 random bytes from a secure source.

```goose
import tls from "nicodes/goose-tls@main";

fn main() {
    var random: u8[64] = [0; 64];   // fill from the operating system's random source
    var config = tls::config_default();
    config.now = 1796688000;        // the current Unix time, from your clock
    var conn = tls::ClientConnection { .. };
    let started = tls::client_init(conn, config, "example.com", random);
    assert(tls::ok(started));

    var outgoing: u8[>..] = [];
    var incoming: u8[>..] = [];
    while tls::is_handshaking(conn) {
        outgoing.clear();
        tls::write_tls(conn, outgoing);      // bytes to send
        // ... send `outgoing`, then receive into `incoming` ...
        tls::read_tls(conn, incoming);       // bytes received
    }
    tls::write_plaintext(conn, "hello");     // application data
}
```

The client speaks TLS 1.3 with ChaCha20-Poly1305 and AES-128-GCM, X25519 key exchange, key updates, ALPN and close notify. The server's certificate chain is verified by default against Mozilla's bundled roots (and any you add with `client_add_trust_anchor`): signatures (RSA, ECDSA P-256 and P-384, Ed25519), dates against `Config.now`, CA constraints, extended key usage and the server name, then the CertificateVerify signature. Not supported: name constraints, revocation, RSA-PSS, SHA-1 and P-521 certificate signatures, IPv6 address names and client certificates. Four of the 113 bundled roots (three signed with SHA-1, one with P-521) cannot be verified, so chains through them fail. With Aukio, use [aukio-goose-tls](https://github.com/nicodes/aukio-goose-tls). `insecure_skip_certificate_verification` exists for tests only.

Pin a commit or tag for reproducible builds. Documentation: https://nicodes.github.io/goose-tls/

## Develop

```sh
mise run help    # list the tasks, works offline
mise run setup   # install the pinned Goose and Python
mise run build   # build and run the native self-check
mise run test    # formatting, unit tests and documentation check
```

On Linux arm64 no Goose release binary exists, so `mise run setup` builds the pinned release tag from source; that needs git, CMake and a C++ compiler.
