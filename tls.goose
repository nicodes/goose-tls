// goose-tls: TLS in pure Goose. The protocol core is sans-IO; it never opens a socket.
namespace tls;

/// The library version. goose-tls stays v0 until its owner decides otherwise.
fn version() -> const u8[:] { return "0.2.2"; }

import .src.sha256;
import .src.chacha;
import .src.poly1305;
import .src.aead;
import .src.x25519;
import .src.aes_gcm;
import .src.wire;
import .src.errors;
import .src.keysched;
import .src.record;
import .src.client;
import .src.sha512;
import .src.der;
import .src.mont;
import .src.rsamont;
import .src.rsa;
import .src.x509;
import .src.p256;
import .src.ecdsa;
import .src.ed25519;
import .src.chain;
import .src.roots;
