// goose-tls: TLS in pure Goose. The protocol core is sans-IO; it never opens a socket.
namespace tls;

/// The library version. goose-tls stays v0 until its owner decides otherwise.
fn version() -> const u8[:] { return "0.0.0"; }
