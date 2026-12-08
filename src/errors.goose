// Errors reported by the connection state machines.
namespace tls;
import std;

/// What went wrong on a connection.
enum ErrorKind {
    Ok,
    /// The peer sent bytes that are not valid TLS.
    Decode,
    /// The peer sent a message that is not allowed in the current state.
    UnexpectedMessage,
    /// The peer chose something this library does not offer or support.
    Unsupported,
    /// A record failed authentication or decryption.
    BadRecordMac,
    /// A Finished message did not match the handshake transcript.
    BadFinished,
    /// The key exchange produced an unusable shared secret.
    BadKeyExchange,
    /// A record or message exceeded its size limit.
    TooLarge,
    /// The peer sent a fatal alert.
    PeerAlert,
    /// The certificate chain could not be checked: Config.now is not set.
    CertificateNotVerified,
    /// The server's certificate chain was refused (untrusted, expired, wrong name...); the detail says why.
    BadCertificate,
    /// The server's CertificateVerify signature did not verify, or uses an unsupported scheme.
    BadSignature,
    /// The connection is closed or failed; no more data can be processed.
    Closed,
    /// The caller passed invalid input.
    InvalidInput,
}

/// An error and a short description.
struct Error {
    kind:   ErrorKind = ErrorKind.Ok,
    detail: u8[..64]  = [],
}

/// True when no error occurred.
fn ok(error: Error) -> bool { return error.kind == ErrorKind.Ok; }

fn detail_error(kind: ErrorKind, detail: const u8[:]) -> Error {
    var e = Error { kind: kind };
    for i in min(detail.len, 64) { e.detail.push(detail[i]); }
    return e;
}
