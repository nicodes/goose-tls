// The bundled trust anchors: Mozilla's CA certificate store, generated into data/roots.bin by tools/gen_roots.py.
namespace roots;
import std;

let BUNDLE = embed_file("../data/roots.bin");

/// The bundled trust anchors as a list of certificates, each a 3-byte big-endian length then its DER.
fn bundled() -> const u8[:] { return BUNDLE[..]; }
