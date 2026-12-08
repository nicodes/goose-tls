// Shared test helpers: hex coding and a small check counter.
namespace support;
import std;

fn nib(c: u8) -> u8 {
    if c >= '0' && c <= '9' { return c - '0'; }
    if c >= 'a' && c <= 'f' { return c - 'a' + 10; }
    return c - 'A' + 10;
}

fn unhex(s: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    if s == "-" { return out; }
    var i = 0;
    while i + 1 < s.len { out.push((nib(s[i]) << 4) | nib(s[i + 1])); i += 2; }
    return out;
}

fn hex(b: const u8[:]) -> u8[>..] {
    let d = "0123456789abcdef";
    var out: u8[>..] = [];
    for i in b.len { out.push(d[b[i] >> 4]); out.push(d[b[i] & 15]); }
    return out;
}
