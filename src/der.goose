// A small ASN.1 DER reader (ITU-T X.690): definite lengths only, as certificates require.
namespace der;
import std;

let SEQUENCE:         i64 = 0x30;
let SET:              i64 = 0x31;
let INTEGER:          i64 = 0x02;
let BIT_STRING:       i64 = 0x03;
let OCTET_STRING:     i64 = 0x04;
let OID:              i64 = 0x06;
let BOOLEAN:          i64 = 0x01;
let UTC_TIME:         i64 = 0x17;
let GENERALIZED_TIME: i64 = 0x18;

// A reader over a byte slice. ok turns false on the first malformed or truncated element.
struct Reader {
    data: const u8[:] = [],
    pos:  i64         = 0,
    ok:   bool        = true,
}

/// One decoded element: its tag, its content, and the complete encoding including the header.
struct Tlv {
    tag:     i64         = 0,
    content: const u8[:] = [],
    raw:     const u8[:] = [],
}

fn reader(data: const u8[:]) -> Reader { return Reader { data: data, pos: 0, ok: true }; }

fn empty(r: const Reader&) -> bool { return r.pos >= r.data.len; }

/// Reads the next element. Tags above 30 and indefinite or over-long lengths are malformed.
fn next(r: Reader&) -> Tlv {
    let none = r.data[0..0];
    if r.pos + 2 > r.data.len { r.ok = false; return Tlv { tag: 0, content: none, raw: none }; }
    let start = r.pos;
    let tag = r.data[r.pos] as i64;
    var len = r.data[r.pos + 1] as i64;
    var at = r.pos + 2;
    if (tag & 0x1f) == 0x1f { r.ok = false; return Tlv { tag: 0, content: none, raw: none }; }
    if len >= 0x80 {
        let n = len - 0x80;
        if n == 0 || n > 3 || at + n > r.data.len { r.ok = false; return Tlv { tag: 0, content: none, raw: none }; }
        len = 0;
        for i in n { len = (len << 8) | r.data[at + i]; }
        if len < 0x80 || (n > 1 && r.data[at] == 0) { r.ok = false; return Tlv { tag: 0, content: none, raw: none }; }
        at += n;
    }
    if at + len > r.data.len { r.ok = false; return Tlv { tag: 0, content: none, raw: none }; }
    r.pos = at + len;
    return Tlv { tag: tag, content: r.data[at..at + len], raw: r.data[start..at + len] };
}

/// Reads the next element and requires the given tag; otherwise the reader fails.
fn expect(r: Reader&, tag: i64) -> Tlv {
    let t = next(r);
    if r.ok && t.tag != tag { r.ok = false; }
    return t;
}

/// The big-endian magnitude of a non-negative INTEGER, without its leading zero byte.
fn unsigned_integer(t: Tlv, r: Reader&) -> const u8[:] {
    var c = t.content;
    if c.len == 0 || (c[0] & 0x80) != 0 { r.ok = false; return c[0..0]; }
    if c.len > 1 && c[0] == 0 && (c[1] & 0x80) == 0 { r.ok = false; return c[0..0]; }  // not minimal
    if c[0] == 0 && c.len > 1 { c = c[1..c.len]; }
    return c;
}
