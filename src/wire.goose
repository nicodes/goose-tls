// Byte-level helpers for TLS wire encoding: big-endian writers and a bounds-checked reader.
namespace tls;
import std;

fn detail_put_u8(out: u8[>..]&, v: i64) { out.push(v as! u8); }

fn detail_put_u16(out: u8[>..]&, v: i64) {
    out.push((v >> 8) as! u8);
    out.push(v as! u8);
}

fn detail_put_u24(out: u8[>..]&, v: i64) {
    out.push((v >> 16) as! u8);
    out.push((v >> 8) as! u8);
    out.push(v as! u8);
}

// Reserves a length field of `width` bytes and returns its position; detail_end_len fills it in.
fn detail_begin_len(out: u8[>..]&, width: i64) -> i64 {
    let at = out.len;
    for i in width { out.push(0); }
    return at;
}

fn detail_end_len(out: u8[>..]&, at: i64, width: i64) {
    let n = out.len - at - width;
    for i in width { out[at + i] = (n >> (8 * (width - 1 - i))) as! u8; }
}

struct DetailReader {
    data: const u8[:] = [],
    pos:  i64         = 0,
    ok:   bool        = true,
}

fn detail_reader(data: const u8[:]) -> DetailReader { return DetailReader { data: data, pos: 0, ok: true }; }

fn detail_left(r: DetailReader&) -> i64 { return r.data.len - r.pos; }

fn detail_get_u8(r: DetailReader&) -> i64 {
    if r.pos + 1 > r.data.len { r.ok = false; return 0; }
    let v = r.data[r.pos] as i64;
    r.pos += 1;
    return v;
}

fn detail_get_u16(r: DetailReader&) -> i64 {
    if r.pos + 2 > r.data.len { r.ok = false; return 0; }
    let v = ((r.data[r.pos] as i64) << 8) | r.data[r.pos + 1];
    r.pos += 2;
    return v;
}

fn detail_get_u24(r: DetailReader&) -> i64 {
    if r.pos + 3 > r.data.len { r.ok = false; return 0; }
    let v = ((r.data[r.pos] as i64) << 16) | ((r.data[r.pos + 1] as i64) << 8) | r.data[r.pos + 2];
    r.pos += 3;
    return v;
}

// The next n bytes, or an empty slice with ok cleared.
fn detail_get_bytes(r: DetailReader&, n: i64) -> const u8[:] {
    if n < 0 || r.pos + n > r.data.len { r.ok = false; return r.data[0..0]; }
    let s = r.data[r.pos..r.pos + n];
    r.pos += n;
    return s;
}
