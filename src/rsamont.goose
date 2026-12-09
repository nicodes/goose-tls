// Montgomery arithmetic for RSA public-key operations on public numbers: 27-bit limbs in u64 and product scanning
// (Comba), so a column of up to 2 * 152 products below 2^54 is summed in one 64-bit accumulator with no carries until
// the end of the column. That is about three times fewer machine instructions per multiply than 32-bit limbs with a
// carry after every product (mont.goose), which the elliptic-curve code keeps. Handles no secrets: not constant time.
namespace rsamont;

let LIMB_BITS: i64 = 27;
let LIMB_MASK: u64 = 0x7ffffff;
// 4096-bit moduli need 152 limbs; one more for headroom.
type Big = u64[153];

struct Ctx { l: i64, n0: u64, n: Big, rr: Big }

// Big-endian bytes to limbs.
fn from_be(b: const u8[:], x: Big&) {
    for i in 153 { x[i] = 0; }
    for i in b.len {
        let bit = 8 * (b.len - 1 - i);
        let limb = bit / 27;
        let off = (bit % 27) as u64;
        let v = b[i] as u64;
        x[limb] |= (v << off) & 0x7ffffff;
        if off > 19 { x[limb + 1] |= v >> (27 - off); }
    }
}

fn to_be(x: const Big&, nbytes: i64) -> u8[>..] {
    var out: u8[>..] = [];
    out.resize(nbytes, 0);
    for i in nbytes {
        let bit = 8 * (nbytes - 1 - i);
        let limb = bit / 27;
        let off = (bit % 27) as u64;
        var v = x[limb] >> off;
        if off > 19 { v |= x[limb + 1] << (27 - off); }
        out[i] = v as! u8;
    }
    return out;
}

fn geq(a: const Big&, b: const Big&, l: i64) -> bool {
    var i = l - 1;
    while i >= 0 {
        if a[i] != b[i] { return a[i] > b[i]; }
        i--;
    }
    return true;
}

fn sub_in(a: Big&, b: const Big&, l: i64) {
    var borrow: u64 = 0;
    for i in l {
        let d = a[i] - b[i] - borrow;
        borrow = (d >> 63) & 1;
        a[i] = d & 0x7ffffff;
    }
}

// x = 2x mod n for x < n.
fn dbl_mod(x: Big&, n: const Big&, l: i64) {
    var c: u64 = 0;
    for i in l {
        let v = (x[i] << 1) | c;
        c = v >> 27;
        x[i] = v & 0x7ffffff;
    }
    if c != 0 || geq(x, n, l) { sub_in(x, n, l); }
}

// out = a * b / R mod n with R = 2^(27 l); a and b below n. out may alias a or b.
fn mul(c: const Ctx&, out: Big&, a: const Big&, b: const Big&) {
    let l = c.l;
    var q:   Big = [0; 153];
    var t:   Big = [0; 153];
    var acc: u64 = 0;
    for k in l {
        for i in k { acc += a[i] * b[k - i] + q[i] * c.n[k - i]; }
        acc += a[k] * b[0];
        let m = ((acc & 0x7ffffff) * c.n0) & 0x7ffffff;
        q[k] = m;
        acc += m * c.n[0];
        acc >>= 27;
    }
    for k in l..2 * l - 1 {
        for i in k - l + 1..l { acc += a[i] * b[k - i] + q[i] * c.n[k - i]; }
        t[k - l] = acc & 0x7ffffff;
        acc >>= 27;
    }
    t[l - 1] = acc & 0x7ffffff;
    let top = acc >> 27;
    if top != 0 || geq(t, c.n, l) { sub_in(t, c.n, l); }
    for i in l { out[i] = t[i]; }
}

// The context for an odd modulus given as big-endian bytes (top bit of the first byte set, as in RSA keys).
fn init(n_be: const u8[:]) -> Ctx {
    var c = Ctx { l: 0, n0: 0, n: [0; 153], rr: [0; 153] };
    from_be(n_be, c.n);
    var bits = 8 * n_be.len;
    var first = n_be[0];
    var lead = 0;
    while first != 0 { lead++; first >>= 1; }
    bits = 8 * (n_be.len - 1) + lead;
    let l = (bits + 26) / 27;
    c.l = l;
    // -n^-1 mod 2^27 by Newton's iteration.
    var inv: u64 = 1;
    for i in 5 { inv = (inv * (2 - c.n[0] * inv)) & 0x7ffffff; }
    c.n0 = (0 - inv) & 0x7ffffff;
    // R mod n: 2^bits mod n is 2^bits - n, then double up to R = 2^(27 l).
    var x:      Big = [0; 153];
    var borrow: u64 = 0;
    // 2^bits as limbs, minus n.
    var pow: Big = [0; 153];
    pow[bits / 27] = 1 << ((bits % 27) as u64);
    for i in l + 1 {
        let d = pow[i] - c.n[i] - borrow;
        borrow = (d >> 63) & 1;
        x[i] = d & 0x7ffffff;
    }
    for i in 27 * l - bits { dbl_mod(x, c.n, l); }
    // rr = R^2 mod n: Montgomery form of 2^(27 l) from the Montgomery form of 2, by squaring and doubling along the
    // bits of the exponent 27 l.
    dbl_mod(x, c.n, l);
    let e = 27 * l;
    var top: i64 = 62;
    while ((e >> top) & 1) == 0 { top--; }
    var bit = top - 1;
    while bit >= 0 {
        mul(c, x, x, x);
        if ((e >> bit) & 1) == 1 { dbl_mod(x, c.n, l); }
        bit--;
    }
    c.rr = x;
    return c;
}

// s^e mod n for a public exponent e >= 1, left to right.
fn pow_small(c: const Ctx&, s: const Big&, e: u64) -> Big {
    var sm: Big = [0; 153];
    mul(c, sm, s, c.rr);
    var x = sm;
    var top: i64 = 63;
    while top > 0 && ((e >> top) & 1) == 0 { top--; }
    var bit = top - 1;
    while bit >= 0 {
        mul(c, x, x, x);
        if ((e >> bit) & 1) == 1 { mul(c, x, x, sm); }
        bit--;
    }
    var one: Big = [0; 153];
    one[0] = 1;
    mul(c, x, x, one);
    return x;
}
