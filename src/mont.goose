// Montgomery arithmetic on public big numbers (signature verification), with
// 32-bit limbs held in u64, so every product fits without a 128-bit type.
// Limbs are little-endian; n.len is the limb count N.
namespace mont;

// Up to 128 limbs (RSA-4096); nl is the limb count in use.
struct Ctx { nl: i64, n0inv: u64, n: u64[128], rr: u64[128] }

fn from_be(b: const u8[:], nlimbs: i64) -> u64[>..] {
    var x: u64[>..] = [];
    x.resize(nlimbs, 0);
    for i in b.len {
        let bit = 8 * (b.len - 1 - i);
        x[bit / 32] |= (b[i] as u64) << (bit % 32);
    }
    return x;
}

fn to_be(x: const u64[:], nbytes: i64) -> u8[>..] {
    var b: u8[>..] = [];
    b.resize(nbytes, 0);
    for i in nbytes {
        let bit = 8 * (nbytes - 1 - i);
        b[i] = (x[bit / 32] >> (bit % 32)) as! u8;
    }
    return b;
}

fn geq(a: const u64[:], b: const u64[:]) -> bool {
    var i = a.len - 1;
    while i >= 0 {
        if a[i] != b[i] { return a[i] > b[i]; }
        i--;
    }
    return true;
}

fn sub_in(a: u64[:], b: const u64[:]) {
    var borrow: u64 = 0;
    for i in a.len {
        let d = a[i] - b[i] - borrow;
        borrow = (d >> 32) & 1;
        a[i] = d & 0xffffffff;
    }
}

// x = 2x mod n (x < n on entry).
fn dbl_mod(x: u64[:], n: const u64[:]) {
    var c: u64 = 0;
    for i in x.len {
        let v = (x[i] << 1) | c;
        c = v >> 32;
        x[i] = v & 0xffffffff;
    }
    if c != 0 || geq(x, n) { sub_in(x, n); }
}

fn init(n: const u64[:]) -> Ctx {
    var c = Ctx { nl: n.len, n0inv: 0, n: [0; 128], rr: [0; 128] };
    for i in n.len { c.n[i] = n[i]; }
    // -n^-1 mod 2^32 by Newton's iteration.
    var inv: u64 = 1;
    for i in 5 { inv = (inv * (2 - n[0] * inv)) & 0xffffffff; }
    c.n0inv = (0 - inv) & 0xffffffff;
    // R^2 mod n with R = 2^(32N): double 1 up 64N times.
    c.rr[0] = 1;
    for i in 64 * n.len { dbl_mod(c.rr[0..n.len], n); }
    return c;
}

// out = a * b / R mod n (CIOS). out must not alias a or b.
fn mul(c: const Ctx&, out: u64[:], a: const u64[:], b: const u64[:], t: u64[:]) {
    let nn = c.nl;
    for j in nn + 2 { t[j] = 0; }
    for i in nn {
        var carry: u64 = 0;
        let bi = b[i];
        for j in nn {
            let v = t[j] + a[j] * bi + carry;
            t[j] = v & 0xffffffff;
            carry = v >> 32;
        }
        var v = t[nn] + carry;
        t[nn] = v & 0xffffffff;
        t[nn + 1] = v >> 32;
        let m = (t[0] * c.n0inv) & 0xffffffff;
        v = t[0] + m * c.n[0];
        carry = v >> 32;
        for j in 1..nn {
            v = t[j] + m * c.n[j] + carry;
            t[j - 1] = v & 0xffffffff;
            carry = v >> 32;
        }
        v = t[nn] + carry;
        t[nn - 1] = v & 0xffffffff;
        t[nn] = t[nn + 1] + (v >> 32);
    }
    for j in nn { out[j] = t[j]; }
    if t[nn] != 0 || geq(out[0..nn], c.n[0..nn]) { sub_in(out[0..nn], c.n[0..nn]); }
}

// s^65537 mod n: 16 squarings and one multiply, in Montgomery form.
fn rsa_e65537(c: const Ctx&, s: const u64[:]) -> u64[>..] {
    let nn = c.nl;
    var t: u64[>..] = [];
    t.resize(nn + 2, 0);
    var sm: u64[>..] = [];
    sm.resize(nn, 0);
    var x: u64[>..] = [];
    x.resize(nn, 0);
    var y: u64[>..] = [];
    y.resize(nn, 0);
    mul(c, sm, s, c.rr[0..nn], t);          // s * R
    for j in nn { x[j] = sm[j]; }
    for k in 8 {
        mul(c, y, x, x, t);
        mul(c, x, y, y, t);
    }
    mul(c, y, x, sm, t);             // s^65537 * R
    var one: u64[>..] = [];
    one.resize(nn, 0);
    one[0] = 1;
    mul(c, x, y, one, t);            // leave Montgomery form
    return x;
}

// s^e mod n for a public exponent e >= 1 (left-to-right square and multiply, in Montgomery form).
fn pow_small(c: const Ctx&, s: const u64[:], e: u64) -> u64[>..] {
    let nn = c.nl;
    var t: u64[>..] = [];
    t.resize(nn + 2, 0);
    var sm: u64[>..] = [];
    sm.resize(nn, 0);
    var x: u64[>..] = [];
    x.resize(nn, 0);
    var y: u64[>..] = [];
    y.resize(nn, 0);
    mul(c, sm, s, c.rr[0..nn], t);
    for j in nn { x[j] = sm[j]; }
    var top = 63;
    while top > 0 && ((e >> top) & 1) == 0 { top--; }
    var bit = top - 1;
    while bit >= 0 {
        mul(c, y, x, x, t);
        for j in nn { x[j] = y[j]; }
        if ((e >> bit) & 1) == 1 {
            mul(c, y, x, sm, t);
            for j in nn { x[j] = y[j]; }
        }
        bit--;
    }
    var one: u64[>..] = [];
    one.resize(nn, 0);
    one[0] = 1;
    mul(c, y, x, one, t);
    return y;
}

// out = a * b / R mod n for an 8-limb (256-bit) modulus, the same CIOS with constant bounds so the compiler unrolls it.
fn mul8(c: const Ctx&, out: u64[:], a: const u64[:], b: const u64[:]) {
    var t: u64[10] = [0; 10];
    for i in 8 {
        var carry: u64 = 0;
        let bi = b[i];
        for j in 8 {
            let v = t[j] + a[j] * bi + carry;
            t[j] = v & 0xffffffff;
            carry = v >> 32;
        }
        var v = t[8] + carry;
        t[8] = v & 0xffffffff;
        t[9] = v >> 32;
        let m = (t[0] * c.n0inv) & 0xffffffff;
        v = t[0] + m * c.n[0];
        carry = v >> 32;
        for j in 1..8 {
            v = t[j] + m * c.n[j] + carry;
            t[j - 1] = v & 0xffffffff;
            carry = v >> 32;
        }
        v = t[8] + carry;
        t[7] = v & 0xffffffff;
        t[8] = t[9] + (v >> 32);
    }
    for j in 8 { out[j] = t[j]; }
    if t[8] != 0 || geq(out[0..8], c.n[0..8]) { sub_in(out[0..8], c.n[0..8]); }
}

let P256_LIMBS: u64[8] = [0xffffffff, 0xffffffff, 0xffffffff, 0, 0, 0, 1, 0xffffffff];

// mul8 for the P-256 field prime: -p^-1 mod 2^32 is 1 and the limbs of p are constants, so the reduction needs no
// multiplications the compiler cannot turn into shifts.
fn mul8_p256(out: u64[:], a: const u64[:], b: const u64[:]) {
    var t: u64[10] = [0; 10];
    for i in 8 {
        var carry: u64 = 0;
        let bi = b[i];
        for j in 8 {
            let v = t[j] + a[j] * bi + carry;
            t[j] = v & 0xffffffff;
            carry = v >> 32;
        }
        var v = t[8] + carry;
        t[8] = v & 0xffffffff;
        t[9] = v >> 32;
        let m = t[0];
        carry = (t[0] + m * 0xffffffff) >> 32;
        for j in 1..8 {
            v = t[j] + m * P256_LIMBS[j] + carry;
            t[j - 1] = v & 0xffffffff;
            carry = v >> 32;
        }
        v = t[8] + carry;
        t[7] = v & 0xffffffff;
        t[8] = t[9] + (v >> 32);
    }
    for j in 8 { out[j] = t[j]; }
    if t[8] != 0 || geq(out[0..8], P256_LIMBS[0..8]) { sub_in(out[0..8], P256_LIMBS[0..8]); }
}
