// dudect-style constant-time test: Welch's t-test on the timing of two input
// classes, with the measurements also cropped at several percentiles.
// usage: dudect <test> <samples>
//   tests: x25519, x25519z, cteq, leaky16, leaky256, poly, aead, chacha, aesgcm
import std;
import os;
import math;
import tls from "../..";

struct Welch { n0: f64 = 0, n1: f64 = 0, m0: f64 = 0, m1: f64 = 0, s0: f64 = 0, s1: f64 = 0 }

fn add(w: Welch&, cls: i64, x: f64) {
    if cls == 0 {
        w.n0 += 1; let d = x - w.m0; w.m0 += d / w.n0; w.s0 += d * (x - w.m0);
    } else {
        w.n1 += 1; let d = x - w.m1; w.m1 += d / w.n1; w.s1 += d * (x - w.m1);
    }
}

fn tval(w: Welch) -> f64 {
    if w.n0 < 2 || w.n1 < 2 { return 0; }
    let v0 = w.s0 / (w.n0 - 1);
    let v1 = w.s1 / (w.n1 - 1);
    let den = sqrt(v0 / w.n0 + v1 / w.n1);
    if den == 0 { return 0; }
    return (w.m0 - w.m1) / den;
}

// A comparison that leaks: it stops at the first difference (the control).
fn leaky_eq(a: const u8[:], b: const u8[:]) -> bool {
    for i in a.len { if a[i] != b[i] { return false; } }
    return true;
}

var sink:   u64 = 0;
var opaque: u64 = 0;

fn fill(r: rng&, b: u8[:]) { for i in b.len { b[i] = rand_u64(r) as! u8; } }

fn main() {
    let a = args();
    guard a.len > 2 else { print("usage: dudect <test> <samples>"); exit(2); }
    let test = a[1];
    if clock_ns() < 0 { opaque = 0xffffffff; }
    let total, ok = parse_int(a[2]);
    guard ok else { exit(2); }
    var r = rng { 0x1234567 ^ random_seed() };
    let CH = 10000;
    let BATCH = 32;   // cteq and leaky*: calls per measurement, past the clock's granularity
    let NCROP = 5;
    let pct: f64[5] = [1.0, 0.99, 0.90, 0.75, 0.50];
    var thr: i64[5]   = [0; 5];
    var w:   Welch[5] = [Welch { .. }, Welch { .. }, Welch { .. }, Welch { .. }, Welch { .. }];

    // Inputs: per-sample secret material, and fixed public material.
    var fixed: u8[32] = [0; 32];
    fill(r, fixed);
    if test == "x25519z" { for j in 32 { fixed[j] = 0; } }   // class 0: the lowest-weight clamped scalar
    var pub: u8[32] = [0; 32];
    fill(r, pub);
    var nonce: u8[12]  = [0; 12];
    var msg:   u8[256] = [0; 256];
    fill(r, msg);
    var outb:   u8[256] = [0; 256];
    var tagref: u8[16]  = [0; 16];
    fill(r, tagref);
    let leaky_n = if test == "leaky256" { 256 } else { 16 };
    var lref: u8[256] = [0; 256];
    fill(r, lref);

    var cls: u8[>..] = [];
    cls.resize(CH, 0);
    var inp: u8[>..] = [];
    inp.resize(CH * 32, 0);
    var tm: i64[>..] = [];
    tm.resize(CH, 0);
    var lin: u8[>..] = [];
    lin.resize(CH * 256, 0);

    var done = 0;
    var chunk = 0;
    let t_start = clock_ns();
    while done < total {
        // Prepare: class 0 gets the fixed input, class 1 a fresh random one.
        for i in CH {
            cls[i] = (rand_u64(r) & 1) as! u8;
            let s = inp[i * 32..i * 32 + 32];
            if cls[i] == 0 { for j in 32 { s[j] = fixed[j]; } } else { fill(r, s); }
            if test == "cteq" {
                // class 0: tag equals the reference; class 1: a random tag
                if cls[i] == 0 { for j in 16 { s[j] = tagref[j]; } }
            }
            if test == "leaky16" || test == "leaky256" {
                let l = lin[i * 256..i * 256 + 256];
                for j in 256 { l[j] = lref[j]; }
                if cls[i] == 1 { l[0] ^= 1; }
            }
        }
        // Measure.
        for i in CH {
            let s = inp[i * 32..i * 32 + 32];
            var t0: i64 = 0;
            var t1: i64 = 0;
            if test == "x25519" || test == "x25519z" {
                t0 = clock_ns();
                let o = x25519::scalarmult(s, pub);
                t1 = clock_ns();
                sink += o[0];
            } else if test == "cteq" {
                t0 = clock_ns();
                // Each call depends on the last through `opaque` (0 at run time), so the
                // C compiler cannot hoist the identical calls out of the batch.
                var acc: u64 = 0;
                for b in BATCH {
                    let o = (acc & opaque) as! i64;
                    acc += aead::ct_eq(inp[i * 32 + o..i * 32 + o + 16], tagref);
                }
                sink += acc;
                t1 = clock_ns();
            } else if test == "leaky16" || test == "leaky256" {
                let l = lin[i * 256..i * 256 + leaky_n];
                t0 = clock_ns();
                var acc: u64 = 0;
                for b in BATCH {
                    let o = (acc & opaque) as! i64;
                    if leaky_eq(lin[i * 256 + o..i * 256 + o + leaky_n], lref[0..leaky_n]) { acc += 1; }
                }
                sink += acc;
                t1 = clock_ns();
            } else if test == "poly" {
                t0 = clock_ns();
                let tg = poly1305::mac(s, msg);
                t1 = clock_ns();
                sink += tg[0];
            } else if test == "aead" {
                t0 = clock_ns();
                let tg = aead::seal(s, nonce, msg[0..16], msg, outb);
                t1 = clock_ns();
                sink += tg[0];
            } else if test == "aesgcm" {
                t0 = clock_ns();
                let tg = aes_gcm::seal(s[0..16], nonce, msg[0..16], msg[0..100], outb);
                t1 = clock_ns();
                sink += tg[0];
            } else if test == "chacha" {
                t0 = clock_ns();
                chacha::xor(s, 1, nonce, msg, outb);
                t1 = clock_ns();
                sink += outb[0];
            } else { print("unknown test"); exit(2); }
            tm[i] = t1 - t0;
        }
        if chunk == 0 {
            // The first chunk is warm-up: it sets the crop thresholds.
            var sorted = copy(tm);
            sort(sorted) { x, y => x < y };
            for k in NCROP {
                if k == 0 { thr[k] = 0x7fffffffffffffff; } else { thr[k] = sorted[(CH * pct[k]) as i64]; }
            }
        } else {
            for i in CH {
                for k in NCROP {
                    if tm[i] < thr[k] { add(w[k], cls[i], tm[i]); }
                }
            }
            done += CH;
        }
        chunk++;
    }
    var maxt = 0.0;
    var line: u8[>..] = [];
    for k in NCROP {
        let t = tval(w[k]);
        if abs(t) > maxt { maxt = abs(t); }
        format(line, " p", (pct[k] * 100) as i64, "=", t);
    }
    let secs = (clock_ns() - t_start) / 1e9;
    print(test, " samples=", done, " max|t|=", maxt, if maxt < 4.5 { " PASS" } else { " LEAK" },
          "  [", line, " ] means(ns) ", w[0].m0, "/", w[0].m1, " in ", secs, "s (sink ", sink % 10, ")");
}
