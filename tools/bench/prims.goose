// Primitive and verification benchmarks. Build native in release mode and run pinned to one CPU:
//     goose build tools/bench/prims.goose -o prims && taskset -c 5 ./prims [filter]
// Each line is "name value unit" so tools/bench/run.py can take medians.
import tls from "../..";
import std;
import os;

let PKI = embed_file("../../tests/data/pki.txt");

fn unhex(s: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    var i = 0;
    while i + 1 < s.len {
        let a = if s[i] <= '9' { s[i] - '0' } else { s[i] - 'a' + 10 };
        let b = if s[i + 1] <= '9' { s[i + 1] - '0' } else { s[i + 1] - 'a' + 10 };
        out.push((a << 4) | b);
        i += 2;
    }
    return out;
}

fn field(name: const u8[:]) -> u8[>..] {
    for line in split(PKI, '\n') {
        let f = split(line, ' ');
        if f.len == 2 && f[0] == name { return unhex(f[1]); }
    }
    exit(2);
}

fn list(a: const u8[:], b: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    for part in [a, b] {
        if part.len == 0 { continue; }
        out.push((part.len >> 16) as! u8);
        out.push((part.len >> 8) as! u8);
        out.push(part.len as! u8);
        out.append(part);
    }
    return out;
}

var sink: u64 = 0;
let MIN_NS = 400000000;   // each measurement runs for at least 0.4 s

fn report(name: const u8[:], per_sec: f64, unit: const u8[:]) {
    print(name, " ", per_sec, " ", unit, "\n");
}

// Runs body repeatedly until MIN_NS has passed; returns operations per second.
// Goose has no closures, so each benchmark below is its own loop through this macro-like pattern.
fn rate(iters: i64, t0: i64) -> f64 {
    return iters * 1000000000.0 / (clock_ns() - t0);
}

fn want(filter: const u8[:], name: const u8[:]) -> bool {
    if filter.len == 0 { return true; }
    if filter.len > name.len { return false; }
    for i in name.len - filter.len + 1 {
        var same = true;
        for j in filter.len { if name[i + j] != filter[j] { same = false; break; } }
        if same { return true; }
    }
    return false;
}

fn main() {
    let a = args();
    var filter: const u8[:] = "";
    if a.len > 1 { filter = a[1]; }
    let key:   u8[32] = [7; 32];
    let nonce: u8[12] = [9; 12];
    let aad:   u8[13] = [3; 13];
    var pt: u8[16384] = [0; 16384];
    for i in pt.len { pt[i] = (i * 31) as! u8; }
    var ct: u8[16384] = [0; 16384];

    if want(filter, "chacha20poly1305_seal_16k") {
        var n = 0; let t0 = clock_ns();
        while clock_ns() - t0 < MIN_NS { let t = aead::seal(key, nonce, aad, pt, ct); sink += t[0]; n++; }
        report("chacha20poly1305_seal_16k", rate(n, t0) * 16384 / 1000000, "MB/s");
    }
    if want(filter, "chacha20poly1305_open_16k") {
        let t = aead::seal(key, nonce, aad, pt, ct);
        var back: u8[16384] = [0; 16384];
        var n = 0; let t0 = clock_ns();
        while clock_ns() - t0 < MIN_NS { if aead::open(key, nonce, aad, ct, t, back) { sink++; } n++; }
        report("chacha20poly1305_open_16k", rate(n, t0) * 16384 / 1000000, "MB/s");
    }
    if want(filter, "chacha20_xor_16k") {
        var n = 0; let t0 = clock_ns();
        while clock_ns() - t0 < MIN_NS { chacha::xor(key, 1, nonce, pt, ct); sink += ct[5]; n++; }
        report("chacha20_xor_16k", rate(n, t0) * 16384 / 1000000, "MB/s");
    }
    if want(filter, "poly1305_16k") {
        var n = 0; let t0 = clock_ns();
        while clock_ns() - t0 < MIN_NS { let t = poly1305::mac(key, pt); sink += t[0]; n++; }
        report("poly1305_16k", rate(n, t0) * 16384 / 1000000, "MB/s");
    }
    if want(filter, "aes128gcm_seal_16k") {
        var n = 0; let t0 = clock_ns();
        while clock_ns() - t0 < MIN_NS { let t = aes_gcm::seal(key[0..16], nonce, aad, pt, ct); sink += t[0]; n++; }
        report("aes128gcm_seal_16k", rate(n, t0) * 16384 / 1000000, "MB/s");
    }
    if want(filter, "aes128gcm_open_16k") {
        let t = aes_gcm::seal(key[0..16], nonce, aad, pt, ct);
        var back: u8[16384] = [0; 16384];
        var n = 0; let t0 = clock_ns();
        while clock_ns() - t0 < MIN_NS { if aes_gcm::open(key[0..16], nonce, aad, ct, t, back) { sink++; } n++; }
        report("aes128gcm_open_16k", rate(n, t0) * 16384 / 1000000, "MB/s");
    }
    if want(filter, "aes128_ctr_16k") {
        let p = aes_gcm::prepare(key[0..16], nonce);
        var n = 0; let t0 = clock_ns();
        while clock_ns() - t0 < MIN_NS { aes_gcm::ctr_xor(p, nonce, pt, ct); sink += ct[5]; n++; }
        report("aes128_ctr_16k", rate(n, t0) * 16384 / 1000000, "MB/s");
    }
    if want(filter, "ghash_16k") {
        let p = aes_gcm::prepare(key[0..16], nonce);
        var y: u64[2] = [0; 2];
        var n = 0; let t0 = clock_ns();
        while clock_ns() - t0 < MIN_NS { aes_gcm::ghash_bytes(y, p.g, pt); n++; }
        sink += y[0];
        report("ghash_16k", rate(n, t0) * 16384 / 1000000, "MB/s");
    }
    if want(filter, "aes128_prepare") {
        var n = 0; let t0 = clock_ns();
        while clock_ns() - t0 < MIN_NS { let p = aes_gcm::prepare(key[0..16], nonce); sink += p.ej0[0]; n++; }
        report("aes128_prepare", rate(n, t0), "ops/s");
    }
    if want(filter, "sha256_16k") {
        var n = 0; let t0 = clock_ns();
        while clock_ns() - t0 < MIN_NS { let h = sha256::hash(pt); sink += h[0]; n++; }
        report("sha256_16k", rate(n, t0) * 16384 / 1000000, "MB/s");
    }
    if want(filter, "sha512_16k") {
        var n = 0; let t0 = clock_ns();
        while clock_ns() - t0 < MIN_NS { let h = sha512::hash512(pt); sink += h[0]; n++; }
        report("sha512_16k", rate(n, t0) * 16384 / 1000000, "MB/s");
    }
    if want(filter, "x25519_scalarmult") {
        var k: u8[32] = [0x42; 32];
        let p = x25519::base(k);
        var n = 0; let t0 = clock_ns();
        while clock_ns() - t0 < MIN_NS { let r = x25519::scalarmult(k, p); k[1] = r[0]; n++; }
        sink += k[1];
        report("x25519_scalarmult", rate(n, t0), "ops/s");
    }
    if want(filter, "x25519_base") {
        var k: u8[32] = [0x42; 32];
        var n = 0; let t0 = clock_ns();
        while clock_ns() - t0 < MIN_NS { let r = x25519::base(k); k[1] = r[0]; n++; }
        sink += k[1];
        report("x25519_base", rate(n, t0), "ops/s");
    }

    let message = field("message");
    let ed_leaf = field("ed_leaf");
    let leaf = x509::parse(ed_leaf);
    let ed_sig = field("ed_sig");
    if want(filter, "ed25519_verify") {
        var n = 0; let t0 = clock_ns();
        while clock_ns() - t0 < MIN_NS { if ed25519::verify(leaf.spki_key, message, ed_sig) { sink++; } n++; }
        report("ed25519_verify", rate(n, t0), "ops/s");
    }
    let ec_der = field("ec_leaf");
    let ec = x509::parse(ec_der);
    let digest = sha256::hash(message);
    let ec_sig = field("ec_sig");
    if want(filter, "ecdsa_p256_verify") {
        var n = 0; let t0 = clock_ns();
        while clock_ns() - t0 < MIN_NS { if ecdsa::verify(256, ec.spki_key, digest[..], ec_sig) { sink++; } n++; }
        report("ecdsa_p256_verify", rate(n, t0), "ops/s");
    }
    let rsa_der = field("rsa_leaf");
    let rsa_leaf = x509::parse(rsa_der);
    let rsa_sig = field("rsa_pss_sig");
    if want(filter, "rsa2048_pss_verify") {
        var n = 0; let t0 = clock_ns();
        while clock_ns() - t0 < MIN_NS { if rsa::verify_pss(rsa_leaf.spki_key, 256, message, rsa_sig) { sink++; } n++; }
        report("rsa2048_pss_verify", rate(n, t0), "ops/s");
    }

    let ed_inter = field("ed_inter");
    let ed_root = field("ed_root");
    let none: u8[>..] = [];
    let now = leaf.not_before + 1000;
    let full = list(ed_leaf, ed_inter);
    let anchors = list(ed_root, none);
    if want(filter, "chain_ed25519_2cert") {
        var n = 0; let t0 = clock_ns();
        while clock_ns() - t0 < MIN_NS { if chain::verify(full, "test.example", now, "", anchors) == chain::Reason.Ok { sink++; } n++; }
        report("chain_ed25519_2cert", rate(n, t0), "ops/s");
    }
    let ec_root = field("ec_root");
    let ecl = list(ec_der, none);
    let eca = list(ec_root, none);
    if want(filter, "chain_p256_1cert") {
        var n = 0; let t0 = clock_ns();
        while clock_ns() - t0 < MIN_NS { if chain::verify(ecl, "test.example", ec.not_before + 1000, "", eca) == chain::Reason.Ok { sink++; } n++; }
        report("chain_p256_1cert", rate(n, t0), "ops/s");
    }
    let rsa_root = field("rsa_root");
    let rl = list(rsa_der, none);
    let ra = list(rsa_root, none);
    if want(filter, "chain_rsa2048_1cert") {
        var n = 0; let t0 = clock_ns();
        while clock_ns() - t0 < MIN_NS { if chain::verify(rl, "test.example", rsa_leaf.not_before + 1000, "", ra) == chain::Reason.Ok { sink++; } n++; }
        report("chain_rsa2048_1cert", rate(n, t0), "ops/s");
    }
    if want(filter, "x509_parse") {
        var n = 0; let t0 = clock_ns();
        while clock_ns() - t0 < MIN_NS { let c = x509::parse(rsa_der); if c.ok { sink++; } n++; }
        report("x509_parse", rate(n, t0), "ops/s");
    }
    if sink == 1 { print("\n"); }
}
