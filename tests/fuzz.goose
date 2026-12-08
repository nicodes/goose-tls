// Fuzz smoke test: mutated certificates, signatures and chains must be rejected or accepted without a crash (an index or
// bounds failure aborts the process). Deterministic, so a failure reproduces; the iteration count is the first argument.
import tls from "..";
import support;
import std;
import os;

let PKI = embed_file("data/pki.txt");

var state: u64 = 0x9e3779b97f4a7c15;

fn next() -> u64 {
    state ^= state << 13;
    state ^= state >> 7;
    state ^= state << 17;
    return state;
}

fn below(n: i64) -> i64 { return (next() % (n as u64)) as! i64; }

fn field(text: const u8[:], name: const u8[:]) -> u8[>..] {
    for line in split(text, '\n') {
        let f = split(line, ' ');
        if f.len == 2 && f[0] == name { return support::unhex(f[1]); }
    }
    exit(2);
}

fn mutate(src: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    out.append(src);
    let edits = 1 + below(4);
    for e in edits {
        if out.len == 0 { out.push(below(256) as! u8); continue; }
        let kind = below(5);
        let at = below(out.len);
        if kind == 0 { out[at] ^= (1 << below(8)) as! u8; }
        else if kind == 1 { out[at] = below(256) as! u8; }
        else if kind == 2 { out.resize(at, 0); }
        else if kind == 3 {
            out.push(0);
            var j = out.len - 1;
            while j > at { out[j] = out[j - 1]; j--; }
            out[at] = below(256) as! u8;
        }
        else {
            var j = at;
            while j + 1 < out.len { out[j] = out[j + 1]; j++; }
            out.pop();
        }
    }
    return out;
}

// Walks every nested element the generic reader accepts.
recursive fn walk(data: const u8[:], depth: i64) -> i64 {
    var r = der::reader(data);
    var n = 0;
    while !der::empty(r) {
        let t = der::next(r);
        if !r.ok { break; }
        n++;
        if depth < 6 && (t.tag & 0x20) != 0 { n += walk(t.content, depth + 1); }
    }
    return n;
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

fn main() {
    let a = args();
    var iterations = 3000;
    if a.len > 1 { let v, ok = parse_int(a[1]); if ok { iterations = v; } }

    var checked = 0;
    var accepted = 0;
    let ed_leaf = field(PKI, "ed_leaf");
    let ed_inter = field(PKI, "ed_inter");
    let ed_root = field(PKI, "ed_root");
    let ec_leaf = field(PKI, "ec_leaf");
    let rsa_leaf = field(PKI, "rsa_leaf");
    let ed_sig = field(PKI, "ed_sig");
    let ec_sig = field(PKI, "ec_sig");
    let rsa_sig = field(PKI, "rsa_pss_sig");
    let message = field(PKI, "message");
    let anchors = list(ed_root, "");
    let ec_der = x509::parse(ec_leaf);
    let rsa_der = x509::parse(rsa_leaf);
    let mut_sources = [ed_leaf[..], ed_inter[..], ed_root[..], ec_leaf[..], rsa_leaf[..]];
    let bundle = roots::bundled();
    for it in iterations {
        var src: u8[>..] = [];
        if it % 5 == 4 {
            // every fifth input starts from a real bundled root instead
            var pos = 0;
            var skip = below(100);
            src.append(chain::next_entry(bundle, pos));
            while skip > 0 && pos < bundle.len { src.clear(); src.append(chain::next_entry(bundle, pos)); skip--; }
        } else {
            src.append(mut_sources[below(mut_sources.len)]);
        }
        let m = mutate(src);
        walk(m, 0);
        let c = x509::parse(m);
        if c.ok { checked++; }
        let peer = list(m, ed_inter);
        if chain::verify(peer, "test.example", 1800000000, "", anchors) == chain::Reason.Ok && m[..] != src[..] { accepted++; }
        let peer2 = list(ed_leaf, m);
        chain::verify(peer2, "test.example", 1800000000, "", anchors);
        // Mutated signatures against good keys, and good signatures with mutated keys.
        let s1 = mutate(ed_sig);
        let s_ec = mutate(ec_sig);
        let s_rsa = mutate(rsa_sig);
        let d = sha256::hash(message);
        if ecdsa::verify(256, ec_der.spki_key, d[..], s_ec) && s_ec[..] != ec_sig[..] { accepted++; }
        if rsa::verify_pss(rsa_der.spki_key, 256, message, s_rsa) && s_rsa[..] != rsa_sig[..] { accepted++; }
        if rsa::verify_pkcs1(m, 256, message, rsa_sig) { accepted++; }
        let leaf_ed = x509::parse(ed_leaf);
        if ed25519::verify(leaf_ed.spki_key, message, s1) && s1[..] != ed_sig[..] { accepted++; }
        ed25519::verify(mutate(leaf_ed.spki_key), message, ed_sig);
        ecdsa::verify(256, mutate(ec_der.spki_key), d[..], ec_sig);
        ecdsa::verify(384, mutate(ec_der.spki_key), d[..], ec_sig);
    }
    print("fuzz: ", iterations, " iterations, ", checked, " mutated certificates still parsed, ", accepted, " accepted\n");
    // A mutated, signed object must never verify.
    if accepted > 0 { print("FAILED: a mutated input was accepted\n"); exit(1); }
}
