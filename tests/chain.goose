// Chain validation against generated test PKIs (tests/data/pki.txt), and the bundled Mozilla roots' own signatures.
import tls from "..";
import support;
import std;
import os;

let PKI = embed_file("data/pki.txt");

var failures = 0;

fn check(what: const u8[:], good: bool) {
    if good { return; }
    failures++;
    print("FAILED: ", what, "\n");
}

// True when `needle` occurs in `hay`.
fn contains(hay: const u8[:], needle: const u8[:]) -> bool {
    if needle.len > hay.len { return false; }
    for i in hay.len - needle.len + 1 {
        var same = true;
        for j in needle.len { if hay[i + j] != needle[j] { same = false; break; } }
        if same { return true; }
    }
    return false;
}

// The roots whose own signature cannot be verified, by the common name in their subject.
fn root_name(k: i64) -> const u8[:] {
    if k == 0 { return "Certum Trusted Network CA"; }
    if k == 1 { return "TWCA Root Certification Authority"; }
    if k == 2 { return "ACCVRAIZ1"; }
    return "e-Szigno TLS Root CA 2023";
}

fn field(name: const u8[:]) -> u8[>..] {
    for line in split(PKI, '\n') {
        let f = split(line, ' ');
        if f.len == 2 && f[0] == name { return support::unhex(f[1]); }
    }
    print("missing ", name, "\n");
    exit(2);
}

// A list of certificates in the 3-byte-length layout.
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

fn run(peer: const u8[:], host: const u8[:], now: i64, extra: const u8[:]) -> chain::Reason {
    return chain::verify(peer, host, now, "", extra);
}

fn main() {
    let ed_leaf = field("ed_leaf");
    let ed_inter = field("ed_inter");
    let ed_root = field("ed_root");
    let none: u8[>..] = [];
    let leaf = x509::parse(ed_leaf);
    check("leaf parses", leaf.ok);
    let now = leaf.not_before + 1000;
    let full = list(ed_leaf, ed_inter);
    let anchors = list(ed_root, none);
    check("ed25519 chain through an intermediate", run(full, "test.example", now, anchors) == chain::Reason.Ok);
    check("upper-case host", run(full, "TEST.example", now, anchors) == chain::Reason.Ok);
    check("wildcard one label", run(full, "a.wild.example", now, anchors) == chain::Reason.Ok);
    check("wildcard not the bare domain", run(full, "wild.example", now, anchors) == chain::Reason.NameMismatch);
    check("wildcard not two labels", run(full, "a.b.wild.example", now, anchors) == chain::Reason.NameMismatch);
    check("other name", run(full, "other.example", now, anchors) == chain::Reason.NameMismatch);
    check("IP address", run(full, "192.0.2.7", now, anchors) == chain::Reason.Ok);
    check("other IP address", run(full, "192.0.2.8", now, anchors) == chain::Reason.NameMismatch);
    check("expired", run(full, "test.example", leaf.not_after + 1, anchors) == chain::Reason.Expired);
    check("not yet valid", run(full, "test.example", leaf.not_before - 1, anchors) == chain::Reason.NotYetValid);
    check("missing intermediate", run(list(ed_leaf, none), "test.example", now, anchors) == chain::Reason.UnknownIssuer);
    check("wrong root", run(full, "test.example", now, list(field("ec_root"), none)) == chain::Reason.UnknownIssuer);
    check("no roots at all", run(full, "test.example", now, none) == chain::Reason.UnknownIssuer);
    check("bundled roots do not trust the test root", chain::verify(full, "test.example", now, roots::bundled(), none) == chain::Reason.UnknownIssuer);
    check("the intermediate as anchor", run(list(ed_leaf, none), "test.example", now, list(ed_inter, none)) == chain::Reason.Ok);
    check("a leaf cannot sign (leaf used as intermediate)", run(list(field("ed_root"), ed_leaf), "test.example", now, anchors) != chain::Reason.Ok);
    var bad_leaf: u8[>..] = [];
    bad_leaf.append(ed_leaf);
    bad_leaf[bad_leaf.len - 3] ^= 1;
    check("damaged leaf signature", run(list(bad_leaf, ed_inter), "test.example", now, anchors) == chain::Reason.BadSignature);
    check("garbage", run(list("not a certificate", none), "test.example", now, anchors) == chain::Reason.Malformed);

    for kind in ["ec", "rsa"] {
        var name: u8[>..] = [];
        name.append(kind);
        name.append("_leaf");
        var root_name: u8[>..] = [];
        root_name.append(kind);
        root_name.append("_root");
        let l = field(name);
        let r = field(root_name);
        let lc = x509::parse(l);
        check("leaf parses", lc.ok);
        check(kind, run(list(l, none), "test.example", lc.not_before + 1000, list(r, none)) == chain::Reason.Ok);
    }

    // CertificateVerify-style signatures from each leaf key over the fixed message.
    let message = field("message");
    check("Ed25519 signature", ed25519::verify(leaf.spki_key, message, field("ed_sig")));
    check("Ed25519 wrong message", !ed25519::verify(leaf.spki_key, "other", field("ed_sig")));
    let ec_der = field("ec_leaf");
    let ec = x509::parse(ec_der);
    let digest = sha256::hash(message);
    check("ECDSA P-256 signature from openssl", ecdsa::verify(256, ec.spki_key, digest[..], field("ec_sig")));
    let rsa_der = field("rsa_leaf");
    let rsa_leaf = x509::parse(rsa_der);
    check("RSA-PSS signature from openssl", rsa::verify_pss(rsa_leaf.spki_key, 256, message, field("rsa_pss_sig")));
    check("RSA-PSS wrong hash", !rsa::verify_pss(rsa_leaf.spki_key, 384, message, field("rsa_pss_sig")));

    // Every bundled Mozilla root: it parses, and its own signature verifies when the key type is supported.
    let bundle = roots::bundled();
    var pos = 0;
    var count = 0;
    var verified = 0;
    var unsupported = 0;
    // The roots whose own signature this library cannot verify are exactly these four: three sign themselves with
    // SHA-1 and RSA PKCS#1 v1.5 (which goose-tls refuses on purpose) and one with ECDSA P-521 and SHA-512 (not
    // implemented). The test names them, so a bundle update that adds or drops one is noticed and the documentation
    // (README and site) is brought up to date.
    let sha1_rsa:     u8[9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05];
    let ecdsa_sha512: u8[8] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04];
    var named: i64[4] = [0; 4];
    while pos < bundle.len {
        let d = chain::next_entry(bundle, pos);
        count++;
        let c = x509::parse(d);
        check("bundled root parses", c.ok);
        if !c.ok { continue; }
        let sig = chain::signature_ok(c, c);
        if sig == chain::Reason.Ok { verified++; }
        else if sig == chain::Reason.Unsupported {
            unsupported++;
            for k in 4 {
                if contains(c.subject, root_name(k)) {
                    named[k]++;
                    check("the SHA-1 roots use RSA PKCS#1 v1.5 with SHA-1", k == 3 || contains(c.sig_alg, sha1_rsa));
                    check("the P-521 root uses ECDSA with SHA-512", k != 3 || contains(c.sig_alg, ecdsa_sha512));
                }
            }
        }
        else { check("bundled root self-signature", false); }
    }
    print("bundled roots: ", count, " parsed, ", verified, " self-signatures verified, ", unsupported, " with unsupported algorithms\n");
    check("exactly four roots are unsupported", unsupported == 4);
    check("they are the four named in the documentation", named[0] == 1 && named[1] == 1 && named[2] == 1 && named[3] == 1);
    check("a bundle of Mozilla's roots", count > 100);
    check("most roots verify", verified * 10 > count * 6);

    print(if failures == 0 { "chain: ok" } else { "chain: FAILED" }, "\n");
    if failures > 0 { exit(1); }
}
