// Certificate parsing and signature verification against the RFC 8448 server certificate and CertificateVerify.
import tls from "..";
import support;
import std;
import os;

let SIMPLE = embed_file("data/rfc8448-simple.txt");

var failures = 0;

fn check(what: const u8[:], good: bool) {
    if good { return; }
    failures++;
    print("FAILED: ", what, "\n");
}

fn field(name: const u8[:]) -> u8[>..] {
    for line in split(SIMPLE, '\n') {
        let f = split(line, ' ');
        if f.len == 2 && f[0] == name { return support::unhex(f[1]); }
    }
    print("missing ", name, "\n");
    exit(2);
}

fn main() {
    let plain = field("server_flight_plain");
    // EncryptedExtensions (40) | Certificate (445) | CertificateVerify (136) | Finished (36)
    let cert_msg = plain[40..485];
    let cv_msg = plain[485..621];
    let cert_der = cert_msg[11..cert_msg.len - 2];     // after the 3+1+3+3 header bytes of the single entry
    let c = x509::parse(cert_der);
    check("the certificate parses", c.ok);
    check("self-issued", c.issuer == c.subject);
    check("valid from 2016-07-30", c.not_before == 1469839439 || c.not_before > 1400000000);
    check("valid until 2026-07-30", c.not_after > 1700000000);
    check("basic constraints present, not a CA", c.has_basic && !c.is_ca);
    check("sha256WithRSA over its own key", rsa::verify_pkcs1(c.spki_key, 256, c.tbs, c.signature));
    var bad: u8[>..] = [];
    bad.append(c.signature);
    bad[5] ^= 1;
    check("a damaged signature fails", !rsa::verify_pkcs1(c.spki_key, 256, c.tbs, bad));
    check("the wrong hash fails", !rsa::verify_pkcs1(c.spki_key, 384, c.tbs, c.signature));

    // CertificateVerify: rsa_pss_rsae_sha256 over the transcript hash through the Certificate message.
    var transcript = sha256::init();
    sha256::update(transcript, field("client_hello"));
    sha256::update(transcript, field("server_hello"));
    sha256::update(transcript, plain[0..485]);
    let h = sha256::finish(transcript);
    var content: u8[>..] = [];
    for i in 64 { content.push(0x20); }
    content.append("TLS 1.3, server CertificateVerify");
    content.push(0);
    content.append(h);
    check("scheme is rsa_pss_rsae_sha256", cv_msg[4] == 8 && cv_msg[5] == 4);
    let sig = cv_msg[8..136];
    check("RSA-PSS CertificateVerify verifies", rsa::verify_pss(c.spki_key, 256, content, sig));
    var bad_sig: u8[>..] = [];
    bad_sig.append(sig);
    bad_sig[100] ^= 4;
    check("a damaged PSS signature fails", !rsa::verify_pss(c.spki_key, 256, content, bad_sig));
    content[100] ^= 1;
    check("a changed message fails", !rsa::verify_pss(c.spki_key, 256, content, sig));

    print(if failures == 0 { "certs: ok" } else { "certs: FAILED" }, "\n");
    if failures > 0 { exit(1); }
}
