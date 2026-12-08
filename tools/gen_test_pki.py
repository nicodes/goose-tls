"""Generates tests/data/pki.txt: small test PKIs (Ed25519, ECDSA P-256, RSA-2048) made with the openssl command line.

    python tools/gen_test_pki.py

Each line is `name hex`: certificates in DER, the leaf Ed25519 seed (test servers sign with it), and signatures by each
leaf key over a fixed message, for the signature-verification tests. Validity runs from the time of generation for 100 years.
"""

import binascii
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MESSAGE = b"goose-tls test message"
LEAF_EXT = ("basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n"
            "subjectAltName=DNS:test.example,DNS:*.wild.example,IP:192.0.2.7\n")
CA_EXT = "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"
INTER_EXT = "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign\n"


def run(*args, **kwargs):
    return subprocess.run(args, check=True, capture_output=True, **kwargs)


def genkey(path, kind):
    if kind == "ed":
        run("openssl", "genpkey", "-algorithm", "ED25519", "-out", path)
    elif kind == "ec":
        run("openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", path)
    else:
        run("openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", path)


def der_of(pem, path):
    run("openssl", "x509", "-in", pem, "-outform", "DER", "-out", path)
    return Path(path).read_bytes()


def main():
    lines = []
    with tempfile.TemporaryDirectory(prefix="goosetls-pki-") as tmp:
        t = Path(tmp)
        (t / "ca.ext").write_text(CA_EXT)
        (t / "leaf.ext").write_text(LEAF_EXT)
        (t / "inter.ext").write_text(INTER_EXT)
        (t / "msg").write_bytes(MESSAGE)
        for kind in ("ed", "ec", "rsa"):
            genkey(t / f"{kind}_root.key", kind)
            genkey(t / f"{kind}_leaf.key", kind)
            run("openssl", "req", "-x509", "-new", "-key", t / f"{kind}_root.key", "-subj", "/CN=Test Root " + kind, "-days", "36500",
                "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                "-out", t / f"{kind}_root.pem")
            issuer, issuer_key = f"{kind}_root", f"{kind}_root"
            if kind == "ed":
                genkey(t / "ed_inter.key", "ed")
                run("openssl", "req", "-new", "-key", t / "ed_inter.key", "-subj", "/CN=Test Intermediate", "-out", t / "ed_inter.csr")
                run("openssl", "x509", "-req", "-in", t / "ed_inter.csr", "-CA", t / "ed_root.pem", "-CAkey", t / "ed_root.key",
                    "-CAcreateserial", "-days", "36500", "-extfile", t / "inter.ext", "-out", t / "ed_inter.pem")
                lines.append(("ed_root", der_of(t / "ed_root.pem", t / "x.der")))
                lines.append(("ed_inter", der_of(t / "ed_inter.pem", t / "x.der")))
                issuer, issuer_key = "ed_inter", "ed_inter"
            else:
                lines.append((f"{kind}_root", der_of(t / f"{kind}_root.pem", t / "x.der")))
            run("openssl", "req", "-new", "-key", t / f"{kind}_leaf.key", "-subj", "/CN=test.example", "-out", t / f"{kind}_leaf.csr")
            run("openssl", "x509", "-req", "-in", t / f"{kind}_leaf.csr", "-CA", t / f"{issuer}.pem", "-CAkey", t / f"{issuer_key}.key",
                "-CAcreateserial", "-days", "36500", "-extfile", t / "leaf.ext", "-out", t / f"{kind}_leaf.pem")
            lines.append((f"{kind}_leaf", der_of(t / f"{kind}_leaf.pem", t / "x.der")))
            if kind == "ed":
                run("openssl", "pkey", "-in", t / "ed_leaf.key", "-outform", "DER", "-out", t / "ed_leaf.der")
                lines.append(("ed_leaf_seed", (t / "ed_leaf.der").read_bytes()[-32:]))
                run("openssl", "pkeyutl", "-sign", "-inkey", t / "ed_leaf.key", "-rawin", "-in", t / "msg", "-out", t / "ed.sig")
                lines.append(("ed_sig", (t / "ed.sig").read_bytes()))
            elif kind == "ec":
                run("openssl", "dgst", "-sha256", "-sign", t / "ec_leaf.key", "-out", t / "ec.sig", t / "msg")
                lines.append(("ec_sig", (t / "ec.sig").read_bytes()))
            else:
                run("openssl", "pkeyutl", "-sign", "-inkey", t / "rsa_leaf.key", "-rawin", "-in", t / "msg", "-digest", "sha256",
                    "-pkeyopt", "rsa_padding_mode:pss", "-pkeyopt", "rsa_pss_saltlen:32", "-pkeyopt", "rsa_mgf1_md:sha256",
                    "-out", t / "rsa.sig")
                lines.append(("rsa_pss_sig", (t / "rsa.sig").read_bytes()))
    lines.append(("message", MESSAGE))
    (ROOT / "tests" / "data" / "pki.txt").write_text("".join(f"{n} {binascii.hexlify(b).decode()}\n" for n, b in lines), encoding="utf-8")
    print("wrote tests/data/pki.txt:", ", ".join(n for n, _ in lines))


if __name__ == "__main__":
    main()
