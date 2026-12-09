"""Runs goose-tls's benchmarks and the reference programs interleaved, and writes results/<date>-v<version>.json.

    python benchmarks/run.py [--cpu N] [--rounds R] [--no-reference] [--label TEXT] [prims] [handshake] [bulk] [memory]

Everything runs pinned to one CPU with taskset (when it exists). The variants of one benchmark run in turn inside every
round, so noise on a shared machine hits them alike; the table shows the median and the min..max spread over the
rounds, and the JSON file keeps every raw run. The reference programs (rustls with the aws-lc-rs and RustCrypto
providers, RustCrypto primitives) are built with `cargo --locked` from benchmarks/reference/ into the git-ignored
.artifacts/bench; OpenSSL is the system `openssl speed`. Development-only: nothing here is part of the product build.
"""

import argparse
import datetime
import json
import os
import platform
import re
import shutil
import statistics
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
ART = ROOT / ".artifacts" / "bench"
PKI = ART / "pki"
KINDS = {"ed": "ed25519", "ec": "ecdsa_p256", "rsa": "rsa2048"}


def sh(cmd, **kw):
    return subprocess.run([str(c) for c in cmd], check=True, capture_output=True, text=True, **kw)


def version_of(cmd):
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        return (out.stdout or out.stderr).strip().splitlines()[0]
    except (OSError, IndexError, subprocess.TimeoutExpired):
        return "unavailable"


def pinned(cmd, cpu):
    return (["taskset", "-c", str(cpu)] if shutil.which("taskset") else []) + [str(c) for c in cmd]


def lock_versions():
    versions = {}
    lock = HERE / "reference" / "tlsbench" / "Cargo.lock"
    if lock.exists():
        text = lock.read_text()
        for name in ("rustls", "rustls-rustcrypto", "aws-lc-rs", "aws-lc-sys", "x25519-dalek", "ed25519-dalek", "curve25519-dalek", "p256", "sha2", "chacha20poly1305", "aes-gcm"):
            m = re.search(r'name = "%s"\nversion = "([^"]+)"' % re.escape(name), text)
            if m:
                versions[name] = m.group(1)
    return versions


def build_goose():
    ART.mkdir(parents=True, exist_ok=True)
    for name in ("prims", "handshake"):
        sh(["goose", "build", HERE / f"{name}.goose", "-o", ART / name])


def build_reference():
    if not shutil.which("cargo"):
        print("cargo is not installed: the rustls and RustCrypto reference rows are skipped", file=sys.stderr)
        return None
    sh(["cargo", "build", "--release", "--locked", "--manifest-path", HERE / "reference" / "tlsbench" / "Cargo.toml",
        "--target-dir", ART / "reference"])
    return ART / "reference" / "release" / "tlsbench"


def make_pki():
    """A root and a leaf per key type (leaf for test.example), the deterministic ClientHello, and the recorded server flights."""
    PKI.mkdir(parents=True, exist_ok=True)
    ext = PKI / "ext.cnf"
    ext.write_text("subjectAltName=DNS:test.example\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n")
    keygen = {"ed": ["genpkey", "-algorithm", "ed25519"], "ec": ["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
              "rsa": ["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"]}
    for kind, gen in keygen.items():
        if (PKI / f"{kind}_flight.bin").exists():
            continue
        for part in ("root", "leaf"):
            sh(["openssl", *gen, "-out", PKI / f"{kind}_{part}.key"])
        sh(["openssl", "req", "-x509", "-new", "-key", PKI / f"{kind}_root.key", "-subj", "/CN=Bench Root", "-days", "3650", "-out", PKI / f"{kind}_root.pem"])
        sh(["openssl", "req", "-new", "-key", PKI / f"{kind}_leaf.key", "-subj", "/CN=test.example", "-out", PKI / f"{kind}_leaf.csr"])
        sh(["openssl", "x509", "-req", "-in", PKI / f"{kind}_leaf.csr", "-CA", PKI / f"{kind}_root.pem", "-CAkey", PKI / f"{kind}_root.key",
            "-CAcreateserial", "-days", "3650", "-extfile", ext, "-out", PKI / f"{kind}_leaf.pem"])
        sh(["openssl", "x509", "-in", PKI / f"{kind}_root.pem", "-outform", "DER", "-out", PKI / f"{kind}_root.der"])
        if not (PKI / "hello.bin").exists():
            sh([ART / "handshake", "hello", PKI / "hello.bin"])
        sh([sys.executable, HERE / "capture_flight.py", PKI / "hello.bin", PKI / f"{kind}_leaf.pem", PKI / f"{kind}_leaf.key", PKI / f"{kind}_flight.bin"])


def parse(out):
    metrics = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 3 and re.match(r"^-?[0-9.eE+]+$", parts[1]):
            metrics[parts[0]] = (float(parts[1]), parts[2])
    return metrics


def openssl_speed():
    """OpenSSL's own numbers (AES-NI and the rest of its assembly), one short `speed` run per algorithm."""
    rows = {}
    jobs = {"openssl_chacha20poly1305_16k": (["-evp", "chacha20-poly1305", "-bytes", "16384"], "MB/s"),
            "openssl_aes128gcm_16k": (["-evp", "aes-128-gcm", "-bytes", "16384"], "MB/s"),
            "openssl_sha256_16k": (["-evp", "sha256", "-bytes", "16384"], "MB/s"),
            "openssl_x25519": (["ecdhx25519"], "ops/s"), "openssl_ed25519_verify": (["ed25519"], "ops/s"),
            "openssl_p256_verify": (["ecdsap256"], "ops/s"), "openssl_rsa2048_verify": (["rsa2048"], "ops/s")}
    return jobs


def run_openssl(name, args, unit, cpu):
    out = subprocess.run(pinned(["openssl", "speed", "-seconds", "1", *args], cpu), capture_output=True, text=True).stdout
    lines = [l for l in out.splitlines() if l and not l.startswith(("version", "built", "options", "CPUINFO", "The 'numbers"))]
    last = lines[-1].split()
    if unit == "MB/s":
        return float(last[-1].rstrip("k")) / 1000.0
    # sign/s and verify/s columns for the public-key rows: verify is the second rate
    return float(last[-1]) if name.endswith("verify") and name != "openssl_ed25519_verify" else float(last[-1])


def summarise(samples):
    return {k: {"median": statistics.median(v), "min": min(v), "max": max(v), "runs": v} for k, v in samples.items()}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cpu", default="5")
    ap.add_argument("--rounds", type=int, default=7)
    ap.add_argument("--no-reference", action="store_true")
    ap.add_argument("--label", default="")
    ap.add_argument("benchmarks", nargs="*")
    args = ap.parse_args()
    wanted = args.benchmarks or ["prims", "handshake", "bulk", "memory"]
    build_goose()
    make_pki()
    ref = None if args.no_reference else build_reference()
    samples = {}   # metric -> list of values
    units = {}

    def record(metrics, prefix=""):
        for k, (v, u) in metrics.items():
            samples.setdefault(prefix + k, []).append(v)
            units[prefix + k] = u

    for rnd in range(args.rounds):
        print(f"round {rnd + 1}/{args.rounds}", file=sys.stderr)
        if "prims" in wanted:
            record(parse(sh(pinned([ART / "prims"], args.cpu)).stdout))
            if ref:
                record(parse(sh(pinned([ref, "prims"], args.cpu), env={**os.environ, "PKI": str(ART)}).stdout))
        if "handshake" in wanted:
            for kind in KINDS:
                out = sh(pinned([ART / "handshake", "replay", PKI / f"{kind}_flight.bin", PKI / f"{kind}_root.der"], args.cpu)).stdout
                for k, (v, u) in parse(out).items():
                    samples.setdefault(f"goose_tls_{kind}_{k}", []).append(v)
                    units[f"goose_tls_{kind}_{k}"] = u
                if ref:
                    for which in ("awslc", "rustcrypto"):
                        out = sh(pinned([ref, "hs", which, kind, "chacha"], args.cpu), env={**os.environ, "PKI": str(ART)}).stdout
                        record(parse(out))
        if "bulk" in wanted:
            for kind in ("ed",):
                out = sh(pinned([ART / "handshake", "bulk", PKI / f"{kind}_flight.bin", PKI / f"{kind}_root.der"], args.cpu)).stdout
                record(parse(out))
                if ref:
                    for which in ("awslc", "rustcrypto"):
                        out = sh(pinned([ref, "bulk", which, "chacha"], args.cpu), env={**os.environ, "PKI": str(ART)}).stdout
                        record(parse(out))
        if "memory" in wanted:
            for kind in KINDS:
                out = sh(pinned([ART / "handshake", "mem", PKI / f"{kind}_flight.bin", PKI / f"{kind}_root.der"], args.cpu)).stdout
                for k, (v, u) in parse(out).items():
                    samples.setdefault(f"goose_tls_{kind}_{k}", []).append(v)
                    units[f"goose_tls_{kind}_{k}"] = "bytes"
                if ref:
                    for which in ("awslc", "rustcrypto"):
                        out = sh(pinned([ref, "mem", which, kind], args.cpu), env={**os.environ, "PKI": str(ART)}).stdout
                        record(parse(out))
    if "prims" in wanted and shutil.which("openssl"):
        for name, (a, unit) in openssl_speed().items():
            for _ in range(max(3, args.rounds // 2)):
                samples.setdefault(name, []).append(run_openssl(name, a, unit, args.cpu))
                units[name] = unit

    version = re.search(r'return "([^"]+)"', (ROOT / "tls.goose").read_text()).group(1)
    today = datetime.date.today().isoformat()
    result = {
        "project": "goose-tls", "version": version, "date": today, "label": args.label,
        "commit": version_of(["git", "-C", str(ROOT), "rev-parse", "HEAD"]),
        "machine": {"cpu": next((l.split(":", 1)[1].strip() for l in open("/proc/cpuinfo") if l.startswith("model name")), platform.processor()),
                    "os": platform.platform(), "kernel": platform.release(), "python": platform.python_version()},
        "pinning": {"tool": "taskset", "cpu": args.cpu, "rounds": args.rounds, "interleaved": True},
        "compilers": {"goose": version_of(["goose", "--version"]), "c": version_of(["cc", "--version"]), "rustc": version_of(["rustc", "--version"]),
                      "openssl": version_of(["openssl", "version"])},
        "references": lock_versions(),
        "metrics": {k: {**v, "unit": units.get(k, "")} for k, v in summarise(samples).items()},
    }
    out = HERE / "results" / f"{today}-v{version}.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps(result, indent=2) + "\n")
    width = max((len(k) for k in samples), default=10)
    for k in sorted(samples):
        m = result["metrics"][k]
        print(f"{k:<{width}}  {m['median']:>14.1f} {m['unit']:<8} [{m['min']:.1f}..{m['max']:.1f}]")
    print(f"wrote {out.relative_to(ROOT)}", file=sys.stderr)


if __name__ == "__main__":
    main()
