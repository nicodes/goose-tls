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
import shlex
import shutil
import statistics
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
BASE = ROOT / ".artifacts" / "bench"
ART = BASE
PKI = BASE / "pki"
# CPUID bits cleared for OpenSSL and aws-lc so they run their generic code, like the plain x86-64 baseline: PCLMULQDQ, SSSE3,
# SSE4.1, SSE4.2, MOVBE, POPCNT, AES-NI, OSXSAVE, AVX, F16C, RDRAND (word 1) and BMI1, AVX2, BMI2, AVX-512, RDSEED, ADX, SHA (word 2).
IA32CAP = "~0x7ad8020200000000:~0xe00f0128"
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


def cc_wrapper(mode):
    """A `cc` that adds the CPU flags of the build mode, put first on PATH for goose build and cargo, so both sides of every
    comparison are compiled for the same CPU. `baseline` is the architecture's default instruction set (x86-64 with SSE2,
    what a user's plain `goose build` or `cargo build` produces); `native` is -march=native on both sides. Returns the
    environment to build with and the flags, for the results file."""
    real = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
    if real is None:
        sys.exit("no C compiler on PATH")
    machine = platform.machine().lower()
    if mode == "native":
        flags = ["-march=native"] if machine in ("x86_64", "amd64") else ["-mcpu=native"]
    elif machine in ("x86_64", "amd64"):
        # GCC and Clang spell the baseline CPU x86-64 and have a generic tuning; Zig's clang spells it x86_64 and tunes for it.
        for candidate in (["-march=x86-64", "-mtune=generic"], ["-march=x86_64"]):
            probe = subprocess.run([real, *candidate, "-c", "-x", "c", "-", "-o", os.devnull], input="int x;", capture_output=True, text=True)
            if probe.returncode == 0:
                flags = candidate
                break
        else:
            sys.exit("the C compiler accepts neither -march=x86-64 nor -march=x86_64")
    else:
        flags = []  # arm64 compilers default to the architecture baseline
    bin_dir = BASE / "cc" / mode
    bin_dir.mkdir(parents=True, exist_ok=True)
    script = bin_dir / "cc"
    script.write_text("#!/bin/sh\nexec %s %s \"$@\"\n" % (shlex.quote(real), " ".join(flags)))
    script.chmod(0o755)
    env = {**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}", "CC": str(script)}
    # Baseline: the default Rust target (no target-cpu) and every RustCrypto crate that detects CPU features at run time is
    # forced to its portable software path. The sha2 crate's `force-soft` is a Cargo feature (benchmarks/reference Cargo.toml).
    soft = ["--cfg", "aes_force_soft", "--cfg", "polyval_force_soft", "--cfg", "chacha20_force_soft", "--cfg", "poly1305_force_soft",
            "--cfg", 'curve25519_dalek_backend="serial"']
    rustflags = ["-C", "target-cpu=native"] if mode == "native" else soft
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(rustflags)
    env.pop("RUSTFLAGS", None)
    info = {"mode": mode, "goose_c_compiler": real, "goose_c_flags": flags + ["-O2"],
            "rust_target_cpu": "native" if mode == "native" else "default (x86-64 baseline)" if machine in ("x86_64", "amd64") else "default",
            "rustflags": " ".join(rustflags), "sha2": "Cargo feature force-soft",
            "openssl_ia32cap": None if mode == "native" else IA32CAP,
            "reference_c_flags": "aws-lc-sys is built by the cc crate with the same wrapper (" + " ".join(flags or ["no extra flags"]) + ")",
            "runtime_dispatch": "OpenSSL and aws-lc choose AES-NI, SHA, PCLMULQDQ and AVX2/AVX-512 code at run time whatever the build flags; "
                                "the runs mask those CPU features with OPENSSL_ia32cap, and a row that the mask does not change is marked as hardware-assisted"}
    return env, info


def build_goose(env):
    ART.mkdir(parents=True, exist_ok=True)
    for name in ("prims", "handshake", "floor"):
        sh(["goose", "build", HERE / f"{name}.goose", "-o", ART / name], env=env)


def build_reference(env):
    if not shutil.which("cargo"):
        print("cargo is not installed: the rustls and RustCrypto reference rows are skipped", file=sys.stderr)
        return None
    sh(["cargo", "build", "--release", "--locked", "--manifest-path", HERE / "reference" / "tlsbench" / "Cargo.toml",
        "--target-dir", ART / "reference"], env=env)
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


MODE = "baseline"


def run_env():
    """Environment of every reference run: where the PKI is, and in the baseline build the CPU features OpenSSL and aws-lc may use."""
    env = {**os.environ, "PKI": str(BASE)}
    if MODE == "baseline":
        env["OPENSSL_ia32cap"] = IA32CAP
    else:
        env.pop("OPENSSL_ia32cap", None)
    return env


def run_openssl(name, args, unit, cpu):
    out = subprocess.run(pinned(["openssl", "speed", "-seconds", "1", *args], cpu), capture_output=True, text=True, env=run_env()).stdout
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
    ap.add_argument("--build", choices=("baseline", "native"), default="baseline",
                    help="CPU flags for the Goose C and the Rust references: baseline (default, published) or native")
    ap.add_argument("benchmarks", nargs="*")
    args = ap.parse_args()
    wanted = args.benchmarks or ["prims", "handshake", "bulk", "memory"]
    global ART, MODE
    MODE = args.build
    ART = BASE / args.build
    env, build_info = cc_wrapper(args.build)
    build_goose(env)
    make_pki()
    ref = None if args.no_reference else build_reference(env)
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
                record(parse(sh(pinned([ref, "prims"], args.cpu), env=run_env()).stdout))
        if "handshake" in wanted:
            for kind in KINDS:
                out = sh(pinned([ART / "handshake", "replay", PKI / f"{kind}_flight.bin", PKI / f"{kind}_root.der"], args.cpu)).stdout
                for k, (v, u) in parse(out).items():
                    samples.setdefault(f"goose_tls_{kind}_{k}", []).append(v)
                    units[f"goose_tls_{kind}_{k}"] = u
                if ref:
                    for which in ("awslc", "rustcrypto"):
                        out = sh(pinned([ref, "hs", which, kind, "chacha"], args.cpu), env=run_env()).stdout
                        record(parse(out))
        if "bulk" in wanted:
            for kind in ("ed",):
                out = sh(pinned([ART / "handshake", "bulk", PKI / f"{kind}_flight.bin", PKI / f"{kind}_root.der"], args.cpu)).stdout
                record(parse(out))
                if ref:
                    for which in ("awslc", "rustcrypto"):
                        out = sh(pinned([ref, "bulk", which, "chacha"], args.cpu), env=run_env()).stdout
                        record(parse(out))
        if "memory" in wanted:
            for kind in KINDS:
                out = sh(pinned([ART / "handshake", "mem", PKI / f"{kind}_flight.bin", PKI / f"{kind}_root.der"], args.cpu)).stdout
                got = parse(out)
                floor = parse(sh(pinned([ART / "floor"], args.cpu)).stdout)["mem_floor_pages"][0]
                heap = got["mem_heap_per_connection"][0]
                inline = (got["mem_static_pages"][0] - floor) * 4096.0 / 31
                for name, v in (("mem_heap_per_connection", heap), ("mem_inline_per_connection", inline), ("mem_per_connection", heap + inline)):
                    samples.setdefault(f"goose_tls_{kind}_{name}", []).append(v)
                    units[f"goose_tls_{kind}_{name}"] = "bytes"
                if ref:
                    for which in ("awslc", "rustcrypto"):
                        out = sh(pinned([ref, "mem", which, kind], args.cpu), env=run_env()).stdout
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
        "build": build_info,
        "references": lock_versions(),
        "metrics": {k: {**v, "unit": units.get(k, "")} for k, v in summarise(samples).items()},
    }
    suffix = "" if args.build == "baseline" else "-native"
    out = HERE / "results" / f"{today}-v{version}{suffix}.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps(result, indent=2) + "\n")
    width = max((len(k) for k in samples), default=10)
    for k in sorted(samples):
        m = result["metrics"][k]
        print(f"{k:<{width}}  {m['median']:>14.1f} {m['unit']:<8} [{m['min']:.1f}..{m['max']:.1f}]")
    print(f"wrote {out.relative_to(ROOT)}", file=sys.stderr)


if __name__ == "__main__":
    main()
