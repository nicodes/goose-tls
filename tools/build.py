"""Build native programs against the library (a smoke check and the RFC 8448 traces) and run them."""

from pathlib import Path
import os
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS = ROOT / ".artifacts"
EXE = ".exe" if os.name == "nt" else ""


def main():
    ARTIFACTS.mkdir(exist_ok=True)
    subprocess.run(["goose", "check", "--offline", "tls.goose"], cwd=ROOT, check=True)
    with tempfile.TemporaryDirectory(prefix="goose-tls-build-", dir=ARTIFACTS) as scratch:
        exe = Path(scratch) / f"smoke{EXE}"
        subprocess.run(["goose", "build", "--offline", "tests/smoke.goose", "-o", str(exe)], cwd=ROOT, check=True)
        out = subprocess.run([str(exe)], cwd=scratch, check=True, capture_output=True, text=True, timeout=30).stdout
        if "smoke ok" not in out:
            raise AssertionError("native smoke program did not report success")
        # The RFC 8448 traces must also hold in a native build, not only under `goose run`.
        trace = Path(scratch) / f"rfc8448{EXE}"
        subprocess.run(["goose", "build", "--offline", "tests/rfc8448.goose", "-o", str(trace)], cwd=ROOT, check=True)
        out = subprocess.run([str(trace)], cwd=scratch, check=True, capture_output=True, text=True, timeout=120).stdout
        if out.count(": ok") != 5:
            raise AssertionError(f"native RFC 8448 run did not pass every trace:\n{out}")
    print("Built and verified goose-tls")


if __name__ == "__main__":
    main()
