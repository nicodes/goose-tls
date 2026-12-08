"""Build a native self-check program against the library and run it."""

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
    print("Built and verified goose-tls")


if __name__ == "__main__":
    main()
