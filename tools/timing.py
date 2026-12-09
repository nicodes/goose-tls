"""dudect-style constant-time checks, run natively.

Builds tools/timing/dudect.goose with `goose build`, then runs each secret-handling primitive with about 200,000
samples. A primitive passes when Welch's |t| stays below 10 (dudect's own bar is 4.5; shared CI runners are noisy, so a
failing run is repeated up to twice). The deliberately leaky comparison is the control: it must exceed 10, or the
harness could not see a leak and the whole job fails.
"""

from pathlib import Path
import os
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
EXE = ".exe" if os.name == "nt" else ""
THRESHOLD = 10.0
SECRET_TESTS = [("cteq", 200000), ("poly", 200000), ("chacha", 200000), ("aead", 200000), ("x25519", 200000), ("x25519z", 200000), ("aesgcm", 100000)]
CONTROLS = [("leaky16", 100000)]


def run(exe, test, samples):
    out = subprocess.run([str(exe), test, str(samples)], check=True, capture_output=True, text=True, timeout=600).stdout
    match = re.search(r"max\|t\|=([0-9.eE+-]+)", out)
    if not match:
        raise SystemExit(f"{test}: cannot read the statistic from: {out}")
    print(out.strip(), flush=True)
    return float(match.group(1))


def main():
    (ROOT / ".artifacts").mkdir(exist_ok=True)
    failed = False
    with tempfile.TemporaryDirectory(prefix="goose-tls-timing-", dir=ROOT / ".artifacts") as scratch:
        exe = Path(scratch) / f"dudect{EXE}"
        subprocess.run(["goose", "build", "--offline", "tools/timing/dudect.goose", "-o", str(exe)], cwd=ROOT, check=True)
        for test, samples in SECRET_TESTS:
            for attempt in range(3):
                if run(exe, test, samples) < THRESHOLD:
                    break
            else:
                print(f"LEAK: {test} stayed above |t| = {THRESHOLD}", file=sys.stderr)
                failed = True
        for test, samples in CONTROLS:
            if run(exe, test, samples) < THRESHOLD:
                print(f"CONTROL FAILED: the leaky {test} was not detected", file=sys.stderr)
                failed = True
    if failed:
        sys.exit(1)
    print("timing checks ok")


if __name__ == "__main__":
    main()
