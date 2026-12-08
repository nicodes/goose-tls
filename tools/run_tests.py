"""Run the Goose test programs of one group (tests/<group>/*.goose, or tests/*.goose for unit)."""

from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def main():
    group = sys.argv[1]
    files = sorted((ROOT / "tests").glob("*.goose")) if group == "unit" else sorted((ROOT / "tests" / group).glob("*.goose"))
    files = [f for f in files if "fn main(" in f.read_text(encoding="utf-8")]  # helpers have no main
    if not files:
        raise SystemExit(f"no tests for group {group}")
    for test in files:
        print(f"== {test.relative_to(ROOT).as_posix()}", flush=True)
        subprocess.run(["goose", "run", "--offline", "--debug", str(test)], cwd=ROOT, check=True)


if __name__ == "__main__":
    main()
