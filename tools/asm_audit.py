"""Per-compiler assembly audit of the secret-handling functions.

Emits the program's C with Goose, compiles it to assembly with inlining off (so every function has a symbol), and
counts conditional jumps and conditional moves in each secret function. Each function has an allowance in
tools/asm_allow.json, the number of conditional jumps that data-independent code needs, such as loop back-edges and
branches on public lengths. A count above the allowance fails the audit; so does any conditional move in a function
whose allowance says "no_cmov". Raising an allowance needs a reviewed reason in the commit message.

    python tools/asm_audit.py [--cc COMPILER ...] [--report]
"""

import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "tools" / "timing" / "dudect.goose"
ALLOW = json.loads((ROOT / "tools" / "asm_allow.json").read_text(encoding="utf-8"))
SECRET = re.compile(r"^_?(?P<name>(?:x25519|poly1305|chacha|aead|aes_gcm)_[A-Za-z0-9_]*?)(?:_g\d+(?:_\d+)?)?:?$")
LOCAL_LABEL = re.compile(r"^(?:\.?L[\w$.]+|\$LN[\w$@]+|\$LL[\w$@]+|\$[\w$@]+):")
COND_JUMP = re.compile(r"^\s*(?:j(?!mp\b)[a-z]+|b\.[a-z]+|cbn?z|tbn?z|b(?:eq|ne|lt|le|gt|ge|cs|cc|hi|ls|mi|pl)\b)\s")
COND_MOVE = re.compile(r"^\s*(?:cmov[a-z]+|csel|csinc|csinv|csneg|fcsel)\s")


def functions(asm):
    """Yield (name, lines) for each function whose symbol looks like a secret-handling function."""
    current, body = None, []
    for line in asm.splitlines():
        proc = re.match(r"^(\S+)\s+PROC\b", line)
        endp = re.match(r"^(\S+)\s+ENDP\b", line)
        label = re.match(r"^([A-Za-z_][\w$.@]*):", line)
        if proc:
            current, body = proc.group(1), []
            continue
        if endp and current:
            yield current, body
            current, body = None, []
            continue
        if label and not LOCAL_LABEL.match(line) and not proc:
            if current:
                yield current, body
            current, body = label.group(1), []
            continue
        if current:
            body.append(line)
    if current:
        yield current, body


def stem(symbol):
    m = SECRET.match(symbol)
    return m.group("name") if m else None


def compile_asm(cc, c_file, out_dir):
    name = Path(cc).name.lower()
    if name in ("cl", "cl.exe"):
        asm = out_dir / "audit.asm"
        subprocess.run([cc, "/nologo", "/O2", "/Ob0", "/FAs", f"/Fa{asm}", "/c", f"/Fo{out_dir / 'audit.obj'}", str(c_file)], check=True)
    else:
        asm = out_dir / "audit.s"
        subprocess.run([cc, "-O2", "-fno-inline", "-w", "-S", "-o", str(asm), str(c_file)], check=True)
    return asm.read_text(encoding="utf-8", errors="replace")


def audit(cc, c_file, report):
    with tempfile.TemporaryDirectory(prefix="goose-tls-audit-") as scratch:
        asm = compile_asm(cc, c_file, Path(scratch))
    seen, failures = {}, []
    for symbol, body in functions(asm):
        key = stem(symbol)
        if key is None:
            continue
        jumps = sum(1 for line in body if COND_JUMP.match(line))
        moves = sum(1 for line in body if COND_MOVE.match(line))
        seen.setdefault(key, [0, 0])
        seen[key][0] = max(seen[key][0], jumps)
        seen[key][1] = max(seen[key][1], moves)
    for key, (jumps, moves) in sorted(seen.items()):
        rule = ALLOW.get(key)
        status = "ok"
        if rule is None:
            status = "NOT ALLOW-LISTED"
        elif jumps > rule["jumps"]:
            status = f"TOO MANY JUMPS (allowed {rule['jumps']})"
        elif moves > 0 and rule.get("no_cmov", False):
            status = "CONDITIONAL MOVE"
        if report or status != "ok":
            print(f"  {key}: {jumps} conditional jumps, {moves} conditional moves: {status}")
        if status != "ok":
            failures.append(key)
    for key in ALLOW:
        if key not in seen and not ALLOW[key].get("optional", False):
            print(f"  {key}: no symbol found")
            failures.append(key)
    return failures


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cc", action="append", help="C compiler to audit with (default: every one found)")
    parser.add_argument("--report", action="store_true")
    args = parser.parse_args()
    compilers = args.cc or [c for c in ("gcc", "clang", "cl") if shutil.which(c)] or [shutil.which("cc") or "cc"]
    with tempfile.TemporaryDirectory(prefix="goose-tls-c-") as scratch:
        c_file = Path(scratch) / "audit.c"
        subprocess.run(["goose", "-o", str(c_file), str(SOURCE)], cwd=ROOT, check=True)
        bad = False
        for cc in compilers:
            print(f"== {cc}")
            if audit(cc, c_file, args.report):
                bad = True
    if bad:
        sys.exit(1)
    print("assembly audit ok")


if __name__ == "__main__":
    main()
