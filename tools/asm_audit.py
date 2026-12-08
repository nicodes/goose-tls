"""Per-compiler assembly audit of the secret-handling functions.

Emits the program's C with Goose, compiles it to assembly with inlining off (so every function has a symbol), and
counts conditional jumps and conditional moves in each secret function. A conditional jump back to an earlier label is
a loop back-edge (every loop here runs a public number of times); a forward one is a branch. Each function has an
budget in tools/asm_allow.json: "unexplained", how many forward branches are neither abort paths nor loop exits, and
"cmov", how many conditional moves there are. Both are exact: a count above the budget is a new branch, and a count
below it means the budget is stale, so a compiler update that removes a branch also needs a reviewed edit. Each may be a
number or a map from "system-machine/compiler", "compiler" or "*" to a number (a target that no key names has 0).
"why" is the reviewed justification with the real instructions, and "inlined_into" names the audited caller that must be
present when the function itself has no symbol. A secret function that vanishes without such a caller fails the audit.

    python tools/asm_audit.py [--cc COMPILER ...] [--report]
    python tools/asm_audit.py --update LISTINGS    rewrite the budgets from the measured counts (see below)

After a compiler update changes a count, download the `asm-listings-*` artifacts of a green CI run into one directory
(`gh run download RUN -D LISTINGS`), run `--update LISTINGS`, and review the diff of tools/asm_allow.json before
committing it: every changed number needs its "why" to still be true.
"""

import argparse
import json
import os
import platform
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "tools" / "timing" / "dudect.goose"
ALLOW = json.loads((ROOT / "tools" / "asm_allow.json").read_text(encoding="utf-8"))
for _name, _rule in ALLOW.items():
    if not _rule.get("why"):
        sys.exit(f"tools/asm_allow.json: {_name} needs a written justification in \"why\"")
SECRET = re.compile(r"^_?(?P<name>(?:x25519|poly1305|chacha|aead|aes_gcm)_[A-Za-z0-9_]*?)(?:_g\d+(?:_\d+)?)?:?$")
LOCAL_LABEL = re.compile(r"^(?:\.?L[\w$.]+|\$LN[\w$@]+|\$LL[\w$@]+|\$[\w$@]+):")
COND_JUMP = re.compile(r"^\s*(?:j(?!mp\b)[a-z]+|b\.[a-z]+|cbn?z|tbn?z|b(?:eq|ne|lt|le|gt|ge|cs|cc|hi|ls|mi|pl)\b)\s+(?P<rest>.*)$")
SUFFIX = re.compile(r"(?:\.(?:isra|constprop|part|cold|lto_priv|localalias)(?:\.\d+)?)+$")
COND_MOVE = re.compile(r"^\s*(?:cmov[a-z]+|csel|csinc|csinv|csneg|fcsel)\s")


def target():
    """The platform the audit runs on, as 'system-machine' in lower case (linux-x86_64, darwin-arm64, windows-amd64...)."""
    return os.environ.get("GOOSE_TLS_AUDIT_TARGET") or f"{platform.system().lower()}-{platform.machine().lower()}"


def limit(rule, field, cc, default=0):
    """A budget that is a number, or a map from 'target/compiler', 'compiler' or '*' to a number (most specific wins)."""
    value = rule.get(field, default)
    if not isinstance(value, dict):
        return value
    stem = Path(cc).stem.lower()
    for key in (f"{target()}/{stem}", stem, "*"):
        if key in value:
            return value[key]
    return default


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
    m = SECRET.match(SUFFIX.sub("", symbol))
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


ABORT_CALL = re.compile(r"\b(?:call[a-z]*|bl)\b.*(?:gs_(?:abort|[a-z_]*fail)|_?_?stack_chk_fail|__report_rangecheckfailure|__security_check_cookie)")


def reaches_abort(body, labels, start, hops=3):
    """True when the straight-line code at labels[start] (following up to `hops` unconditional jumps) calls an abort routine."""
    at = start
    for _ in range(hops + 1):
        window = [l for l in body[at + 1:at + 40] if not re.match(r"^\s*(?:#|\.|[A-Za-z_.$][\w$.@]*:|;)", l)][:14]
        for line in window:
            if ABORT_CALL.search(line):
                return True
            m = re.match(r"^\s*(?:jmp|b)\s+(?P<target>\S+)\s*$", line)
            if m:
                at = labels.get(m.group("target"))
                break
            if re.match(r"^\s*(?:ret|retq)\b", line):
                return False
        else:
            return False
        if at is None:
            return False
    return False


def classify(body):
    """Count the conditional jumps of one function by kind: back-edges (loops), abort paths, loop exits, and the rest.

    A forward jump is an abort path when the code at its target calls gs_abort or gs_idxfail (a bounds, assertion or capacity
    check, whose outcome never depends on secret data), and a loop exit when a jump back to a label at or before it
    lies between the jump and its target (the branch leaves a loop whose trip count is public). Anything else is
    unexplained and must be justified in tools/asm_allow.json.
    """
    labels = {}
    for index, line in enumerate(body):
        label = re.match(r"^([A-Za-z_.$][\w$.@]*):", line)
        if label:
            labels[label.group(1)] = index
    jump_targets = []  # (index, target index or None)
    for index, line in enumerate(body):
        if re.match(r"^\s*(?:jmp|b|j)\s", line) or COND_JUMP.match(line):
            m = re.match(r"^\s*\S+\s+(?P<rest>.*)$", line)
            target = re.split(r"[\s,]+", m.group("rest").strip())[-1] if m else ""
            jump_targets.append((index, labels.get(target)))
    back_sources = {j for j, tj in jump_targets if tj is not None and tj <= j}
    counts = {"back_edge": 0, "abort": 0, "loop_exit": 0, "unexplained": 0, "cmov": 0}
    examples = []
    for index, line in enumerate(body):
        if COND_MOVE.match(line):
            counts["cmov"] += 1
        m = COND_JUMP.match(line)
        if not m:
            continue
        target = re.split(r"[\s,]+", m.group("rest").strip())[-1]
        t = labels.get(target)
        if t is not None and t < index:
            counts["back_edge"] += 1
            continue
        if t is not None and reaches_abort(body, labels, t):
            counts["abort"] += 1
            continue
        # A loop guard: the target lies beyond a whole loop (a back-edge after this branch to a label after it), as in
        # `if (n < 2) skip the loop`; the compared value is the loop bound.
        if t is not None and any(index < j < t and tj is not None and index < tj <= j for j, tj in jump_targets
                                 if j in back_sources):
            counts["loop_exit"] += 1
            continue
        # A loop exit: some later jump goes back to a label at or before this branch, and lies before its target.
        end_index = t if t is not None else len(body)
        if any(j > index and j <= end_index and tj is not None and tj <= index for j, tj in jump_targets):
            counts["loop_exit"] += 1
            continue
        counts["unexplained"] += 1
        shown = [l.strip() for l in (body[t:t + 6] if t is not None else [])]
        examples.append(f"{line.strip()}  ->  {shown}")
    counts["examples"] = examples
    return counts


def measure(asm):
    """The worst count of each secret function over its symbols: {name: {"unexplained": n, "cmov": n, ...}}."""
    seen = {}
    for symbol, body in functions(asm):
        key = stem(symbol)
        if key is None:
            continue
        counts = classify(body)
        total = seen.setdefault(key, {**dict.fromkeys(counts, 0), "examples": []})
        for name, value in counts.items():
            if name == "examples":
                if len(counts["examples"]) >= len(total["examples"]):
                    total["examples"] = counts["examples"]
            else:
                total[name] = max(total[name], value)
    return seen


def audit(cc, c_file, report, listing=None):
    if listing:
        asm = Path(listing).read_text(encoding="utf-8", errors="replace")
    else:
        with tempfile.TemporaryDirectory(prefix="goose-tls-audit-") as scratch:
            asm = compile_asm(cc, c_file, Path(scratch))
    dump = os.environ.get("GOOSE_TLS_ASM_DUMP")
    if dump:
        Path(dump).mkdir(parents=True, exist_ok=True)
        (Path(dump) / f"{Path(cc).stem}.asm.txt").write_text(asm, encoding="utf-8")
    seen, failures = measure(asm), []
    for key, counts in sorted(seen.items()):
        rule = ALLOW.get(key)
        status = "ok"
        if rule is None:
            status = "NOT ALLOW-LISTED"
        elif counts["unexplained"] != limit(rule, "unexplained", cc):
            status = f"UNEXPLAINED BRANCHES (budget is exactly {limit(rule, 'unexplained', cc)})"
        elif counts["cmov"] != limit(rule, "cmov", cc):
            status = f"CONDITIONAL MOVES (budget is exactly {limit(rule, 'cmov', cc)})"
        if report or status != "ok":
            print(f"  {key}: {counts['back_edge']} back-edges, {counts['abort']} abort paths, {counts['loop_exit']} loop exits, "
                  f"{counts['unexplained']} unexplained, {counts['cmov']} conditional moves: {status}")
        if status != "ok":
            for example in counts["examples"][:6]:
                print(f"      unexplained: {example}")
            failures.append(key)
    for key, rule in ALLOW.items():
        if key in seen:
            continue
        caller = rule.get("inlined_into")
        if caller and caller in seen:
            continue  # its branches are part of the caller's audited body
        print(f"  {key}: no symbol found and not covered by an audited caller")
        failures.append(key)
    return failures


# The CI runner each listing directory comes from, and the target name the budgets use for it.
RUNNER_TARGETS = {
    "ubuntu-24.04": "linux-x86_64", "ubuntu-24.04-arm": "linux-aarch64", "macos-15": "darwin-arm64",
    "macos-15-intel": "darwin-x86_64", "windows-2025": "windows-amd64",
}
FIELDS = (("unexplained", "unexplained"), ("cmov", "cmov"))


def update(directory):
    """Rewrite tools/asm_allow.json so every budget equals the count measured in the listings of `directory`."""
    measured = {}  # (target, compiler) -> {function: counts}
    for runner, target_name in RUNNER_TARGETS.items():
        for listing in sorted((Path(directory) / runner).glob("*.asm.txt")):
            compiler = listing.name.removesuffix(".asm.txt")
            measured[(target_name, compiler)] = measure(listing.read_text(encoding="utf-8", errors="replace"))
    if not measured:
        sys.exit(f"no <runner>/<compiler>.asm.txt listings under {directory}")
    for name, rule in ALLOW.items():
        for field, count in FIELDS:
            values = {f"{t}/{c}": counts[name][count] for (t, c), counts in measured.items() if name in counts}
            if not values:
                continue
            nonzero = {key: value for key, value in values.items() if value}
            if not nonzero:
                rule[field] = 0
            elif len(set(values.values())) == 1 and len(values) == len(measured):
                rule[field] = next(iter(values.values()))
            else:
                rule[field] = dict(sorted(nonzero.items()))
        rule.pop("max_cmov", None)
    path = ROOT / "tools" / "asm_allow.json"
    path.write_text(json.dumps(ALLOW, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"rewrote {path.relative_to(ROOT)} from {len(measured)} target/compiler listings")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--update", metavar="LISTINGS", help="rewrite the budgets from downloaded CI listings and stop")
    parser.add_argument("--cc", action="append", help="C compiler to audit with (default: every one found)")
    parser.add_argument("--listing", help="audit a saved assembly listing instead of compiling (with one --cc naming its compiler; "
                        "set GOOSE_TLS_AUDIT_TARGET to its target, e.g. linux-aarch64)")
    parser.add_argument("--report", action="store_true", default=True)
    args = parser.parse_args()
    if args.update:
        update(args.update)
        return
    if args.listing:
        sys.exit(1 if audit(args.cc[0], None, args.report, args.listing) else 0)
    compilers = args.cc or [c for c in ("gcc", "clang", "cl") if shutil.which(c)] or [shutil.which("cc") or "cc"]
    with tempfile.TemporaryDirectory(prefix="goose-tls-c-") as scratch:
        c_file = Path(scratch) / "audit.c"
        subprocess.run(["goose", "-O0", "-o", str(c_file), str(SOURCE)], cwd=ROOT, check=True)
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
