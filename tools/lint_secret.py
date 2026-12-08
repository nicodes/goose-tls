"""Lint the secret-handling modules (draft 34: Goose cannot stop the C compiler adding branches, and debug builds
branch on signed overflow and checked narrowing, so secret code must avoid both by construction).

A file opts in with a `// secret-code` line and names its secret variables with `// secret: a, b, c`. In such a file:
  * no signed integer types narrower than 64 bits, and no `as` cast except the widening `as u32` and `as u64`
    (use `as!`, which cannot trap);
  * a declared secret name must not appear in a branch condition (`if`, `while`, `match`, `guard`, `&&`, `||`),
    inside an index `[...]`, or next to `/` or `%` (division can take data-dependent time).
Lines can carry no exemptions: restructure the code instead.
"""

from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
BRANCH = re.compile(r"\b(if|while|match|guard)\b(?P<cond>[^{;]*)")
INDEX = re.compile(r"\[([^\[\]]*)\]")
BAD_CAST = re.compile(r"\bas\s+(?!u32\b|u64\b)(?!!)\w+")
SIGNED = re.compile(r"\bi(8|16|32)\b")


def code(line):
    # A length is public even when its buffer is secret.
    return re.sub(r"\b\w+\.len\b", "0", line.split("//", 1)[0])


def lint(path, text=None):
    text = (path.read_text(encoding="utf-8") if text is None else text).splitlines()
    if not any(line.strip() == "// secret-code" for line in text):
        return []
    secrets = set()
    for line in text:
        m = re.match(r"\s*//\s*secret:\s*(.+)", line)
        if m:
            secrets |= {n.strip() for n in m.group(1).split(",") if n.strip()}
    word = re.compile(r"\b(" + "|".join(map(re.escape, sorted(secrets))) + r")\b") if secrets else None
    errors = []
    for number, raw in enumerate(text, 1):
        line = code(raw)
        where = f"{path.relative_to(ROOT).as_posix()}:{number}"
        if SIGNED.search(line):
            errors.append(f"{where}: signed type narrower than 64 bits in secret code: {raw.strip()}")
        if BAD_CAST.search(line):
            errors.append(f"{where}: use `as!` (or a widening `as u32`/`as u64`): {raw.strip()}")
        if not word:
            continue
        for m in BRANCH.finditer(line):
            if word.search(m.group("cond")):
                errors.append(f"{where}: branch on a secret: {raw.strip()}")
        if ("&&" in line or "||" in line) and word.search(line):
            errors.append(f"{where}: short-circuit operator on a secret: {raw.strip()}")
        for m in INDEX.finditer(line):
            if word.search(m.group(1)):
                errors.append(f"{where}: index by a secret: {raw.strip()}")
        if re.search(r"[/%]", line) and word.search(line) and "//" not in raw.split(word.search(line).group(0))[0]:
            errors.append(f"{where}: division or remainder on a secret: {raw.strip()}")
    return errors


SELF_TEST = """// secret-code
// secret: key, kt
fn bad(key: u8[:], kt: u64) -> u64 {
    var x: i32 = 0;
    if kt == 1 { x = 1; }
    let y = table[kt];
    let z = key[0] as u8;
    return kt / 3;
}
"""


def self_test():
    got = lint(ROOT / "src" / "selftest.goose", SELF_TEST)
    for needle in ("signed type", "branch on a secret", "index by a secret", "use `as!`", "division"):
        if not any(needle in e for e in got):
            sys.exit(f"lint self-test: no finding for {needle!r}")
    if lint(ROOT / "src" / "selftest.goose", SELF_TEST.replace("// secret-code", "")):
        sys.exit("lint self-test: a file without the opt-in marker must be skipped")


def main():
    self_test()
    errors = []
    for path in sorted((ROOT / "src").glob("**/*.goose")):
        errors += lint(path)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        sys.exit(1)
    print("secret-code lint ok")


if __name__ == "__main__":
    main()
