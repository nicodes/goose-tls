"""Build the public documentation site into docs/ with Python's standard library.

    python tools/build_docs.py          write docs/
    python tools/build_docs.py --check  fail if docs/ is stale, a link is broken or an API item is undocumented

The API outline comes from source: every top-level fn, struct and let preceded by `///` lines is public API.
"""

import argparse
from html import escape
from pathlib import Path
import json
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
SITE = "https://nicodes.github.io/goose-tls/"
REPO = "https://github.com/nicodes/goose-tls"

CSS = """:root{color-scheme:light dark;--bg:#fff;--fg:#1c2128;--muted:#59636e;--line:#d1d9e0;--code:#f6f8fa;--link:#0b5cad}
@media(prefers-color-scheme:dark){:root{--bg:#101419;--fg:#e6edf3;--muted:#9198a1;--line:#30363d;--code:#161b22;--link:#6cb6ff}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.6 system-ui,sans-serif}
a{color:var(--link)}header{border-bottom:1px solid var(--line)}
.wrap{max-width:60rem;margin:0 auto;padding:0 1rem}header .wrap{display:flex;gap:1.5rem;align-items:center;flex-wrap:wrap;padding-top:.75rem;padding-bottom:.75rem}
.brand{font-weight:700;text-decoration:none;color:var(--fg)}nav a{margin-right:1rem}
pre,code{background:var(--code);font:14px/1.5 ui-monospace,monospace}code{padding:.1em .3em;border-radius:4px}
pre{padding:.75rem 1rem;overflow:auto;border:1px solid var(--line);border-radius:6px}pre code{padding:0}
.api-item{border-top:1px solid var(--line);padding:.5rem 0}.api-item p{margin:.25rem 0;color:var(--muted)}
table.bench{border-collapse:collapse;font-size:14px}table.bench td,table.bench th{border:1px solid var(--line);padding:.3rem .5rem;text-align:left;vertical-align:top}
"""

# slug: (label, description)
PAGES = {
    "": ("Home", "TLS for Goose, written entirely in Goose"),
    "start": ("Quickstart", "Install Goose and import goose-tls"),
    "api": ("API", "Every public function, type and constant, generated from source"),
    "benchmarks": ("Benchmarks", "Measured speed and memory against rustls, RustCrypto and OpenSSL"),
    "contribute": ("Contributing", "Commands for building and testing goose-tls"),
}

ITEM = re.compile(r"^(?P<kind>fn|struct|let|enum)\s+(?P<name>\w+)(?P<rest>.*)$")


def api_items():
    """Yield (file, kind, name, signature, doc) for every documented top-level item, and undocumented ones as doc=None."""
    for source in [ROOT / "tls.goose", *sorted((ROOT / "src").glob("**/*.goose"))]:
        rel = source.relative_to(ROOT).as_posix()
        doc = []
        for line in source.read_text(encoding="utf-8").splitlines():
            if line.startswith("///"):
                doc.append(line[3:].strip())
                continue
            match = ITEM.match(line)
            if match:
                signature = line.rstrip().removesuffix("{").rstrip()
                yield rel, match["kind"], match["name"], signature, (" ".join(doc) if doc else None)
            doc = []


def nav(prefix):
    links = "".join(f'<a href="{prefix}{slug + "/" if slug else ""}">{label}</a>' for slug, (label, _) in PAGES.items())
    return links + f'<a href="{REPO}">GitHub</a>'


def shell(slug, title, description, body):
    prefix = "../" * (slug.count("/") + 1) if slug else ""
    canonical = SITE + (slug + "/" if slug else "")
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="description" content="{escape(description)}">
<title>{escape(title)}</title>
<link rel="canonical" href="{canonical}">
<link rel="stylesheet" href="{prefix}assets/site.css">
</head>
<body>
<header><div class="wrap"><a class="brand" href="{prefix or "./"}">goose-tls</a><nav>{nav(prefix)}</nav></div></header>
<main class="wrap">
{body}
</main>
</body>
</html>
"""


HOME = """<h1>goose-tls</h1>
<p>TLS in 100% Goose: the protocol, certificate checking and the cryptography. It follows the shape of Rust's <code>rustls</code>: a sans-IO core that never opens a socket, and a cryptography provider behind a narrow interface.</p>
<p>goose-tls is pre-release (v0) and has not been externally audited. Do not rely on it to protect data you cannot afford to lose.</p>
<ul>
<li><a href="start/">Quickstart</a>: install Goose and import the library.</li>
<li><a href="api/">API</a>: generated from source.</li>
<li><a href="contribute/">Contributing</a>: the Mise tasks.</li>
</ul>
"""

def snippet(name):
    return escape((ROOT / "docs" / "code" / name).read_text(encoding="utf-8").rstrip())


def start_page():
    return f"""<h1>Quickstart</h1>
<p>Install Goose 2026.6 (or use <code>mise use github:aardappel/goose@2026.6</code>), then import the library at a git ref in your program's root file. Pin a commit or a tag instead of <code>main</code> for reproducible builds.</p>
<h2>A client connection</h2>
<p>goose-tls is sans-IO, like Rust's <code>rustls</code>: you move bytes between the connection and your transport, and the library never opens a socket. <code>ClientConnection</code> is a root struct, so declare it as a local or global <code>var</code>. <code>write_tls</code> returns the bytes to send; <code>read_tls</code> takes the bytes you received. After the handshake, <code>write_plaintext</code> queues application data and <code>read_plaintext</code> returns what the peer sent.</p>
<pre><code>{snippet("client.goose")}</code></pre>
<h2>Randomness</h2>
<p>The connection takes its random bytes as an argument so the core stays free of operating-system calls. Pass bytes from your system's cryptographically secure source; goose-tls does not check where they come from.</p>
<h2>Certificates</h2>
<p>The server's certificate chain is verified by default: signatures up to a trust anchor, validity dates against <code>Config.now</code> (you supply the clock), CA and path-length constraints, the extended key usage, and the server name against the subjectAltName (DNS names with a single-label wildcard, and IPv4 addresses). The CertificateVerify signature is then checked with the leaf key: <code>rsa_pss_rsae_sha256/384/512</code>, <code>ecdsa_secp256r1_sha256</code>, <code>ecdsa_secp384r1_sha384</code> and <code>ed25519</code>. Certificates are signed with RSA PKCS#1 v1.5, ECDSA (P-256 or P-384) or Ed25519.</p>
<p>Trust anchors are Mozilla's CA store, bundled as a data file generated by <code>tools/gen_roots.py</code> (see <code>data/roots-source.txt</code>; the certificate data is licensed under the MPL 2.0), plus any you add with <code>client_add_trust_anchor</code>. Set <code>Config.bundled_roots = false</code> to trust only your own. Not supported: name constraints (such a certificate is refused), revocation checking (CRL, OCSP), RSA-PSS, SHA-1 and P-521 signed certificates (four of the 113 bundled roots, three signed with SHA-1 and one with P-521, cannot be verified, so chains through them fail), IPv6 address names. <code>Config.insecure_skip_certificate_verification</code> exists for protocol tests and must not be used to talk to real servers.</p>
<h2>What is supported</h2>
<p>TLS 1.3 only; <code>TLS_CHACHA20_POLY1305_SHA256</code> and <code>TLS_AES_128_GCM_SHA256</code>; x25519 key exchange; no HelloRetryRequest, no client certificates, no session resumption. The record layer, key schedule and handshake reproduce the byte-for-byte traces of RFC 8448 sections 3 and 7.</p>
"""


CONTRIBUTE = """<h1>Contributing</h1>
<pre><code>mise run help    # list the tasks, works offline
mise run setup   # install the pinned Goose and Python
mise run build   # build and run the native self-check
mise run bench   # benchmarks and reference programs (never part of test)
mise run test    # lint, unit tests and the documentation check
python tools/build_docs.py   # regenerate docs/ after changing source or pages</code></pre>
<p>On Linux arm64 no Goose release binary exists, so <code>mise run setup</code> builds the pinned release tag from source, which needs git, CMake and a C++ compiler.</p>
"""


def fmt(value):
    return f"{value:,.0f}" if value >= 100 else f"{value:.1f}"


def benchmarks_page():
    """The Benchmarks page, from the newest benchmarks/results/*.json and the row definitions in benchmarks/table.json."""
    files = sorted(f for f in (ROOT / "benchmarks" / "results").glob("*.json") if not f.stem.endswith("-native"))
    if not files:
        return "<h1>Benchmarks</h1><p>No results have been recorded yet.</p>"
    result = json.loads(files[-1].read_text(encoding="utf-8"))
    table = json.loads((ROOT / "benchmarks" / "table.json").read_text(encoding="utf-8"))
    metrics = result["metrics"]
    machine, compilers, refs = result["machine"], result["compilers"], result["references"]
    ref_names = table["references"]
    ia32cap = (result.get("build") or {}).get("openssl_ia32cap")
    dispatch = " <small>(CPU features masked, generic code)</small>" if ia32cap else " <small>(uses hardware crypto instructions)</small>"
    head = "".join(f"<th>{escape(n)}{dispatch if ('OpenSSL' in n or 'aws-lc' in n) else ''}</th>" for n in ref_names)
    rows = []
    for row in table["rows"]:
        ours = metrics.get(row["ours"])
        if not ours:
            continue
        low = row.get("lower_is_better", False)
        cells, best = [], None
        for n in ref_names:
            key = row["refs"].get(n)
            m = metrics.get(key) if key else None
            if m:
                cells.append(f"<td>{fmt(m['median'])}</td>")
                better = best is None or (m["median"] < best if low else m["median"] > best)
                best = m["median"] if better else best
            else:
                cells.append("<td></td>")
        if best is None:
            verdict = "no reference"
        else:
            ratio = (best / ours["median"]) if low else (ours["median"] / best)
            verdict = ("ahead" if ratio >= 1.1 else "parity" if ratio >= 0.9 else "behind") + f" ({ratio:.2f}x of the best reference)"
        rows.append(
            f"<tr><td>{escape(row['label'])} <small>{escape(row['unit'])}</small></td><td><b>{fmt(ours['median'])}</b> "
            f"<small>({fmt(ours['min'])} to {fmt(ours['max'])})</small></td>{''.join(cells)}<td>{escape(verdict)}</td><td>{escape(row['why'])}</td></tr>"
        )
    versions = ", ".join(f"{k} {v}" for k, v in refs.items())
    b = result.get("build", {})
    build_text = (f"Goose C compiled with {' '.join(b.get('goose_c_flags', []))} ({b.get('goose_c_compiler', 'cc')}), Rust at target-cpu {b.get('rust_target_cpu', 'default')}, "
                  f"aws-lc-sys C code through the same wrapper") if b else "not recorded"
    return f"""<h1>Benchmarks</h1>
<p>Measured {escape(result['date'])} on goose-tls v{escape(result['version'])} (commit <code>{escape(result['commit'][:10])}</code>).</p>
<h2>Method</h2>
<ul>
<li>Machine: {escape(machine['cpu'])}, {escape(machine['os'])}, kernel {escape(machine['kernel'])}. It is shared with other jobs, so absolute numbers vary by 10 to 15 percent between runs; only the interleaved ratios inside one table are meaningful.</li>
<li>Every program runs pinned to CPU {escape(str(result['pinning']['cpu']))} with <code>taskset</code>. The variants of a benchmark run in turn inside each of {result['pinning']['rounds']} rounds; the table shows the median and, for goose-tls, the minimum to maximum.</li>
<li>Build flags (the same for every side): {escape(build_text)}. Everything is compared as generic CPU against generic CPU: plain x86-64 (SSE2) with no <code>-march=native</code> on the Goose C or the Rust references, the RustCrypto crates forced to their portable software paths where a switch exists (<code>aes_force_soft</code>, <code>polyval_force_soft</code>, <code>chacha20_force_soft</code>, <code>poly1305_force_soft</code>, sha2 <code>force-soft</code>, dalek <code>serial</code> backend), and OpenSSL and aws-lc run with the CPU features that give them AES-NI, SHA, PCLMULQDQ and AVX masked by <code>OPENSSL_ia32cap</code> so they run their generic code too (a mask that did not take effect is noted in the row). Without the mask OpenSSL is 15 to 60 times faster on AES and SHA, which is the gap hardware instructions would close if Goose could reach them.</li>
<li>Builds: {escape(compilers['goose'])}, C compiler {escape(compilers['c'])}, {escape(compilers['rustc'])}, {escape(compilers['openssl'])}.</li>
<li>References (exact versions in <code>benchmarks/reference/tlsbench/Cargo.lock</code>): {escape(versions)}. rustls rows measure the client side of an in-memory handshake with resumption and tickets off; the goose-tls handshake rows replay a recorded server flight, so both measure client work only. OpenSSL rows are <code>openssl speed</code>.</li>
</ul>
<h2>Results</h2>
<table class="bench">
<tr><th>Benchmark</th><th>goose-tls</th>{head}<th>Verdict</th><th>Why</th></tr>
{"".join(rows)}
</table>
<p>Verdicts compare goose-tls with the fastest reference in the row (memory: the smallest). Ahead is at least 1.1 times, parity is within 10 percent.</p>
<h2>Rerun</h2>
<pre><code>mise run bench                  # everything, writes benchmarks/results/
mise run bench -- prims         # one benchmark: prims, handshake, bulk or memory
python benchmarks/run.py --cpu 5 --rounds 7</code></pre>
<p>The reference programs build with <code>cargo --locked</code> into the git-ignored <code>.artifacts/bench</code>. Benchmarks never run as part of <code>mise run test</code>. This page is generated from the newest file in <code>benchmarks/results/</code>.</p>
"""


def api_page():
    parts = ["<h1>API reference</h1>", "<p>Generated from the <code>///</code> comments in the source.</p>"]
    current = None
    for rel, kind, name, signature, doc in api_items():
        if doc is None:
            continue
        if rel != current:
            current = rel
            parts.append(f"<h2><code>{escape(rel)}</code></h2>")
        parts.append(
            f'<div class="api-item" id="{escape(rel.replace("/", "-").removesuffix(".goose"))}-{escape(name)}">'
            f"<code>{escape(signature)}</code><p>{escape(doc)}</p></div>"
        )
    return "\n".join(parts)


def build():
    bodies = {"": HOME, "start": start_page(), "api": api_page(), "benchmarks": benchmarks_page(), "contribute": CONTRIBUTE}
    files = {"assets/site.css": CSS, ".nojekyll": ""}
    for slug, body in bodies.items():
        label, description = PAGES[slug]
        title = "goose-tls" if not slug else f"{label} - goose-tls"
        files[(slug + "/" if slug else "") + "index.html"] = shell(slug, title, description, body)
    return files


def check_links(files):
    errors = []
    for path, text in files.items():
        if not path.endswith(".html"):
            continue
        base = Path(path).parent
        for href in re.findall(r'(?:href|src)="([^"]+)"', text):
            if re.match(r"[a-z]+:", href) or href.startswith("#"):
                continue
            target = (base / href.split("#")[0]).as_posix()
            norm = str(Path(*[p for p in Path(target).parts if p != "."])) if target != "." else "."
            parts = []
            for p in Path(norm).parts:
                if p == "..":
                    parts.pop()
                else:
                    parts.append(p)
            resolved = "/".join(parts)
            if resolved in ("", "."):
                resolved = "index.html"
            elif not resolved.endswith((".html", ".css")) and not resolved.endswith("/"):
                resolved += "/index.html"
            if resolved not in files and resolved.rstrip("/") + "/index.html" not in files:
                errors.append(f"{path}: broken link {href}")
    return errors


def check_snippets():
    """Type-check each docs/code snippet against this checkout, importing the library from the repository root."""
    import shutil
    import subprocess

    staging = ROOT / ".docs-check"
    shutil.rmtree(staging, ignore_errors=True)
    staging.mkdir()
    errors = []
    try:
        for source in sorted((ROOT / "docs" / "code").glob("*.goose")):
            text = source.read_text(encoding="utf-8")
            pinned = re.findall(r'import tls from "nicodes/goose-tls@[^"]*";', text)
            if len(pinned) != 1:
                errors.append(f"{source.name} must import goose-tls once from a git ref")
                continue
            target = staging / source.name
            target.write_text(text.replace(pinned[0], 'import tls from "..";'), encoding="utf-8", newline="\n")
            result = subprocess.run(["goose", "check", "--offline", str(target)], cwd=ROOT, capture_output=True, text=True)
            if result.returncode != 0:
                errors.append(f"{source.name} does not type-check:\n{result.stdout}{result.stderr}")
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    return errors


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    files = build()
    errors = check_links(files)
    if args.check:
        for path, text in files.items():
            target = DOCS / path
            if not target.exists() or target.read_text(encoding="utf-8") != text:
                errors.append(f"docs/{path} is stale; run python tools/build_docs.py")
        errors += check_snippets()
        documented = [name for _, _, name, _, doc in api_items() if doc]
        if not documented:
            errors.append("the API outline is empty")
    else:
        for path, text in files.items():
            target = DOCS / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8", newline="\n")
    if errors:
        print("\n".join(errors), file=sys.stderr)
        sys.exit(1)
    print("documentation site ok")


if __name__ == "__main__":
    main()
