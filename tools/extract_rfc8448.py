"""Extract the records of RFC 8448 sections 3 (simple 1-RTT) and 7 (compatibility mode) into tests/data/rfc8448-*.txt.

    python tools/extract_rfc8448.py path/to/rfc8448.txt

The RFC text is untrusted input: this reads it as data only. Output lines are `name hex`.
"""

from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]


def hexblocks(lines, start):
    """Collect hex octets from the line at `start` (after the colon) and its indented continuation lines."""
    first = lines[start].split(":", 1)[1]
    data = re.findall(r"\b[0-9a-f]{2}\b", first)
    i = start + 1
    while i < len(lines):
        line = lines[i]
        if not line.strip():
            # Page breaks interrupt a block: look past the footer/header to the next hex line.
            j = i
            while j < len(lines) and (not lines[j].strip() or lines[j].startswith(("Thomson", "RFC 8448"))):
                j += 1
            if j < len(lines) and re.fullmatch(r"\s{9}(?:[0-9a-f]{2} ?)+", lines[j].rstrip() + " ") and not lines[j].startswith("   {"):
                i = j
                continue
            break
        if re.fullmatch(r"\s{9}(?:[0-9a-f]{2} ?)+", line.rstrip() + " "):
            data += re.findall(r"\b[0-9a-f]{2}\b", line)
            i += 1
            continue
        break
    return "".join(data)


SECTIONS = {
    "simple": ("3.  Simple 1-RTT Handshake", "4.  Resumed 0-RTT Handshake", [
        ("client_private", "private key (32 octets):", 0),
        ("client_hello", "ClientHello (196 octets):", 0),
        ("client_hello_record", "complete record (201 octets):", 0),
        ("server_hello", "ServerHello (90 octets):", 0),
        ("server_hello_record", "complete record (95 octets):", 0),
        ("server_flight_plain", "payload (657 octets):", 0),
        ("server_flight_record", "complete record (679 octets):", 0),
        ("client_finished_record", "complete record (58 octets):", 0),
        ("new_session_ticket_record", "complete record (227 octets):", 0),
        ("client_app_record", "complete record (72 octets):", 0),
        ("server_app_record", "complete record (72 octets):", 1),
        ("client_alert_record", "complete record (24 octets):", 0),
        ("server_alert_record", "complete record (24 octets):", 1),
    ]),
    "compat": ("7.  Compatibility Mode", "8.  Security Considerations", [
        ("client_private", "private key (32 octets):", 0),
        ("client_hello", "ClientHello (224 octets):", 0),
        ("client_hello_record", "complete record (229 octets):", 0),
        ("server_hello_record", "complete record (127 octets):", 0),
        ("server_ccs_record", "complete record (6 octets):", 0),
        ("server_flight_record", "complete record (679 octets):", 0),
        ("client_ccs_record", "complete record (6 octets):", 1),
        ("client_finished_record", "complete record (58 octets):", 0),
        ("client_alert_record", "complete record (24 octets):", 0),
        ("server_alert_record", "complete record (24 octets):", 1),
    ]),
}


def main():
    text = Path(sys.argv[1]).read_text(encoding="ascii").splitlines()
    for key, (title, next_title, wanted) in SECTIONS.items():
        begin = next(i for i, l in enumerate(text) if l.startswith(title) and i > 100)
        end = next(i for i, l in enumerate(text) if l.startswith(next_title) and i > begin)
        section = text[begin:end]
        out = []
        for name, marker, nth in wanted:
            hits = [i for i, l in enumerate(section) if marker in l]
            out.append(f"{name} {hexblocks(section, hits[nth])}")
        (ROOT / "tests" / "data" / f"rfc8448-{key}.txt").write_text("\n".join(out) + "\n", encoding="ascii")
        for line in out:
            name, data = line.split()
            print(key, name, len(data) // 2)


if __name__ == "__main__":
    main()
