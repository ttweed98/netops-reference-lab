"""Print the rules of the DISA Arista MLS EOS 4.X STIGs from DISA's zip (read-only).

The zip holds one zip per STIG (NDM, Router, L2S), each with an XCCDF benchmark. This
writes every rule (rule ID, severity, title) of all three, and for the L2S STIG the full
check and fix text, to one text file for the docs/04 audit.

Usage (from the repo's top folder):
    uv run python standards/stig_rules.py /mnt/c/Users/tonyt/Downloads/U_Arista_MLS_EOS_4-X_Y25M07_STIG.zip
Writes /mnt/c/Users/tonyt/Downloads/arista-stig-rules.txt. Nothing else is written.
"""

import hashlib
import io
import re
import sys
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

OUT = Path("/mnt/c/Users/tonyt/Downloads/arista-stig-rules.txt")
NS = {"x": "http://checklists.nist.gov/xccdf/1.1"}


def benchmarks(zf: zipfile.ZipFile, path: str = ""):
    """(name, xml bytes) for every XCCDF file, looking inside nested zips too."""
    for name in zf.namelist():
        if name.lower().endswith(".zip"):
            with zipfile.ZipFile(io.BytesIO(zf.read(name))) as inner:
                yield from benchmarks(inner, f"{path}{name}/")
        elif name.lower().endswith("xccdf.xml"):
            yield path + name, zf.read(name)


def text(el, tag: str) -> str:
    found = el.find(tag, NS)
    return (found.text or "").strip() if found is not None else ""


def check_and_fix(rule) -> tuple[str, str]:
    check = rule.find("x:check/x:check-content", NS)
    return ((check.text or "").strip() if check is not None else ""), text(rule, "x:fixtext")


def main(zip_path: str) -> int:
    data = Path(zip_path).read_bytes()
    lines = [f"Source: {Path(zip_path).name}  SHA-256 {hashlib.sha256(data).hexdigest()}", ""]
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        found = list(benchmarks(zf))
    if not found:
        print("no XCCDF benchmark found in the zip")
        return 1
    for name, xml in sorted(found):
        root = ET.fromstring(xml)
        title = text(root, "x:title")
        release = next((p.text for p in root.findall("x:plain-text", NS) if p.get("id") == "release-info"), "")
        rules = root.findall(".//x:Group/x:Rule", NS)
        lines += ["=" * 78, f"{title}  ({text(root, 'x:version')}; {release}); {len(rules)} rules", f"file: {name}", "=" * 78]
        full = "L2S" in title or "Layer 2" in title
        for rule in rules:
            sev = rule.get("severity", "?")
            cat = {"high": "CAT I", "medium": "CAT II", "low": "CAT III"}.get(sev, sev)
            lines.append(f"{text(rule, 'x:version'):<16} {cat:<8} {text(rule, 'x:title')}")
            if full:
                check, fix = check_and_fix(rule)
                lines += ["    CHECK: " + re.sub(r"\s+", " ", check), "    FIX:   " + re.sub(r"\s+", " ", fix), ""]
        lines.append("")
    OUT.write_text("\n".join(lines) + "\n")
    print(f"Wrote {OUT} ({len(lines)} lines); benchmarks: {len(found)}")
    print(lines[0])
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__)
        sys.exit(2)
    sys.exit(main(sys.argv[1]))
