"""Prove Golden Config's postprocessing resolves every secret, without showing one.

Design doc §4.2: the intended config holds secret REFERENCES; the config the
executor pushes comes from

    GET /api/plugins/golden-config/config-postprocessing/<device id>/

where render_secrets resolves each reference from Vault through its Secrets Group.
For every router in Golden Config's scope this compares that pushed form with the
stored intended config, line by line:

  - every line without a reference must be identical (postprocessing changes nothing else)
  - every reference line must keep its text before and after the reference, and the
    value in its place must be non-empty, one token, and the expected length
  - no value may contain & < > " ' : render_secrets renders with autoescape on, so
    such a character would reach the device HTML-escaped (a wrong key)
  - the local-account hash must be SHA-512 crypt ($6$...)

It prints line counts, secret types and lengths only. It never prints a value.

Usage (from the repo's top folder):
    uv run python nautobot/tests/check_postprocessing.py
"""

import re
import sys
from collections import Counter
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent.parent.parent
URL = "http://localhost:8080"
REF = re.compile(r'\{\{ "(?P<group>[^"]+)" \| get_secret_by_secret_group_name\("(?P<type>[^"]+)"\) \}\}')
EXPECTED_LENGTH = {"password": 32, "key": 32, "secret": 106}  # BGP MD5, TACACS+ key, SHA-512 crypt
# By Secrets Group where it differs: the NTP key is 20 (ntpd reads ASCII keys only up to 20,
# found 2026-12-04; services/ntp/entrypoint.sh enforces it)
GROUP_LENGTH = {"lab-ntp": 20}
ESCAPED = set("&<>\"'")


def token():
    for line in (ROOT / "nautobot" / ".env").read_text().splitlines():
        if line.startswith("NAUTOBOT_SUPERUSER_API_TOKEN="):
            return line.split("=", 1)[1].strip()
    sys.exit("check_postprocessing: NAUTOBOT_SUPERUSER_API_TOKEN not found in nautobot/.env")


def check_device(session, row):
    """Return (problems, Counter of 'type length') for one GoldenConfig record."""
    device = row["device"]
    device_id = device["id"] if isinstance(device, dict) else device
    intended = row.get("intended_config") or ""
    r = session.get(f"{URL}/api/plugins/golden-config/config-postprocessing/{device_id}/", timeout=60)
    if r.status_code != 200:
        return [f"HTTP {r.status_code}: {r.text[:200]}"], Counter()
    pushed = r.json().get("config") or ""

    problems, seen = [], Counter()
    want, got = intended.splitlines(), pushed.splitlines()
    if len(want) != len(got):
        problems.append(f"line count {len(got)}, intended has {len(want)} "
                        f"(first pushed line: {got[0][:60] if got else '(empty)'})")
        return problems, seen

    for n, (w, g) in enumerate(zip(want, got), start=1):
        m = REF.search(w)
        if not m:
            if w != g:
                problems.append(f"line {n}: changed by postprocessing but holds no reference")
            continue
        before, after = w[:m.start()], w[m.end():]
        if not (g.startswith(before) and g.endswith(after)) or len(g) < len(before) + len(after):
            problems.append(f"line {n}: text around the secret changed ({before.strip()[:40]}...)")
            continue
        value = g[len(before):len(g) - len(after)]
        stype = m["type"]
        seen[f"{stype} {len(value)}"] += 1
        if not value or "{{" in value or any(c.isspace() for c in value):
            problems.append(f"line {n}: {m['group']} did not resolve to one token")
        elif ESCAPED & set(value):
            problems.append(f"line {n}: {m['group']} holds a character autoescape changes (& < > \" ')")
        elif len(value) != GROUP_LENGTH.get(m["group"], EXPECTED_LENGTH.get(stype, len(value))):
            want = GROUP_LENGTH.get(m["group"], EXPECTED_LENGTH.get(stype))
            problems.append(f"line {n}: {m['group']} is {len(value)} characters, expected {want}")
        elif stype == "secret" and not value.startswith("$6$"):
            problems.append(f"line {n}: {m['group']} is not a SHA-512 crypt hash")
    if "{{" in pushed or "get_secret_by_secret_group_name" in pushed:
        problems.append("a reference is still present after postprocessing")
    return problems, seen


def main():
    session = requests.Session()
    session.headers.update({"Authorization": f"Token {token()}", "Accept": "application/json"})
    rows = session.get(f"{URL}/api/plugins/golden-config/golden-config/", params={"limit": 100, "depth": 1},
                       timeout=30).json().get("results", [])
    rows = [r for r in rows if r.get("intended_config")]
    if not rows:
        sys.exit("No stored intended configs; run nautobot/setup/golden_config.py --run first.")

    failed = 0
    for row in sorted(rows, key=lambda r: (r["device"].get("display") or r["device"].get("name") or "")
                      if isinstance(r["device"], dict) else str(r["device"])):
        name = row["device"].get("display") or row["device"].get("name") if isinstance(row["device"], dict) else row["device"]
        problems, seen = check_device(session, row)
        if problems:
            failed += 1
            print(f"  FAIL  {name}")
            for p in problems:
                print(f"        {p}")
        else:
            lengths = ", ".join(f"{k} x{v}" for k, v in sorted(seen.items()))
            print(f"  ok    {name:<12} {len(row['intended_config'].splitlines())} lines, "
                  f"{sum(seen.values())} secrets resolved ({lengths})")
    print(f"\n{len(rows) - failed} of {len(rows)} passed. No secret values were printed.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
