"""Command line for the executor's tasks. Run from the repo's top folder.

    uv run python -m executor precheck [router ...]
        Read-only pre-check (design doc §4.7 step 3). All routers if none named.

    uv run python -m executor certificate --check [router ...]
        Read-only: is a valid lab certificate installed (§4.13 step 1)? All routers if none named.

    uv run python -m executor certificate router [router ...]
        Install the lab certificate (§4.13). Changes the router's certificate and key
        stores, never its configuration. Router names are required.

Each prints one line per router and writes the evidence records to
/mnt/c/Users/tonyt/Downloads/<command>-<UTC time>.json. The exit code is 0 only if
every router is green.
"""

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from executor import eapi, inventory, vault
from executor.accounts import read_accounts
from executor.certificate import install_certificate
from executor.precheck import precheck

DOWNLOADS = Path("/mnt/c/Users/tonyt/Downloads")


def report(command: str, results) -> int:
    records = []
    for name in sorted(results):
        multi = results[name]
        if multi.exception is not None:  # a bug in the task itself, not a finding about the router
            rec = {"device": name, "status": "grey", "checks": [],
                   "error": f"{type(multi.exception).__name__}: {multi.exception}"}
        else:
            rec = multi[0].result
        records.append(rec)
        line = "  ".join(f"{c['check']}={c['status']}" for c in rec["checks"]) or rec.get("error", "")
        print(f"{rec['status']:<6} {name:<12} {rec.get('account', ''):<13} {line}")
        for c in rec["checks"]:
            if c["status"] != "green":
                print(f"       {c['check']}: {c['detail']}")
        for a in rec.get("actions", []):
            print(f"       - {a}")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = DOWNLOADS / f"{command}-{stamp}.json"
    out.write_text(json.dumps(records, indent=2) + "\n")
    print(f"Wrote {out}")
    return 0 if records and all(r["status"] == "green" for r in records) else 1


def main(argv: list[str]) -> int:
    if not argv or argv[0] not in ("precheck", "certificate"):
        print(__doc__)
        return 2
    command, args = argv[0], argv[1:]
    if command == "precheck":
        nr = inventory.nornir_for(inventory.routers(args or None))
        return report(command, nr.run(task=precheck, accounts=read_accounts()))

    check_only = "--check" in args
    names = [a for a in args if a != "--check"]
    if not check_only and not names:
        print("certificate: name the routers to install on (or use --check to only look)")
        return 2
    nr = inventory.nornir_for(inventory.routers(names or None))
    results = nr.run(task=install_certificate, accounts=read_accounts(), sign=vault.sign_router_csr,
                     trust_pem=eapi.LAB_ROOT_CA.read_text(), check_only=check_only)
    return report("certificate-check" if check_only else "certificate", results)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
