"""Command line for the executor's read-only tasks.

    uv run python -m executor precheck [router ...]

Reads routers from Nautobot (all routers if none are named), runs the pre-check
on each in parallel, prints one line per router and writes the evidence records
to /mnt/c/Users/tonyt/Downloads/precheck-<UTC time>.json. Changes nothing.
"""

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from executor import inventory
from executor.accounts import read_accounts
from executor.precheck import precheck

DOWNLOADS = Path("/mnt/c/Users/tonyt/Downloads")


def main(argv: list[str]) -> int:
    if not argv or argv[0] != "precheck":
        print(__doc__)
        return 2
    routers = inventory.routers(argv[1:] or None)
    nr = inventory.nornir_for(routers)
    results = nr.run(task=precheck, accounts=read_accounts())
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
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = DOWNLOADS / f"precheck-{stamp}.json"
    out.write_text(json.dumps(records, indent=2) + "\n")
    print(f"Wrote {out}")
    return 0 if all(r["status"] == "green" for r in records) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
