"""uv run python -m collector ddi | backups | targets [--check]

The collector is the read path (docs/02 §1): every Nautobot read it makes uses its own
view-only token (docs/07 E5), set here before any check imports a helper.
"""

import sys

from executor import inventory

CHECKS = ("ddi", "backups", "targets")

if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] not in CHECKS or (sys.argv[1] != "targets" and len(sys.argv) != 2):
        print(f"usage: python -m collector {'|'.join(CHECKS)}   (targets takes --check)")
        sys.exit(2)
    inventory.TOKEN_ROLE = "collector"
    if sys.argv[1] == "targets":
        from collector import targets
        sys.exit(targets.main(sys.argv[2:]))
    if sys.argv[1] == "ddi":
        from collector import ddi as check
    else:
        from collector import backups as check
    sys.exit(check.main())
