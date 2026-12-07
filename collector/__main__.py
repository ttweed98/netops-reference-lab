"""uv run python -m collector ddi | backups"""

import sys

CHECKS = ("ddi", "backups")

if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in CHECKS:
        print(f"usage: python -m collector {'|'.join(CHECKS)}")
        sys.exit(2)
    if sys.argv[1] == "ddi":
        from collector import ddi as check
    else:
        from collector import backups as check
    sys.exit(check.main())
