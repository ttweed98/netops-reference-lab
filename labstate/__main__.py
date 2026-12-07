"""uv run python -m labstate backup"""

import sys

COMMANDS = ("backup",)

if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in COMMANDS:
        print(f"usage: python -m labstate {'|'.join(COMMANDS)}")
        sys.exit(2)
    from labstate import backup
    sys.exit(backup.main())
