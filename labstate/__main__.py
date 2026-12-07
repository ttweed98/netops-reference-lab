"""uv run python -m labstate backup | restore-test"""

import sys

COMMANDS = ("backup", "restore-test")

if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in COMMANDS:
        print(f"usage: python -m labstate {'|'.join(COMMANDS)}")
        sys.exit(2)
    if sys.argv[1] == "backup":
        from labstate import backup as cmd
    else:
        from labstate import restore as cmd
    sys.exit(cmd.main())
