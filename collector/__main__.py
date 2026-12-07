"""uv run python -m collector ddi"""

import sys

if __name__ == "__main__":
    if sys.argv[1:] != ["ddi"]:
        print("usage: python -m collector ddi")
        sys.exit(2)
    from collector import ddi
    sys.exit(ddi.main())
