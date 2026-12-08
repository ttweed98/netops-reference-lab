"""uv run python -m collector ddi | backups | compliance [--timer] | targets [--check] | exporter [--listen A:P]

The collector is the read path (docs/02 §1): every Nautobot read it makes uses its own
view-only token (docs/07 E5), set here before any check imports a helper.
  ddi, backups, compliance
                 a check tool; --timer is how systemd runs it (docs/07 E1, E8: a file in Downloads
                 only when the status changes to red or grey). compliance reads Golden Config's
                 compliance results per router and feature (docs/07 M7, step g)
  targets        gnmic's targets from Nautobot; --check compares
  exporter       the Prometheus exporter (docs/07 M5, E1-E7), run by netops-collector-exporter
"""

import sys

from executor import inventory

USAGE = ("usage: python -m collector ddi [--timer] | backups [--timer] | compliance [--timer]"
         " | targets [--check] | exporter [--listen ADDR:PORT]")
ARGS = {"ddi": ([], ["--timer"]), "backups": ([], ["--timer"]), "compliance": ([], ["--timer"]),
        "targets": ([], ["--check"]),
        "exporter": None}


def valid(argv: list[str]) -> bool:
    if len(argv) < 2 or argv[1] not in ARGS:
        return False
    if argv[1] == "exporter":
        rest = argv[2:]
        return rest == [] or (len(rest) == 2 and rest[0] == "--listen" and ":" in rest[1])
    return argv[2:] in ([], ARGS[argv[1]][1])


if __name__ == "__main__":
    if not valid(sys.argv):
        print(USAGE)
        sys.exit(2)
    inventory.TOKEN_ROLE = "collector"
    cmd, rest = sys.argv[1], sys.argv[2:]
    if cmd == "targets":
        from collector import targets
        sys.exit(targets.main(rest))
    if cmd == "exporter":
        from collector import exporter
        sys.exit(exporter.main(rest))
    if cmd == "ddi":
        from collector import ddi as check
    elif cmd == "compliance":
        from collector import compliance as check
    else:
        from collector import backups as check
    sys.exit(check.main(timer="--timer" in rest))
