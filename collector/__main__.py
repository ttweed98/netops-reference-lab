"""uv run python -m collector ddi | backups | compliance [--timer] | targets [--check] | exporter [--listen A:P]
                           | alert-receiver [--listen A:P] [--out DIR]

The collector is the read path (docs/02 §1): every Nautobot read it makes uses its own
view-only token (docs/07 E5), set here before any check imports a helper.
  ddi, backups, compliance
                 a check tool; --timer is how systemd runs it (docs/07 E1, E8: a file in Downloads
                 only when the status changes to red or grey). compliance reads Golden Config's
                 compliance results per router and feature (docs/07 M7, step g)
  targets        gnmic's targets from Nautobot; --check compares
  exporter       the Prometheus exporter (docs/07 M5, E1-E7), run by netops-collector-exporter
  alert-receiver Alertmanager's webhook: one file per alert notification in Downloads (docs/07 M9,
                 step h, H6), run by netops-collector-alerts; reads nothing, holds no credential
"""

import sys

from executor import inventory

USAGE = ("usage: python -m collector ddi [--timer] | backups [--timer] | compliance [--timer]"
         " | targets [--check] | exporter [--listen ADDR:PORT] | alert-receiver [--listen ADDR:PORT] [--out DIR]")
ARGS = {"ddi": ([], ["--timer"]), "backups": ([], ["--timer"]), "compliance": ([], ["--timer"]),
        "targets": ([], ["--check"]),
        "exporter": None, "alert-receiver": None}


def valid(argv: list[str]) -> bool:
    if len(argv) < 2 or argv[1] not in ARGS:
        return False
    if argv[1] == "exporter":
        rest = argv[2:]
        return rest == [] or (len(rest) == 2 and rest[0] == "--listen" and ":" in rest[1])
    if argv[1] == "alert-receiver":
        rest, seen = argv[2:], set()
        while rest:
            if len(rest) < 2 or rest[0] not in ("--listen", "--out") or rest[0] in seen:
                return False
            if rest[0] == "--listen" and ":" not in rest[1]:
                return False
            seen.add(rest[0])
            rest = rest[2:]
        return True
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
    if cmd == "alert-receiver":
        from collector import alertfiles
        sys.exit(alertfiles.main(rest))
    if cmd == "ddi":
        from collector import ddi as check
    elif cmd == "compliance":
        from collector import compliance as check
    else:
        from collector import backups as check
    sys.exit(check.main(timer="--timer" in rest))
