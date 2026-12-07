"""gnmic's targets from Nautobot (docs/07 M1, section 3; step d).

    uv run python -m collector targets            write observability/gnmic/targets.yaml
    uv run python -m collector targets --check    exit 1 if the committed file is not what
                                                  Nautobot says now (nothing written)

Read-only towards the network and Nautobot: it reads the routers from Nautobot (platform
arista_eos, status Active) and writes one file in this repo. Every target is a router's
management address on the gNMI port, with the TLS server name its certificate carries
(<router>.<management domain>). Nothing is typed per router: a router that becomes Active in
Nautobot joins at the next run, and gnmic rereads the file every minute (observability/gnmic/
gnmic.yaml, loader). CI renders the same file from the committed fixtures
(tests/collector/test_targets.py), so the file can't drift from intent unnoticed.

Planned and Staged routers are left out: they are not expected to stream yet (the same rule as
docs/02 §4.7: a router not yet Active is expected down, grey, never green).
"""

import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "observability" / "gnmic" / "targets.yaml"
GNMI_PORT = 6030   # cEOS gNMI default, VRF MGMT (docs/07 §10)

HEADER = """\
# gnmic targets (docs/07 M1, section 3). GENERATED from Nautobot: do not edit by hand.
#     uv run python -m collector targets            rewrite from Nautobot
#     uv run python -m collector targets --check    compare with Nautobot
# Active arista_eos routers only. Each inherits tls-ca, the login and the subscriptions from
# gnmic.yaml; tls-server-name is the name on the router's lab certificate.
"""


@dataclass(frozen=True)
class Target:
    name: str
    ip: str
    domain: str


def render(targets: list[Target]) -> str:
    if not targets:
        raise ValueError("no Active arista_eos router in Nautobot: refusing to write an empty target list")
    lines = [HEADER.rstrip("\n"), ""]
    for t in sorted(targets, key=lambda t: t.name):
        lines += [f"{t.name}:",
                  f"  address: {t.ip}:{GNMI_PORT}",
                  f"  tls-server-name: {t.name}.{t.domain}"]
    return "\n".join(lines) + "\n"


def from_routers(routers) -> list[Target]:
    """executor.inventory.Router records (live Nautobot) -> targets: Active only."""
    return [Target(r.name, r.ip, r.tls["domain"]) for r in routers if r.status == "Active"]


def from_fixtures(fixtures: list[dict]) -> list[Target]:
    """tests/fixtures/<router>.json (SoTAgg exports) -> targets: Active arista_eos only."""
    out = []
    for f in fixtures:
        if (f.get("platform") or {}).get("network_driver") != "arista_eos":
            continue
        if (f.get("status") or {}).get("name") != "Active":
            continue
        out.append(Target(f["hostname"], f["primary_ip4"]["host"], f["config_context"]["dns"]["domain"]))
    return out


def main(argv: list[str]) -> int:
    from executor.inventory import routers
    text = render(from_routers(routers()))
    if "--check" in argv:
        same = OUT.is_file() and OUT.read_text() == text
        print("observability/gnmic/targets.yaml matches Nautobot" if same else
              "observability/gnmic/targets.yaml differs from Nautobot: run uv run python -m collector targets")
        return 0 if same else 1
    changed = not OUT.is_file() or OUT.read_text() != text
    OUT.write_text(text)
    n = text.count("tls-server-name")
    print(f"wrote {OUT.relative_to(ROOT)} ({n} targets){'' if changed else ', unchanged'}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
