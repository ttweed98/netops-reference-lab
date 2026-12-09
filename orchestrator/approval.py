"""Approval (design doc §4.7 step 5): a person reads the diff and types the run ID.

Decided 2026-12-04: Phase 4 pushes are full replaces, which have no Golden Config
plan, so approval happens here. The diff is the redacted one (no secret values).
Risky sections come first, because a mistake there can cut off management, logins
or routing: the management plane (VRF MGMT, Management0, eAPI, gNMI, SSH, TLS),
AAA and local accounts, the control-plane and management ACLs, and BGP policy.
Typing anything other than the run ID cancels.
"""

import getpass
import time

RISKY = (
    ("management", ("management ", "interface Management0", "vrf instance MGMT", "ip route vrf MGMT")),
    ("aaa and accounts", ("aaa ", "tacacs-server", "ip tacacs", "username ", "no username")),
    ("access lists", ("ip access-list ", "system control-plane")),
    ("routing policy", ("router bgp", "route-map ", "ip prefix-list ", "ip route ")),
)


def flag(sections: list[str]) -> dict[str, list[str]]:
    """Risky sections, by kind. A section counts once, under the first kind it matches."""
    out: dict[str, list[str]] = {}
    for s in sections:
        for kind, prefixes in RISKY:
            if s.startswith(prefixes):
                out.setdefault(kind, []).append(s)
                break
    return out


def present(run_id: str, device: str, summary: dict, diff: str, write=print, kind: str = "full replace") -> None:
    risky = flag(summary["sections"])
    write("=" * 78)
    write(f"Run {run_id}: {kind} on {device}  (+{summary['added']} -{summary['removed']} lines, "
          f"{len(summary['sections'])} sections)")
    write("=" * 78)
    if risky:
        write("RISKY SECTIONS (management, logins or routing can be cut off by a mistake here):")
        for kind, items in risky.items():
            write(f"  {kind}: {', '.join(items)}")
    write("-" * 78)
    write(diff or "(no differences)")
    write("-" * 78)


def ask(run_id: str, read=input) -> dict:
    """Wait for the run ID. Returns who approved and when, or approved False."""
    typed = read(f"Type the run ID to approve ({run_id}), anything else cancels: ").strip()
    return {"approved": typed == run_id, "approver": getpass.getuser(),
            "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
