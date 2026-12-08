"""What can the collector read over eAPI? Phase 7 step e proof, read-only (docs/07 M4 as amended, E3).

gNMI serves no BFD, 802.1X port state or DHCP snooping counters to a read-only account
(docs/07 section 10). The collector exporter reads them over eAPI as svc-collector instead:
lab certificate verified, no "enable" (svc-collector's TACACS+ profile permits only "show"
and "terminal"; proven for "show running-config" in docs/06 section 2, case A). This script
proves, per router, that each command the exporter will send is authorized and in which output
format EOS returns it:

  login     show version (json)                          every router
  bfd       show bfd peers (json)                        every router
  dot1x     show dot1x interface Ethernet3 details       br1-br4 (the host port, 802.1X on)
            json first, then text
  dot1x-b   show dot1x interface Ethernet3 (json)        br1-br4
  snooping  show ip dhcp snooping counters               br1-br4 (the snooping gateways)
            json first, then text

Each command runs alone, so one refusal can't hide another. Only show commands are sent; no
configuration session is opened. These outputs hold no secret (peer addresses, port states,
counters), so the raw replies are saved for the exporter's parsers:
  Downloads/step-e-eapi-<time>.txt   the verdicts
  Downloads/step-e-eapi-<time>.json  every reply, as EOS returned it

Usage (repo top folder):
    uv run python tests/ceos/collector_eapi_check.py [router ...]   # default: all six
"""

import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from collector.vault import collector_client  # noqa: E402
from executor.accounts import Account  # noqa: E402
from executor.eapi import LAB_ROOT_CA, run  # noqa: E402

DOWNLOADS = Path("/mnt/c/Users/tonyt/Downloads")
ACCOUNT_PATH = "lab/aaa/accounts/svc-collector"
ROUTERS = ["br1-rtr-01", "br2-rtr-01", "br3-rtr-01", "br4-rtr-01", "dc-core-01", "dc-core-02"]
BRANCH_PORT = "Ethernet3"


def mgmt_ip(router: str) -> str:
    """Management address by the addressing rule (handover §3): brN = 10.255.N.1, cores .0.1/.0.2."""
    if router.startswith("br"):
        return f"10.255.{int(router[2])}.1"
    if router.startswith("dc-core-0"):
        return f"10.255.0.{int(router[-1])}"
    sys.exit(f"collector_eapi_check: unknown router {router!r}")


def cases(router: str) -> list[tuple[str, str, list[str]]]:
    """(case, command, formats to try in order). The first format that answers counts."""
    out = [("login", "show version", ["json"]),
           ("bfd", "show bfd peers", ["json"])]
    if router.startswith("br"):
        out += [("dot1x", f"show dot1x interface {BRANCH_PORT} details", ["json", "text"]),
                ("dot1x-b", f"show dot1x interface {BRANCH_PORT}", ["json"]),
                ("snooping", "show ip dhcp snooping counters", ["json", "text"])]
    return out


def main():
    routers = sys.argv[1:] or ROUTERS
    with collector_client() as client:
        data = client.secrets.kv.v2.read_secret_version(path=ACCOUNT_PATH, mount_point="secret")["data"]["data"]
    account = Account(data["username"], data["password"])
    if account.username != "svc-collector":
        sys.exit(f"collector_eapi_check: Vault returned account {account.username!r}, expected svc-collector")

    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    out, replies, failed = [], {}, []

    def say(line=""):
        print(line)
        out.append(line)

    say(f"collector_eapi_check {stamp} as {account.username}, lab certificate verified, no enable")
    say("Read-only: show commands only, no configuration session.")
    for router in routers:
        ip = mgmt_ip(router)
        say()
        say(f"{router} ({ip})")
        for name, command, formats in cases(router):
            tried = []
            for fmt in formats:
                t0 = time.monotonic()
                try:
                    result = run(ip, account, [command], "Active", fmt=fmt, verify=str(LAB_ROOT_CA))[0]
                except Exception as err:  # noqa: BLE001 - a refusal is evidence here
                    tried.append(f"{fmt}: {type(err).__name__}: {str(err)[:200]}")
                    continue
                reply = result.get("output", result) if fmt == "text" else result
                replies.setdefault(router, {})[name] = {"command": command, "format": fmt, "reply": reply}
                size = len(reply) if isinstance(reply, str) else len(json.dumps(reply))
                say(f"  {name:<9} read ({fmt}, {time.monotonic() - t0:.1f} s, {size} bytes)  {command}")
                for t in tried:
                    say(f"            first tried {t}")
                break
            else:
                failed.append(f"{router} {name}")
                say(f"  {name:<9} REFUSED  {command}")
                for t in tried:
                    say(f"            {t}")
    # dot1x-b is a second form only: one answer for dot1x is enough.
    hard = [f for f in failed if not f.endswith(" dot1x-b")]
    say()
    say(f"Result: {'PASS' if not hard else 'FAIL'}" + (f" (refused: {', '.join(hard)})" if hard else ""))

    if DOWNLOADS.is_dir():
        base = DOWNLOADS / f"step-e-eapi-{stamp}"
        base.with_suffix(".txt").write_text("\n".join(out) + "\n")
        base.with_suffix(".json").write_text(json.dumps(replies, indent=2) + "\n")
        print(f"Wrote {base}.txt and .json")
    return 0 if not hard else 1


if __name__ == "__main__":
    sys.exit(main())
