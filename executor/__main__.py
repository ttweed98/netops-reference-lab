"""Command line for the executor's tasks. Run from the repo's top folder.

    uv run python -m executor precheck [router ...]
        Read-only pre-check (design doc §4.7 step 3). All routers if none named.

    uv run python -m executor certificate --check [router ...]
        Read-only: is a valid lab certificate installed (§4.13 step 1)? All routers if none named.

    uv run python -m executor certificate router [router ...]
        Install the lab certificate (§4.13). Changes the router's certificate and key
        stores, never its configuration. Router names are required.

    uv run python -m executor diff [router ...]
        Dry run of §4.7 step 4: load the postprocessed intended config into an EOS
        config session as a full replace, check EOS's version equals it, show the diff,
        abort. The running config never changes. All routers if none named. The
        evidence keeps the diff with every secret redacted. Each redacted key pair is
        labelled against the newest confirmed push in the local netops-lab-backups
        clone (docs/07 M11): "re-encoded, same secret", "secret changed" or "no earlier
        hash"; the labels carry no value and no hash.

    uv run python -m executor hosts --check [node ...]
        Read-only (design doc §5.9, §5.13): each Linux node holds its data-plane intent
        from Nautobot and reaches its gateway. A DC server: eth1 up, its address,
        10.0.0.0/8 via the gateway, the management default route still on eth0. A branch
        host: a DHCP client per VLAN whose lease is Nautobot's reservation, the per-VLAN
        rule and route, each gateway reached from its VLAN's address, each name and PTR
        on both data-plane secondaries. Every DC server and branch host if none named.
        Changes go only through `orchestrator hosts` (approval and run record).

    uv run python -m executor supplicants --check [host ...]
        Read-only (design doc §5.16, h4): each branch host's 802.1X sidecar runs, holds a
        key, and has a certificate that names <host>.netops.internal, is signed by the
        802.1X CA (pki_8021x), has more than 10 days left and matches the key; and
        wpa_supplicant runs on eth1. The 802.1X state is shown, not required (h6).
        Certificates go only through `orchestrator supplicants`.

    uv run python -m executor dns render [view]
        Read Nautobot's DNS Models intent for one view (default mgmt) and write the
        BIND containers' first-start files to services/dns/rendered/<view>/ (design
        doc §5.10): the zone list, the primary and secondaries, and each zone's SOA,
        NS and in-zone name-server addresses. No name server is contacted.

    uv run python -m executor kea render
        Read the DHCP intent from Nautobot (relay servers and roles, every relayed
        VLAN's subnet, gateway, pool and reservations, the data-plane DNS servers and
        domain) and write both Kea HA servers' configurations to services/kea/rendered/
        (design doc §5.11). No Kea server is contacted.

    uv run python -m executor radius render
        Read the RADIUS clients (every router's management address) and the 802.1X hosts
        (every device with role host) from Nautobot and write services/radius/rendered/
        (design doc §5.16). No RADIUS server is contacted.

Each prints one line per router (or node) and writes the evidence records to
/mnt/c/Users/tonyt/Downloads/<command>-<UTC time>.json. The exit code is 0 only if
every router is green.
"""

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from executor import dns, eapi, hosts, inventory, kea, radius, secrethash, supplicants, vault
from executor.accounts import read_accounts
from executor.candidate import load_and_diff
from executor.certificate import install_certificate
from executor.precheck import precheck

DOWNLOADS = Path("/mnt/c/Users/tonyt/Downloads")


class _Done(list):
    """A finished result shaped like Nornir's MultiResult, so report() reads it the same way."""
    exception = None

    def __init__(self, record: dict):
        super().__init__([type("R", (), {"result": record})()])


def label_keys(name: str, ev: dict, config: str) -> None:
    """docs/07 M11, I7: say what each redacted key pair in a dry-run diff is, judged against the
    newest confirmed push in the local netops-lab-backups clone. Only verdicts go into the
    evidence (it is written to Downloads): no value and no hash."""
    if not ev.get("diff"):
        return
    try:
        intended = inventory.intended_config(name)
        now = secrethash.hashes(intended, config)
    except Exception as err:      # SecretMatchError or Nautobot: the diff stands as it is
        ev["secret_lines_error"] = f"{type(err).__name__}: {err}"
        return
    last = secrethash.last_confirmed(name) or {}
    before = last.get("secrets")
    ev["secret_lines"] = secrethash.classify(ev["diff"], intended, now, before, last.get("run_id") if before else None)
    ev["only_reencoded_keys"] = secrethash.only_reencoded(ev["diff"], intended, ev["secret_lines"])


def report(command: str, results) -> int:
    records = []
    for name in sorted(results):
        multi = results[name]
        if multi.exception is not None:  # a bug in the task itself, not a finding about the router
            rec = {"device": name, "status": "grey", "checks": [],
                   "error": f"{type(multi.exception).__name__}: {multi.exception}"}
        else:
            rec = multi[0].result
        records.append(rec)
        line = "  ".join(f"{c['check']}={c['status']}" for c in rec["checks"]) or rec.get("error", "")
        print(f"{rec['status']:<6} {name:<12} {rec.get('account', ''):<13} {line}")
        for c in rec["checks"]:
            if c["status"] != "green":
                print(f"       {c['check']}: {c['detail']}")
        for a in rec.get("actions", []):
            print(f"       - {a}")
        if rec.get("summary"):
            print(f"       sections changed: {', '.join(rec['summary']['sections']) or 'none'}")
        for line in secrethash.describe(rec.get("secret_lines") or []):
            print(f"       key line: {line}")
        if rec.get("only_reencoded_keys"):
            print("       only type 7 keys re-encoded with the same secret: nothing to push")
        if rec.get("secret_lines_error"):
            print(f"       key lines not labelled: {rec['secret_lines_error']}")
        if rec.get("timings"):
            print(f"       timings: {rec['timings']}")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = DOWNLOADS / f"{command}-{stamp}.json"
    out.write_text(json.dumps(records, indent=2) + "\n")
    print(f"Wrote {out}")
    return 0 if records and all(r["status"] == "green" for r in records) else 1


def main(argv: list[str]) -> int:
    if not argv or argv[0] not in ("precheck", "certificate", "diff", "hosts", "dns", "kea", "radius", "supplicants"):
        print(__doc__)
        return 2
    command, args = argv[0], argv[1:]
    if command == "dns":
        if args[:1] != ["render"] or len(args) > 2:
            print("dns: only `dns render [view]` here (publishing goes through `python -m orchestrator dns`)")
            return 2
        view = args[1] if len(args) == 2 else "mgmt"
        try:
            rec = dns.render(view)
        except dns.DNSIntentError as err:
            rec = {"device": f"dns view {view}", "status": "red", "checks": [{"check": "intent", "status": "red",
                                                                               "detail": str(err)}]}
        return report("dns-render", {view: _Done(rec)})
    if command == "kea":
        if args != ["render"]:
            print("kea: only `kea render` here")
            return 2
        try:
            rec = kea.render()
        except (kea.KeaIntentError, hosts.IntentError, dns.DNSIntentError) as err:
            rec = {"device": "kea", "status": "red", "checks": [{"check": "intent", "status": "red",
                                                                 "detail": str(err)}]}
        return report("kea-render", {"kea": _Done(rec)})
    if command == "radius":
        if args != ["render"]:
            print("radius: only `radius render` here")
            return 2
        try:
            rec = radius.render()
        except (radius.RadiusIntentError, ValueError) as err:
            rec = {"device": "radius", "status": "red", "checks": [{"check": "intent", "status": "red",
                                                                    "detail": str(err)}]}
        return report("radius-render", {"radius": _Done(rec)})
    if command == "hosts":
        if "--check" not in args:
            print("hosts: only --check here; changes go through `python -m orchestrator hosts`")
            return 2
        names = [a for a in args if a != "--check"]
        try:
            intents = hosts.hosts(names or None)
        except hosts.IntentError as err:
            print(f"red    intent: {err}")
            return 1
        return report("hosts-check", {h.name: _Done(hosts.check(h)) for h in intents})
    if command == "supplicants":
        if "--check" not in args:
            print("supplicants: only --check here; certificates go through `python -m orchestrator supplicants`")
            return 2
        names = [a for a in args if a != "--check"]
        try:
            intents = supplicants.intents(names or None)
            ca = vault.ca_pem("pki_8021x")
        except Exception as err:    # IntentError, Nautobot or Vault unreachable
            print(f"red    intent: {err}")
            return 1
        return report("supplicants-check", {s.name: _Done(supplicants.check(s, ca)) for s in intents})
    if command == "precheck":
        nr = inventory.nornir_for(inventory.routers(args or None))
        return report(command, nr.run(task=precheck, accounts=read_accounts()))
    if command == "diff":
        routers = inventory.routers(args or None)
        configs = {r.name: inventory.postprocessed_config(r.name) for r in routers}  # memory only
        accounts = read_accounts()

        def dry_run(task):
            r = load_and_diff(task, accounts, configs[task.host.name], keep=False)
            label_keys(task.host.name, r.result, configs[task.host.name])
            return r

        return report(command, inventory.nornir_for(routers).run(task=dry_run))

    check_only = "--check" in args
    names = [a for a in args if a != "--check"]
    if not check_only and not names:
        print("certificate: name the routers to install on (or use --check to only look)")
        return 2
    nr = inventory.nornir_for(inventory.routers(names or None))
    results = nr.run(task=install_certificate, accounts=read_accounts(), sign=vault.sign_router_csr,
                     trust_pem=eapi.LAB_ROOT_CA.read_text(), check_only=check_only)
    return report("certificate-check" if check_only else "certificate", results)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
