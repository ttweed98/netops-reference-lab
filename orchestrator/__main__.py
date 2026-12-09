"""Run one change on one router (design doc §4.7). From the repo's top folder:

    uv run python -m orchestrator push <router> [--rehearse] [--timer SECONDS]
    uv run python -m orchestrator push <router> --plan <plan id> [--feature <name>]
    uv run python -m orchestrator renew <router> [--early]
    uv run python -m orchestrator renew radius-01|radius-02 --early
    uv run python -m orchestrator renew --scheduled
    uv run python -m orchestrator topology
    uv run python -m orchestrator hosts [node ...]
    uv run python -m orchestrator supplicants [host ...]
    uv run python -m orchestrator supplicants --early <host>
    uv run python -m orchestrator dns [view]
    uv run python -m orchestrator rekey <asn>
    uv run python -m orchestrator backup-schedule
    uv run python -m orchestrator compliance-schedule

    push         one change (design doc §4.7); once confirmed, Nautobot backs up the router
                 (docs/06 B7) and the run record names the backup commit; after a green backup,
                 Golden Config's compliance runs for the router and its result per feature goes
                 in the record too (docs/07 M7, step g)
      --rehearse   every step, real commit, then always roll back
      --plan       a single-feature push from a Golden Config plan a person approved in Nautobot
                   (docs/07 M12, section 19): the plan merged in an EOS session, refused if it
                   changes anything outside its feature or leaves the feature short of intent;
                   the plan set In Progress, then Completed or Failed
      --feature    the one feature of a manual plan (a remediation plan names its own)
      --timer      commit-confirm timer; default 120 s, set from br1's measured runs
      --bgp-key    let the push change an existing BGP MD5 key (refused otherwise, docs/02 §5.15);
                   only to repair a router a rekey run left on the old key
    renew        renew the router's management certificate, keeping its key (§4.13);
                 due at 10 or fewer days left
      --early      renew a certificate that is not due yet; with radius-01 or radius-02,
                   restart that RADIUS server for a new certificate (a proof run, §5.16 h7:
                   typed run ID, only while the other is healthy, proven by its new serial
                   and an EAP-TLS login against it alone)
      --scheduled  every Active router, then both syslog receivers, then the Kea pair
                   (standby first), then the RADIUS servers (radius-02 first), then the
                   branch hosts' 802.1X certificates (one at a time), each only when due,
                   approved by standing approval SA-001 (approvals/certificate-renewal.yml);
                   never asks; run daily by the netops-cert-renewal systemd timer
    topology     add the next node of topology/lab.clab.yml to the running lab, one per run
                 (containerlab restarts the router it is cabled to; typed run-ID approval)
    hosts        give Linux nodes their data-plane addresses from Nautobot: DC servers a static
                 address and route (§5.9), branch hosts a DHCP client per VLAN (§5.13); every
                 DC server and branch host if none named; typed run-ID approval; undone if red
    supplicants  give each branch host's 802.1X sidecar a certificate from Vault's 802.1X CA
                 (§5.16 h4): CSR from the host's key in the sidecar, name checked, signed,
                 installed; every branch host if none named; typed run-ID approval; undone if red
      --early      renew one named host's good certificate, same key (a proof run, §5.16 h7):
                   only from a working host; proven by a new serial, AUTHENTICATED, the port
                   Authorized and a RADIUS login; the previous certificate back if not
    dns          publish Nautobot's A, PTR and NS records for one DNS view (default mgmt) to its
                 hidden primary as signed RFC 2136 updates (§5.10); verified on both secondaries;
                 typed run-ID approval; inverse update if verify is red
    rekey        rotate one peer AS's BGP MD5 key (65000-65004) on every router holding it, after
                 load-bgp-keys.sh --rotate: one typed run ID, timed commits back to back, each
                 router verified, every session watched past its hold time; all confirmed or
                 all rolled back (§5.15)
    backup-schedule  create, once, Nautobot's daily scheduled job "Backup Configurations" for every
                 router (docs/06 B7): crontab 13 7 * * * UTC; nothing changes if it exists
    compliance-schedule  create, once, Nautobot's daily scheduled job "Perform Configuration
                 Compliance" for every router (docs/07 M7, G3): crontab 23 7 * * * UTC, ten minutes
                 after the backup; nothing changes if it exists

Needs: Vault unsealed, Nautobot up, and a clone of the private netops-lab-backups
repo at ~/projects/netops-lab-backups with your Git identity set (run records).
The exit code is 0 only for "confirmed" (or "rehearsed" with --rehearse); for renew,
"renewed" or "no change"; for renew --scheduled, everything green; for topology,
"applied" or "applied (push required)", or nothing to add; for hosts and supplicants, "applied" or "no change"; for dns, "published" or "no change"; for rekey, "confirmed" or "no change"; for backup-schedule and compliance-schedule, created or unchanged.
A push's backup and compliance results are in its run record and never change its exit code.
"""

import sys

from executor import secrethash
from orchestrator import intent, runrecord
from orchestrator.executor_client import ExecutorClient
from orchestrator import scheduled
from orchestrator.renewal import run_renewal
from orchestrator.verify import verify
from orchestrator.workflow import TIMER_S, run_change


class Store:
    ready = staticmethod(runrecord.ready)
    save = staticmethod(runrecord.save)
    last_confirmed = staticmethod(secrethash.last_confirmed)   # docs/07 M11: the baseline for key lines


def main(argv: list[str]) -> int:
    args = list(argv)
    if args[:1] == ["topology"]:
        if len(args) != 1:
            print("topology: no arguments (it adds the next node in topology/lab.clab.yml)")
            return 2
        from orchestrator.topology import APPLIED_PUSH, run_topology
        rec = run_topology(ExecutorClient, Store)
        return 0 if rec is None or rec.data["outcome"] in ("applied", APPLIED_PUSH) else 1
    if args[:1] == ["dns"]:
        if len(args) > 2:
            print("dns: at most one view name (default mgmt)")
            return 2
        from orchestrator.dns import run_dns
        rec = run_dns(args[1] if len(args) == 2 else "mgmt", Store)
        return 0 if rec.data["outcome"] in ("published", "no change") else 1
    if args[:1] == ["hosts"]:
        from orchestrator.hosts import run_hosts
        rec = run_hosts(args[1:], Store)
        return 0 if rec.data["outcome"] in ("applied", "no change") else 1
    if args[:1] == ["supplicants"]:
        from orchestrator.supplicants import run_supplicants
        names = [a for a in args[1:] if a != "--early"]
        rec = run_supplicants(names, Store, early="--early" in args)
        return 0 if rec.data["outcome"] in ("applied", "no change") else 1
    if args[:1] == ["backup-schedule"]:
        from orchestrator.backup import ensure_schedule
        return ensure_schedule()
    if args[:1] == ["compliance-schedule"]:
        from orchestrator.compliance import ensure_schedule as ensure_compliance_schedule
        return ensure_compliance_schedule()
    if args[:1] == ["rekey"]:
        if len(args) != 2 or not args[1].isdigit():
            print("rekey: exactly one AS number, e.g. rekey 65001")
            return 2
        from executor import inventory
        from orchestrator.rekey import run_rekey
        rec = run_rekey(int(args[1]), ExecutorClient, intent, Store, verify,
                        lambda: [r.name for r in inventory.routers()])
        return 0 if rec.data["outcome"] in ("confirmed", "no change") else 1
    if len(args) < 2 or args[0] not in ("push", "renew"):
        print(__doc__)
        return 2
    if args[0] == "renew" and "--scheduled" in args:
        if len(args) != 2:
            print("renew --scheduled: no router names and no other options (it covers every Active router)")
            return 2
        from executor import inventory

        def renew_one(name, approval):
            return run_renewal(name, ExecutorClient, Store, standing=approval,
                               read=scheduled.never_asked, keep_no_change=False)
        overall, _ = scheduled.run_scheduled(inventory.routers, renew_one, Store)
        return 0 if overall == "green" else 1
    if args[0] == "renew":
        names = [a for a in args[1:] if not a.startswith("--")]
        if len(names) != 1:
            print("renew: exactly one router per run")
            return 2
        if names[0] in scheduled.RADIUS_ORDER:
            if "--early" not in args:
                print("renew radius-0N: only as a proof run with --early; the scheduled run renews them when due")
                return 2
            other = [n for n in scheduled.RADIUS_ORDER if n != names[0]][0]
            status, detail = scheduled.renew_radius(names[0], other, Store, due_at=float("inf"), read=input)
            print(f"{status}  {names[0]}  {detail}")
            return 0 if status == "green" else 1
        rec = run_renewal(names[0], ExecutorClient, Store, early="--early" in args)
        return 0 if rec.data["outcome"] in ("renewed", "no change") else 1
    rehearse = "--rehearse" in args
    bgp_key = "--bgp-key" in args
    timer = TIMER_S
    if "--timer" in args:
        i = args.index("--timer")
        timer = int(args[i + 1])
        del args[i:i + 2]
    plan_id = feature = None
    for flag in ("--plan", "--feature"):
        if flag in args:
            i = args.index(flag)
            if i + 1 >= len(args):
                print(f"push: {flag} needs a value")
                return 2
            if flag == "--plan":
                plan_id = args[i + 1]
            else:
                feature = args[i + 1]
            del args[i:i + 2]
    names = [a for a in args[1:] if not a.startswith("--")]
    if len(names) != 1:
        print("push: exactly one router per run (waves are separate runs)")
        return 2
    from orchestrator.backup import request_backup
    from orchestrator.compliance import request_compliance
    if feature and not plan_id:
        print("push: --feature goes with --plan")
        return 2
    if plan_id:
        if rehearse or bgp_key:
            print("push --plan: no --rehearse or --bgp-key (a plan push is a real single-feature change)")
            return 2
        from executor.inventory import NAUTOBOT
        from orchestrator.planpush import run_plan
        from orchestrator.plans import Nautobot
        rec = run_plan(names[0], plan_id, feature, ExecutorClient, intent, Nautobot(intent.session, NAUTOBOT), Store,
                       verify, timer=timer, backup=request_backup, compliance=request_compliance)
        return 0 if rec.data["outcome"] == "confirmed" else 1
    rec = run_change(names[0], ExecutorClient, intent, Store, verify, rehearse=rehearse, timer=timer,
                     allow_bgp_key=bgp_key, backup=None if rehearse else request_backup,
                     compliance=None if rehearse else request_compliance)
    want = "rehearsed" if rehearse else "confirmed"
    return 0 if rec.data["outcome"] == want else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
