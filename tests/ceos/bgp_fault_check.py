"""BGP fault tests from docs/03 §8, one test per run, each removed by EOS itself.

Every fault goes onto a router as an EOS timed commit that is never confirmed:
  configure session <name>  ->  the fault lines  ->  configure session <name> commit timer 00:02:00
The script reads the expected effect, then aborts the session (EOS restores the
previous running config). If the script dies, EOS's timer does the same. Startup
config is never written. Intent is never touched, so every router stays as the
orchestrator left it (design doc §4.12: no hand-typed config).

Tests (site N = the branch number, default 1):
  leak  brN originates another site's /24 (10.M.10.0/24) and lets it out of its own
        filter. Expected: brN advertises it to both cores, and neither core accepts it
        (per-neighbor allow-list PL-BRN-IN, docs/03 §4).
  md5   brN gets a wrong MD5 key for its session to dc-core-01 (key never printed),
        then that session is reset (clear ip bgp), because EOS keeps an established
        session on a key change until the hold timer (180 s) runs out (seen 2026-12-05).
        Expected: the session can't come back with the wrong key (proves TCP MD5 is
        enforced on cEOS); brN's session to dc-core-02 stays Established and brN keeps a
        default route through dc-core-02.
  link  dc-core-01 shuts its Ethernet<N> (the link to brN). Expected: brN moves its
        default route to dc-core-02 in about a second (BFD 300 ms x 3), and dc-core-01
        still reaches brN's /16 over iBGP from dc-core-02 (D5).

Two diagnostics locate a drift seen on 2026-12-05 (after "link", dc-core-01 lost
"no lldp transmit/receive" on Management0 from its running config, twice):
  noop    a router (default dc-core-01; or name one: noop br1-rtr-01) changes only
          Loopback0's description; no interface goes down. Isolates the abort itself.
  brlink  brN shuts its own Ethernet1 (the branch side of the same link).
          Isolates "a router whose interface went down", on a branch.
Both check nothing but the before/after hashes (and brlink the failover).

Before: every router Active in Nautobot, all 9 BGP sessions Established, no config
session pending on the router that takes the fault. After: the fault aborted, all 9
sessions Established again, and every router's running and startup config hashes
equal to before. Logs in as svc-executor over eAPI, TLS verified against the lab root.

Usage (from the repo's top folder):
    uv run python tests/ceos/bgp_fault_check.py leak|md5|link [site]
Writes /mnt/c/Users/tonyt/Downloads/bgp-fault-<test>-br<N>.txt and .json
"""

import hashlib
import importlib.util
import json
import re
import secrets
import string
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from executor import eapi                                # noqa: E402
from executor.accounts import EXECUTOR, read_accounts    # noqa: E402
from executor.inventory import routers                   # noqa: E402

spec = importlib.util.spec_from_file_location("bootstrap", ROOT / "topology" / "bootstrap.py")
bootstrap = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bootstrap)

TESTS = ("leak", "md5", "link", "noop", "brlink")
TIMER = "00:02:00"            # EOS removes the fault by itself after this, if nothing else does
TIMER_S = 120
EFFECT_S = 30                 # how long to wait for the expected effect
RECOVER_S = 180               # how long to wait for all sessions to be Established again
SECRET = re.compile(r"(password(?: [07])?|key(?: 7)?|secret(?: sha512)?) \S+")
lines: list[str] = []
record: dict = {"checks": []}


def log(text=""):
    text = SECRET.sub(r"\1 <redacted>", str(text))
    lines.append(text)
    print(text)


def check(name: str, ok: bool, detail: str = ""):
    record["checks"].append({"check": name, "ok": ok, "detail": detail})
    log(f"  {'PASS' if ok else 'FAIL'}  {name}{': ' + detail if detail else ''}")
    return ok


class Lab:
    """eAPI to every router as svc-executor (all are Active)."""

    def __init__(self):
        self.r = {x.name: x for x in routers()}
        self.acct = read_accounts()[EXECUTOR]

    def run(self, name, cmds, fmt="json"):
        x = self.r[name]
        return eapi.run(x.ip, self.acct, cmds, x.status, fmt)

    def bgp_peers(self, name):
        return self.run(name, ["show ip bgp summary"])[0]["vrfs"]["default"]["peers"]

    def established(self):
        return {(n, ip): p["peerState"] for n in self.r for ip, p in self.bgp_peers(n).items()}

    def pending(self, name):
        s = self.run(name, ["show configuration sessions detail"])[0]
        return bool(s.get("commitTimerSessionName")) or any(
            "pending" in str(v.get("state", "")).lower() for v in (s.get("sessions") or {}).values())

    def bgp_table(self, name):
        return self.run(name, ["show ip bgp"])[0]["vrfs"]["default"]["bgpRouteEntries"]

    def default_next_hops(self, name):
        r = self.run(name, ["show ip route 0.0.0.0/0"])[0]["vrfs"]["default"]["routes"]
        return sorted(v["nexthopAddr"] for v in r.get("0.0.0.0/0", {}).get("vias", []))


def startup_hash(name):
    body = "\n".join(l for l in bootstrap.cli(name, "show startup-config").splitlines()
                     if not l.startswith(("! Command:", "! Startup-config last modified")))
    return hashlib.sha256(body.encode()).hexdigest()[:16]


def hashes(lab):
    return {n: (bootstrap.running_hash(n), startup_hash(n)) for n in sorted(lab.r)}


def wait(label, test, limit, poll=1.0):
    t0 = time.monotonic()
    while True:
        try:
            if test():
                return round(time.monotonic() - t0, 2)
        except eapi.EapiError as err:
            log(f"    ({label}: read failed: {err})")
        if time.monotonic() - t0 > limit:
            return None
        time.sleep(poll)


# ---------- the faults: (router that takes it, its config lines) ----------

def fault_leak(n, other):
    prefix = f"10.{other}.10.0/24"
    return f"br{n}-rtr-01", prefix, [
        f"ip route {prefix} Null0",
        f"ip prefix-list PL-CORE-OUT seq 20 permit {prefix}",
        f"router bgp 6500{n}", "address-family ipv4", f"network {prefix}", "exit", "exit",
    ]


def fault_md5(n):
    wrong = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(32))
    return f"br{n}-rtr-01", [f"router bgp 6500{n}", f"neighbor 10.{n}.1.0 password 0 {wrong}", "exit"]


def fault_link(n):
    return "dc-core-01", [f"interface Ethernet{n}", "shutdown", "exit"]


def fault_noop(router="dc-core-01"):
    return router, ["interface Loopback0", "description Router ID (fault test)", "exit"]


def fault_brlink(n):
    return f"br{n}-rtr-01", ["interface Ethernet1", "shutdown", "exit"]


# ---------- the effects ----------

def effect_leak(lab, n, prefix):
    br = f"br{n}-rtr-01"
    def advertised():
        return all(prefix in lab.run(br, [f"show ip bgp neighbors 10.{n}.1.{c} advertised-routes"])[0]
                   ["vrfs"]["default"]["bgpRouteEntries"] for c in (0, 2))
    t = wait("advertised", advertised, EFFECT_S)
    check(f"{br} advertises {prefix} to both cores", t is not None, f"after {t} s" if t is not None else "not seen")
    time.sleep(5)  # give the cores a moment to (not) accept it
    for core in ("dc-core-01", "dc-core-02"):
        table = lab.bgp_table(core)
        check(f"{core} rejects {prefix}", prefix not in table, "absent from its BGP table")
        check(f"{core} still holds 10.{n}.0.0/16", f"10.{n}.0.0/16" in table)


def effect_md5(lab, n):
    br = f"br{n}-rtr-01"
    lab.run(br, [f"clear ip bgp 10.{n}.1.0"])
    log(f"  reset the session: clear ip bgp 10.{n}.1.0 on {br}")
    def down():
        return lab.bgp_peers(br)[f"10.{n}.1.0"]["peerState"] != "Established"
    t = wait("session down", down, EFFECT_S)
    check(f"{br} session to dc-core-01 (10.{n}.1.0) drops", t is not None, f"after {t} s" if t is not None else "still Established")
    time.sleep(30)  # several reconnect attempts; each must fail if TCP MD5 is enforced
    st = lab.bgp_peers(br)
    core = lab.bgp_peers("dc-core-01")[f"10.{n}.1.1"]["peerState"]
    check("and can't reconnect with a mismatched MD5 secret, 30 s", st[f"10.{n}.1.0"]["peerState"] != "Established",
          f"{br} side {st[f'10.{n}.1.0']['peerState']}, dc-core-01 side {core}")
    check(f"{br} session to dc-core-02 stays Established", st[f"10.{n}.1.2"]["peerState"] == "Established")
    nh = lab.default_next_hops(br)
    check(f"{br} default route through dc-core-02", nh == [f"10.{n}.1.2"], f"next hops {nh}")


def effect_link(lab, n, t_commit):
    br = f"br{n}-rtr-01"
    def moved():
        return lab.default_next_hops(br) == [f"10.{n}.1.2"]
    lead = time.monotonic() - t_commit   # time already passed since the commit returned
    t = wait("failover", moved, EFFECT_S, poll=0.1)
    if t is not None:
        t = round(t + lead, 2)
    check(f"{br} default route moves to dc-core-02", t is not None,
          f"{t} s after the commit returned (BFD 300 ms x 3 = 0.9 s)" if t is not None else "did not move")
    record["failover_s"] = t
    eth = lab.run(br, ["show interfaces Ethernet1"])[0]["interfaces"]["Ethernet1"]
    bfd = lab.run(br, ["show bfd peers"])[0]
    record["br_ethernet1"] = f'{eth.get("interfaceStatus")}/{eth.get("lineProtocolStatus")}'
    log(f"    {br} Ethernet1 is {record['br_ethernet1']} "
        "(up: the failure was found by BFD; down: by the link itself)")
    log(f"    {br} BFD: {json.dumps(bfd)[:400]}")
    e = lab.bgp_table("dc-core-01").get(f"10.{n}.0.0/16", {})
    paths = e.get("bgpRoutePaths", [])
    hops = [p.get("nextHop") for p in paths]
    check(f"dc-core-01 still reaches 10.{n}.0.0/16 over iBGP", "10.0.0.2" in hops, f"next hops {hops}")


def main():
    if len(sys.argv) < 2 or sys.argv[1] not in TESTS:
        sys.exit(f"usage: bgp_fault_check.py {'|'.join(TESTS)} [site 1-4]")
    test = sys.argv[1]
    arg = sys.argv[2] if len(sys.argv) > 2 else "1"
    noop_router = "dc-core-01"
    if test == "noop" and not arg.isdigit():
        noop_router, arg = arg, "1"
    n = int(arg)
    if not 1 <= n <= 4:
        sys.exit("site must be 1-4 (br5 is not in service)")
    out = Path(f"/mnt/c/Users/tonyt/Downloads/bgp-fault-{test}-" + (noop_router if test == "noop" else f"br{n}"))
    record.update(test=test, site=n, started=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    lab = Lab()

    log(f"### before: {test} on site {n}")
    bad = [x for x in lab.r.values() if x.status != "Active"]
    if bad:
        sys.exit(f"refused: not Active in Nautobot: {', '.join(x.name for x in bad)}")
    est = lab.established()
    if len(est) != 18 or any(v != "Established" for v in est.values()):
        sys.exit(f"refused: not all 9 sessions Established ({sum(v == 'Established' for v in est.values())} of {len(est)} endpoints)")
    log("  all 9 sessions Established (18 endpoints)")
    if test == "leak":
        target, prefix, cfg = fault_leak(n, n % 4 + 1)
    elif test == "md5":
        target, cfg = fault_md5(n)
    elif test == "link":
        target, cfg = fault_link(n)
    elif test == "noop":
        if noop_router not in lab.r:
            sys.exit(f"refused: {noop_router} is not a router in Nautobot")
        target, cfg = fault_noop(noop_router)
    else:
        target, cfg = fault_brlink(n)
    if lab.pending(target):
        sys.exit(f"refused: {target} has a config session pending")
    before = hashes(lab)
    record["hashes_before"] = before

    session = f"bgpfault-{test}-{time.strftime('%H%M%S')}"
    committed = False
    try:
        log(f"### fault on {target}, session {session}, EOS timer {TIMER}")
        lab.run(target, [f"configure session {session}", *cfg, "end"])
        diff = lab.run(target, [f"show session-config named {session} diffs"], "text")[0]["output"]
        log(diff.rstrip())
        lab.run(target, [f"configure session {session} commit timer {TIMER}"])
        committed, t_commit = True, time.monotonic()
        log(f"  committed with timer; EOS removes it by itself after {TIMER_S} s")
        log("### effect")
        if test == "leak":
            effect_leak(lab, n, prefix)
        elif test == "md5":
            effect_md5(lab, n)
        elif test == "link":
            effect_link(lab, n, t_commit)
        elif test == "brlink":
            br = f"br{n}-rtr-01"
            t = wait("failover", lambda: lab.default_next_hops(br) == [f"10.{n}.1.2"], EFFECT_S, poll=0.1)
            check(f"{br} default route moves to dc-core-02", t is not None, f"after {t} s" if t is not None else "did not move")
            time.sleep(3)
        else:
            time.sleep(3)
            log("  (no effect to check: only the abort is under test)")
    except Exception as err:
        check("test ran to the end", False, f"{type(err).__name__}: {err}")
    finally:
        log("### remove the fault")
        try:
            lab.run(target, [f"configure session {session} abort"])
            log(f"  aborted {session}" + ("" if committed else " (never committed)"))
        except Exception as err:
            log(f"  abort failed ({err}); waiting for EOS's timer instead")
            wait("timer", lambda: not lab.pending(target), TIMER_S + 30, poll=5)
        t = wait("recovery", lambda: all(v == "Established" for v in lab.established().values()), RECOVER_S, poll=2)
        check("all 9 sessions Established again", t is not None, f"after {t} s" if t is not None else f"not within {RECOVER_S} s")
        record["recovery_s"] = t
        after = hashes(lab)
        record["hashes_after"] = after
        for name in sorted(lab.r):
            ma0 = bootstrap.cli(name, "show running-config interfaces Management0")
            if "no lldp transmit" not in ma0 or "no lldp receive" not in ma0:
                log(f"  NOTE  {name} Management0 has lost its 'no lldp' lines")
        changed = [k for k in before if before[k] != after[k]]
        check("every router's running and startup config as before", not changed,
              "changed: " + ", ".join(changed) if changed else "6 of 6 unchanged")
        check("no config session left pending", not lab.pending(target))

    ok = all(c["ok"] for c in record["checks"])
    record["result"] = "pass" if ok else "fail"
    out.with_suffix(".txt").write_text("\n".join(lines) + "\n")
    out.with_suffix(".json").write_text(json.dumps(record, indent=2) + "\n")
    print(f"\n{test} on br{n}: {record['result'].upper()}. Wrote {out}.txt and .json")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
