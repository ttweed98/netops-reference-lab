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

The rest of docs/03 §8 (added 2026-12-05, after Tony's call to keep faults off dc-core-01,
which loses "no lldp transmit/receive" from Management0 whenever a timed commit is
aborted on it). Every one takes its fault on dc-core-02 and/or brN:
  policy     dc-core-02 removes both route-maps from its brN neighbor (10.N.1.3).
             Expected (RFC 8212 emulation, "bgp missing-policy ... deny"): dc-core-02 accepts
             nothing from brN and sends it nothing; the session stays Established; dc-core-02
             still reaches brN's /16 over iBGP; brN keeps its default through dc-core-01.
  maxroutes  dc-core-02 lowers maximum-routes on its iBGP neighbor (10.0.0.1) from 16 to 4;
             dc-core-01 sends it 5 (4 branch /16s + VLAN 30). Expected: the limit tears the
             iBGP session down (warning at 75 %); every eBGP session stays up. If iBGP does
             not come back by itself after the abort, the script resets it (clear ip bgp).
  tcp179     read-only: brN opens TCP/179 to dc-core-02 (10.N.1.2) from its Loopback0
             (10.N.0.1), an address that is not a BGP neighbor, with TTL 255 so GTSM lets
             it through and only the CP-ACL decides. Expected: no answer at all
             (CP-ACL drops the SYN; a reset or a connection would mean it got through).
  tcp179-control  the same probe while dc-core-02's CP-ACL permits that one source on
             TCP/179 (seq 25, a timed commit, aborted). cEOS enforces TCP/179 in two layers
             (tcp179-diag, 2026-12-05): the CP-ACL, compiled into iptables chain EOS_INPUT,
             and EOS's own BGP filter built from the neighbor config, chain EOS_BGP (each
             neighbor accepted, GTSM TTL >= 254 for eBGP, everything else dropped).
             Expected: the permit appears in EOS_INPUT, and the probe is STILL dropped, by
             EOS_BGP. Opening one layer does not open TCP/179 to a non-neighbor.
  tcp179-diag  read-only: the tcp179 probe while tcpdump runs on brN and dc-core-02 (in each
             container, docker exec), plus dc-core-02's TCP/179 listeners and the kernel
             filter rules that mention 179. Added 2026-12-05 after tcp179 and tcp179-control
             BOTH got no answer, even at TTL 255: shows where the SYN and any reply go.
  ibgpreset  no config change: resets the iBGP session once (clear ip bgp 10.0.0.1 on
             dc-core-02), because BGP agrees keepalive and hold times only when a session
             opens, then reads the agreed values on both cores. Run after both cores are
             pushed with iBGP timers 3/9 (lab-bgp, 2026-12-05). Expected: hold 9, keepalive 3.
  ibgplink   dc-core-02 shuts Ethernet6 (the only core-to-core link). Expected: iBGP goes
             down; all 8 eBGP sessions stay up; dc-core-02 loses VLAN 30 (10.0.30.0/24), the
             documented v1 limitation; both cores keep every branch /16. Timer 5 minutes,
             because a multihop iBGP session may only end at its 180 s hold timer.
  bfd        dc-core-02's CP-ACL drops BFD from brN (10.N.1.3) while every link stays up.
             Expected: BFD (300 ms x 3) ends the BGP session in about a second, with both
             interfaces still up; brN keeps its default through dc-core-01.
  defaults   read-only: "show running-config all" on dc-core-02 and brN has
             "bgp enforce-first-as" and "bgp log-neighbor-changes" under router bgp.
  tcpao      the D7 trial: brN and dc-core-02 move their session (10.N.1.2 <-> 10.N.1.3) from
             MD5 to TCP-AO, same new key on both ends (generated here, never printed), and
             brN resets it. Either outcome is a result: Established means TCP-AO works on
             cEOS; not Established means DV-1 stands. Timer 5 minutes.
  tcpao-wrong  the same with a different key on each end. Expected: the session does not
             come back. Only this run shows TCP-AO is enforced, not silently dropped (which
             would leave the session unauthenticated): DV-1 closes only if tcpao comes up AND
             tcpao-wrong stays down.
After the abort, tcpao and tcpao-wrong reset the session again, so it comes back on MD5.
  rekey      the proof for the BGP MD5 key rotation (docs/02 §5.14, K6, 2026-12-06): brN and
             dc-core-02 move their session (10.N.1.2 <-> 10.N.1.3) to the same new MD5 key
             (generated here, never printed), the two timed commits back to back. No reset.
             Expected: the session is never re-established: still Established with the same
             up/down time once the 180 s hold time has passed since the second commit, and
             messages received on both ends keep rising (so each end accepts the other's
             segments under the new key). The abort moves both ends back to the real key the
             same way, and the same must hold again (that is the rotation's rollback path,
             K3). brN's session to dc-core-01 is untouched throughout. Timer 5 minutes; the
             whole test takes about 8 minutes.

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
    uv run python tests/ceos/bgp_fault_check.py <test> [site] [--hold S]   (site 1-4, default 1)
--hold S keeps the fault S seconds after its effect is checked, before the abort (EOS's timer is set
S + 90 s longer), so the evidence (docs/07 step f) has time to show it: eAPI is read every 30 s and
an LLDP neighbour that has gone leaves within 90 s. Watch it with observability/tests/check_evidence.py.
Writes /mnt/c/Users/tonyt/Downloads/bgp-fault-<test>-br<N>.txt and .json
"""

import hashlib
import importlib.util
import json
import re
import secrets
import string
import subprocess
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

TESTS = ("leak", "md5", "link", "noop", "brlink",
         "policy", "maxroutes", "tcp179", "tcp179-control", "tcp179-diag", "ibgpreset", "ibgplink", "bfd", "defaults", "tcpao", "tcpao-wrong", "rekey")
READ_ONLY = ("tcp179", "defaults", "tcp179-diag", "ibgpreset")   # no config change
TIMER_S = 120                 # EOS removes the fault by itself after this, if nothing else does
LONG_TIMER_S = 300            # ibgplink, tcpao: may need the 180 s hold timer or a reset and a wait
CORE = "dc-core-02"           # where the new tests put their faults (never dc-core-01)
VLAN30 = "10.0.30.0/24"       # dc-core-01's server VLAN, learned by dc-core-02 over iBGP
EFFECT_S = 30                 # how long to wait for the expected effect
RECOVER_S = 180               # how long to wait for all sessions to be Established again
EBGP_HOLD_S = 180             # EOS default hold time on eBGP (docs/03 §5)
HOLD_MARGIN_S = 20            # rekey: watch this long past the hold time
UPDOWN_SLACK_S = 1.0          # rekey: upDownTime jitter allowed between reads
SECRET = re.compile(r"(secret \d+ [07]|sha\d* [07]|password(?: [07])?|\bkey(?: 7)?|secret(?: sha512)?) (?!profile\b|shared-secret\b)\S+")
lines: list[str] = []
record: dict = {"checks": []}


def log(text=""):
    text = SECRET.sub(r"\1 <redacted>", str(text))
    lines.append(text)
    print(text)


def check(name: str, ok: bool, detail: str = ""):
    detail = SECRET.sub(r"\1 <redacted>", str(detail))
    record["checks"].append({"check": name, "ok": ok, "detail": detail})
    log(f"  {'PASS' if ok else 'FAIL'}  {name}{': ' + detail if detail else ''}")
    return ok


class Lab:
    """eAPI to every router as svc-executor (all are Active)."""

    def __init__(self):
        self.r = {x.name: x for x in routers()}
        self.acct = read_accounts()[EXECUTOR]
        self.odd = set()          # routers whose BGP summary came back without the default VRF

    def run(self, name, cmds, fmt="json"):
        x = self.r[name]
        return eapi.run(x.ip, self.acct, cmds, x.status, fmt)

    def bgp_peers(self, name):
        reply = self.run(name, ["show ip bgp summary"])[0]
        vrf = reply.get("vrfs", {}).get("default")
        if vrf is None:   # seen on br1 right after a TCP-AO reset (2026-12-05): no default VRF at all
            if name not in self.odd:
                self.odd.add(name)
                log(f"    ({name}: show ip bgp summary has no default VRF; reply: {json.dumps(reply)[:300]})")
            return {}
        return vrf.get("peers", {})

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
        except (eapi.EapiError, KeyError) as err:
            log(f"    ({label}: read failed: {type(err).__name__}: {err})")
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


# ---------- the rest of docs/03 §8, on dc-core-02 and brN ----------

def fault_policy(n):
    nbr = f"10.{n}.1.3"
    return CORE, ["router bgp 65000", f"no neighbor {nbr} route-map RM-BR{n}-IN in",
                  f"no neighbor {nbr} route-map RM-BRANCH-OUT out", "exit"]


def fault_maxroutes(n):
    return CORE, ["router bgp 65000", "neighbor 10.0.0.1 maximum-routes 4 warning-limit 75 percent", "exit"]


def fault_tcp179ctl(n):
    return CORE, ["ip access-list CP-ACL", f"25 permit tcp host 10.{n}.0.1 any eq bgp", "exit"]


def fault_ibgplink(n):
    return CORE, ["interface Ethernet6", "shutdown", "exit"]


def fault_bfd(n):
    # an ACL edit needs its own exit before the session ends (docs: session 8 facts)
    return CORE, ["ip access-list CP-ACL", f"125 deny udp host 10.{n}.1.3 any eq bfd",
                  f"126 deny udp host 10.{n}.1.3 any eq bfd-echo", "exit"]


def fault_tcpao(n, wrong=False):
    def key():
        return "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(32))
    k_br = key()
    k_core = key() if wrong else k_br

    def lines(k, asn, nbr):
        return ["management security", "session shared-secret profile LAB-AO-TEST",
                f"secret 1 0 {k} receive-lifetime infinite transmit-lifetime infinite", "exit", "exit",
                f"router bgp {asn}",
                f"neighbor {nbr} password shared-secret profile LAB-AO-TEST algorithm aes-128-cmac-96", "exit"]
    return [(f"br{n}-rtr-01", lines(k_br, f"6500{n}", f"10.{n}.1.2")),
            (CORE, lines(k_core, "65000", f"10.{n}.1.3"))]


def fault_rekey(n):
    """The same new MD5 key on both ends of brN <-> dc-core-02 (never printed)."""
    k = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(32))
    return [(f"br{n}-rtr-01", [f"router bgp 6500{n}", f"neighbor 10.{n}.1.2 password 0 {k}", "exit"]),
            (CORE, ["router bgp 65000", f"neighbor 10.{n}.1.3 password 0 {k}", "exit"])]


def rekey_ends(n):
    """(router, its neighbor address) for both ends of the session under test."""
    return ((f"br{n}-rtr-01", f"10.{n}.1.2"), (CORE, f"10.{n}.1.3"))


def rekey_read(lab, n):
    """{router: (state, upDownTime, msgReceived)} for both ends; the summary's own fields."""
    out = {}
    for name, nbr in rekey_ends(n):
        p = peer(lab, name, nbr)
        out[name] = (p.get("peerState"), p.get("upDownTime"), p.get("msgReceived"))
    return out


def rekey_watch(lab, n, base, label, t_from, hold_s):
    """Watch both ends until the hold time + margin has passed since t_from (monotonic).
    Green only if every read showed Established with the baseline up/down time, and
    messages received rose on both ends after t_from."""
    first = rekey_read(lab, n)
    if any(v[1] is None or v[2] is None for v in first.values()):
        name, nbr = rekey_ends(n)[0]
        check(f"{label}: the BGP summary carries upDownTime and msgReceived", False,
              f"keys seen on {name} {nbr}: {sorted(peer(lab, name, nbr))}")
        return
    end = t_from + hold_s + HOLD_MARGIN_S
    bad, reads = [], 0
    while True:
        now = rekey_read(lab, n)
        reads += 1
        for name, (state, updown, _) in now.items():
            # upDownTime is a float EOS works out from the uptime, so it moves by fractions of a
            # second between reads (seen 2026-12-06); a re-established session moves it to "now"
            if state != "Established" or abs(float(updown) - float(base[name][1])) > UPDOWN_SLACK_S:
                bad.append(f"{name} at +{round(time.monotonic() - t_from)} s: {state}, upDownTime {updown}")
        if bad or time.monotonic() >= end:
            break
        time.sleep(10)
    watched = round(time.monotonic() - t_from)
    record.setdefault("rekey", {})[label] = {"first": first, "last": now, "watched_s": watched, "reads": reads}
    check(f"{label}: session never re-established, {watched} s (hold {hold_s} s)", not bad,
          "; ".join(bad[:3]) if bad else f"Established, same up/down time (within {UPDOWN_SLACK_S} s), {reads} reads")
    for name, nbr in rekey_ends(n):
        got = int(now[name][2]) - int(first[name][2])
        check(f"{label}: {name} keeps receiving from {nbr} (MD5 accepted)", got >= 2,
              f"msgReceived +{got} after the change")
    p = peer(lab, f"br{n}-rtr-01", f"10.{n}.1.0")
    check(f"{label}: br{n} session to dc-core-01 Established, untouched", p.get("peerState") == "Established",
          f"state {p.get('peerState')}")


def effect_rekey(lab, n, t_commit, test, extra):
    gap = record.get("commit_gap_s")
    log(f"  both ends changed; gap between the two commits {gap} s")
    br, nbr = rekey_ends(n)[0]
    got = hold_keepalive(lab, br, nbr)
    extra["hold_s"] = got[0] if got else EBGP_HOLD_S
    log(f"  negotiated (hold, keepalive) {got}; watching until {extra['hold_s'] + HOLD_MARGIN_S} s after the second commit")
    rekey_watch(lab, n, extra["base"], "after the change", t_commit, extra["hold_s"])


def recover_rekey(lab, n, extra):
    t_abort = record.get("abort_at_monotonic", time.monotonic())
    log(f"  both ends rolled back; gap between the two aborts {record.get('abort_gap_s')} s")
    rekey_watch(lab, n, extra["base"], "after the rollback", t_abort,
                extra.get("hold_s", EBGP_HOLD_S))


def peer(lab, name, ip):
    return lab.bgp_peers(name).get(ip, {})


def paths(lab, name, prefix):
    return [p.get("nextHop") for p in lab.bgp_table(name).get(prefix, {}).get("bgpRoutePaths", [])]


def ebgp_up(lab):
    """The 8 branch sessions, seen from both cores."""
    return {f"{c} {ip}": lab.bgp_peers(c)[ip]["peerState"]
            for c in ("dc-core-01", "dc-core-02") for ip in lab.bgp_peers(c) if ip != "10.0.0.1" and ip != "10.0.0.2"}


def recent_log(name, words):
    text = bootstrap.cli(name, "show logging last 5 minutes")
    hits = [l for l in text.splitlines() if any(w.lower() in l.lower() for w in words)]
    for l in hits[-8:]:
        log(f"    log {name}: {l.strip()}")
    return hits


def effect_policy(lab, n, t_commit, test):
    br, nbr, prefix = f"br{n}-rtr-01", f"10.{n}.1.3", f"10.{n}.0.0/16"
    lab.run(CORE, [f"clear ip bgp {nbr} soft"])
    log(f"  soft reset (no session drop) so the change applies now: clear ip bgp {nbr} soft on {CORE}")
    t = wait("route gone", lambda: nbr not in paths(lab, CORE, prefix), EFFECT_S)
    check(f"{CORE}'s table has no path via {br} (missing-policy in)", t is not None,
          f"gone after {t} s; paths now {paths(lab, CORE, prefix)}" if t is not None else f"still a path via {nbr}")
    # The summary counter lagged the table on 2026-12-05 (accepted 1 at 0.05 s): give it time, record it
    tc = wait("counter", lambda: not peer(lab, CORE, nbr).get("prefixAccepted"), EFFECT_S)
    p = peer(lab, CORE, nbr)
    record["policy_counter_zero_s"] = tc
    log(f"    {CORE} peer {nbr} summary: state {p.get('peerState')}, received {p.get('prefixReceived')}, "
        f"accepted {p.get('prefixAccepted')}" + (f" (accepted reached 0 after {tc} s)" if tc is not None
                                                 else f" (accepted still not 0 after {EFFECT_S} s: counter, not table)"))
    check(f"{CORE} session to {br} stays Established", p.get("peerState") == "Established")
    check(f"{CORE} still reaches {prefix} over iBGP", "10.0.0.1" in paths(lab, CORE, prefix),
          f"next hops {paths(lab, CORE, prefix)}")
    time.sleep(3)
    q = peer(lab, br, f"10.{n}.1.2")
    log(f"    {br} peer 10.{n}.1.2 ({CORE}): received {q.get('prefixReceived')}, accepted {q.get('prefixAccepted')}")
    check(f"{CORE} sends {br} nothing (missing-policy out, default-originate included)",
          not q.get("prefixReceived"), f"{br} received {q.get('prefixReceived')} from {CORE}")
    nh = lab.default_next_hops(br)
    check(f"{br} keeps its default through dc-core-01", nh == [f"10.{n}.1.0"], f"next hops {nh}")


def effect_maxroutes(lab, n, t_commit, test):
    p = peer(lab, CORE, "10.0.0.1")
    log(f"    {CORE} iBGP peer 10.0.0.1 at the commit: state {p.get('peerState')}, received {p.get('prefixReceived')}")
    t = wait("iBGP down", lambda: peer(lab, CORE, "10.0.0.1").get("peerState") != "Established", EFFECT_S, poll=0.2)
    p = peer(lab, CORE, "10.0.0.1")
    check(f"{CORE} tears down iBGP at the limit (5 routes > 4)", t is not None,
          f"after {t} s, state {p.get('peerState')}" if t is not None else "still Established")
    text = lab.run(CORE, ["show ip bgp neighbors 10.0.0.1"], "text")[0].get("output", "")
    for l in text.splitlines():
        if re.search(r"maximum|limit|reset|Last|state", l, re.I):
            log(f"    {l.strip()}")
    hits = recent_log(CORE, ["maximum", "MAXROUTES", "limit", "10.0.0.1"])
    record["maxroutes_log_lines"] = len(hits)
    log(f"    {len(hits)} log line(s) about the limit (the 75 % warning should be among them)")
    up = ebgp_up(lab)
    check("all 8 eBGP sessions stay Established", all(v == "Established" for v in up.values()) and len(up) == 8,
          f"{sum(v == 'Established' for v in up.values())} of {len(up)}")


def container(name, cmd, timeout=20):
    r = subprocess.run(["docker", "exec", f"clab-netops-ref-{name}", "sh", "-c", cmd],
                       capture_output=True, text=True, timeout=timeout)
    return (r.stdout + r.stderr).strip()


def effect_tcp179_diag(lab, n, t_commit, test):
    br, src = f"br{n}-rtr-01", f"10.{n}.0.1"
    log(f"  {CORE} TCP listeners on 179:")
    for l in container(CORE, "ss -ltn 2>&1 | grep -E ':179|State' || echo none").splitlines():
        log(f"    {l}")
    log(f"  {CORE} kernel filter rules mentioning 179 or bgp (iptables, then nft):")
    rules = container(CORE, "(iptables -S 2>&1; iptables -S -t mangle 2>&1; nft list ruleset 2>&1) "
                            "| grep -iE '179|bgp|minttl|ttl' | head -40")
    for l in (rules or "(none)").splitlines():
        log(f"    {l}")
    caps = {}
    for name in (br, CORE):
        caps[name] = subprocess.Popen(
            ["docker", "exec", f"clab-netops-ref-{name}", "sh", "-c",
             f"timeout 12 tcpdump -nn -v -i any -c 20 'host {src} and tcp port 179' 2>&1"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    time.sleep(2)   # let tcpdump start
    effect_tcp179(lab, n, t_commit, "tcp179-diag")
    for name, proc in caps.items():
        out, _ = proc.communicate(timeout=20)
        log(f"  tcpdump on {name} (any interface, host {src}, port 179):")
        for l in (out.strip() or "(nothing)").splitlines()[:40]:
            log(f"    {l}")


CHAINS = ("EOS_INPUT", "EOS_SERVICE", "EOS_BGP")


def counters() -> dict:
    """Packet count per rule in dc-core-02's EOS filter chains: {(chain, rule text): packets}."""
    out = container(CORE, "for c in " + " ".join(CHAINS) + "; do iptables -L $c -v -n -x --line-numbers "
                          "2>&1 | sed \"s/^/$c /\"; done")
    rows = {}
    for line in out.splitlines():
        f = line.split()
        if len(f) > 4 and f[1].isdigit() and f[2].isdigit():
            rows[(f[0], f[1] + " " + " ".join(f[4:]))] = int(f[2])
    return rows


def effect_tcp179(lab, n, t_commit, test):
    br, src, dst = f"br{n}-rtr-01", f"10.{n}.0.1", f"10.{n}.1.2"
    before = None
    if test == "tcp179-control":
        time.sleep(2)   # let the permit take effect
        before = counters()
    # TTL 255, as a directly connected BGP speaker sends: below that, GTSM ("ttl maximum-hops 1",
    # RFC 5082) drops the SYN in the kernel and hides what the CP-ACL does (2026-12-05: both
    # tcp179 and tcp179-control got no answer at Linux's default TTL 64)
    code = (f"import socket;s=socket.socket();s.settimeout(5);s.bind(('{src}',0));"
            f"s.setsockopt(socket.IPPROTO_IP,socket.IP_TTL,255);"
            f"print('errno',s.connect_ex(('{dst}',179)))")
    out = lab.run(br, [f'bash timeout 15 python3 -c "{code}"'], "text")[0]
    text = " ".join(str(v) for v in out.values())
    m = re.search(r"errno (\d+)", text)
    errno_ = int(m.group(1)) if m else None
    meaning = {0: "connected: NOT dropped", 111: "connection refused: reached the TCP stack, NOT dropped",
               11: "no answer in 5 s: dropped", 110: "timed out: dropped", 115: "no answer in 5 s: dropped"}
    log(f"    {br} -> {dst}:179 from {src}, TTL 255: errno {errno_} ({meaning.get(errno_, text.strip()[:200])})")
    record["tcp179_errno"] = errno_
    if test == "tcp179-diag":
        return
    if test == "tcp179-control":
        rule = container(CORE, f"iptables -S EOS_INPUT 2>&1 | grep -- '-s {src}/32' || echo none")
        log(f"    {CORE} EOS_INPUT for {src}: {rule}")
        check(f"the CP-ACL permit for {src} is in the kernel (iptables EOS_INPUT, dport 179)",
              "--dport 179" in rule, rule.splitlines()[0] if rule else "none")
        bgp = container(CORE, "iptables -S EOS_BGP 2>&1")
        check(f"{src} is not in EOS's BGP filter, which ends in DROP (EOS_BGP)",
              src not in bgp and "-A EOS_BGP -j DROP" in bgp, "final rule -A EOS_BGP -j DROP")
        check("so the probe is still dropped by a second layer", errno_ in (11, 110, 115),
              meaning.get(errno_, "unexpected output"))
        after = counters()
        rose = [(k, after[k] - before.get(k, 0)) for k in after if after[k] > before.get(k, 0)]
        log(f"    rules whose packet count rose during the probe ({len(rose)}):")
        for (chain, rule), d in sorted(rose):
            log(f"      +{d:<4} {chain} {rule}")
        drops = [f"{chain} {rule} (+{d})" for (chain, rule), d in rose
                 if re.search(r"\b(DROP|EOS_LOG_DENY\w*)\b", rule) and src not in rule]
        record["tcp179_second_layer"] = drops
        check("the second layer is identified: a DROP rule counted the SYNs", bool(drops),
              "; ".join(drops) if drops else "no DROP rule in " + ", ".join(CHAINS) + " counted them")
        return
    check(f"TCP/179 from non-neighbor {src} gets no answer from {CORE} (CP-ACL drop)",
          errno_ in (11, 110, 115), meaning.get(errno_, "unexpected output"))
    recent_log(CORE, [src])


def hold_keepalive(lab, name, nbr):
    text = lab.run(name, [f"show ip bgp neighbors {nbr}"], "text")[0].get("output", "")
    m = re.search(r"Hold time is (\d+), keepalive interval is (\d+)", text)
    for l in text.splitlines():
        if re.search(r"hold time|keepalive", l, re.I):
            log(f"    {name}: {l.strip()}")
    return (int(m.group(1)), int(m.group(2))) if m else None


def effect_ibgpreset(lab, n, t_commit, test):
    before = hold_keepalive(lab, CORE, "10.0.0.1")
    log(f"  agreed before the reset (hold, keepalive): {before}")
    lab.run(CORE, ["clear ip bgp 10.0.0.1"])
    log(f"  reset iBGP: clear ip bgp 10.0.0.1 on {CORE}")
    wait("iBGP down", lambda: peer(lab, CORE, "10.0.0.1").get("peerState") != "Established", 10, poll=0.2)
    t = wait("iBGP back", lambda: peer(lab, CORE, "10.0.0.1").get("peerState") == "Established", 60, poll=0.5)
    check("iBGP Established again after the reset", t is not None, f"after {t} s" if t is not None else "not in 60 s")
    for name, nbr in (("dc-core-01", "10.0.0.2"), (CORE, "10.0.0.1")):
        got = hold_keepalive(lab, name, nbr)
        record[f"ibgp_timers_{name}"] = got
        check(f"{name}: iBGP hold 9 s, keepalive 3 s agreed", got == (9, 3), f"(hold, keepalive) = {got}")


def effect_ibgplink(lab, n, t_commit, test):
    t = wait("iBGP down", lambda: peer(lab, CORE, "10.0.0.1").get("peerState") != "Established", 200, poll=1)
    record["ibgp_down_s"] = t
    check("iBGP goes down", t is not None,
          f"{t} s after the commit" + (" (hold timer, not the link)" if t and t > 5 else "")
          if t is not None else "still Established after 200 s")
    up = ebgp_up(lab)
    check("all 8 eBGP sessions stay Established", all(v == "Established" for v in up.values()) and len(up) == 8,
          f"{sum(v == 'Established' for v in up.values())} of {len(up)}")
    check(f"{CORE} loses VLAN 30 ({VLAN30}), the documented v1 limitation", not paths(lab, CORE, VLAN30),
          f"paths {paths(lab, CORE, VLAN30)}")
    for core in ("dc-core-01", "dc-core-02"):
        table = lab.bgp_table(core)
        missing = [f"10.{s}.0.0/16" for s in range(1, 5) if f"10.{s}.0.0/16" not in table]
        check(f"{core} keeps every branch /16", not missing, f"missing {missing}" if missing else "4 of 4")
    eth = lab.run("dc-core-01", ["show interfaces Ethernet6"])[0]["interfaces"]["Ethernet6"]
    log(f"    dc-core-01 Ethernet6 is {eth.get('interfaceStatus')}/{eth.get('lineProtocolStatus')}")


def effect_bfd(lab, n, t_commit, test):
    br, nbr = f"br{n}-rtr-01", f"10.{n}.1.3"
    lead = time.monotonic() - t_commit
    t = wait("session down", lambda: peer(lab, CORE, nbr).get("peerState") != "Established", EFFECT_S, poll=0.1)
    if t is not None:
        t = round(t + lead, 2)
    record["bfd_down_s"] = t
    check(f"BFD ends {CORE}'s session to {br} within 3 s", t is not None and t <= 3,
          f"{t} s after the commit (BFD 300 ms x 3 = 0.9 s)" if t is not None else "still Established")
    core_if = lab.run(CORE, [f"show interfaces Ethernet{n}"])[0]["interfaces"][f"Ethernet{n}"]
    br_if = lab.run(br, ["show interfaces Ethernet2"])[0]["interfaces"]["Ethernet2"]
    both = [f"{x.get('interfaceStatus')}/{x.get('lineProtocolStatus')}" for x in (core_if, br_if)]
    check("both interfaces stay up (so BFD, not the link, found it)", all(b == "connected/up" for b in both),
          f"{CORE} Ethernet{n} {both[0]}, {br} Ethernet2 {both[1]}")
    nh = lab.default_next_hops(br)
    check(f"{br} keeps its default through dc-core-01", nh == [f"10.{n}.1.0"], f"next hops {nh}")
    time.sleep(10)
    log(f"    10 s later: {CORE} peer {nbr} is {peer(lab, CORE, nbr).get('peerState')} (BFD still blocked)")
    log(f"    {CORE} BFD: {json.dumps(lab.run(CORE, ['show bfd peers'])[0])[:400]}")


def effect_defaults(lab, n, t_commit, test):
    for name in (CORE, f"br{n}-rtr-01"):
        text = lab.run(name, ["show running-config all"], "text")[0].get("output", "")
        block, inside = [], False
        for l in text.splitlines():
            if l.startswith("router bgp"):
                inside = True
            elif inside and l and not l.startswith(" "):
                break
            if inside:
                block.append(l.strip())
        for line in ("bgp enforce-first-as", "bgp log-neighbor-changes"):
            check(f"{name}: {line} on (EOS default)", line in block,
                  "present under router bgp" if line in block else
                  ("'no " + line + "'" if "no " + line in block else "absent"))


def effect_tcpao(lab, n, t_commit, test):
    br, nbr = f"br{n}-rtr-01", f"10.{n}.1.2"
    try:
        _tcpao_watch(lab, n, test, br, nbr)
    finally:
        # evidence either way (2026-12-05: right after the AO commit, br1 once returned an empty BGP
        # summary and once refused "clear ip bgp" with "could not run command")
        for name in (br, CORE):
            recent_log(name, ["Bgp", "agent", "ProcMgr", "AO", "shared-secret", "auth", "ADJCHANGE",
                              "NOTIFICATION", "crash", "restart", "terminated"])
            cores = container(name, "ls -l --time-style=+%H:%M:%S /var/core 2>/dev/null | tail -5")
            log(f"    {name} /var/core: {cores or '(empty or absent)'}")


def _tcpao_watch(lab, n, test, br, nbr):
    try:
        lab.run(br, [f"clear ip bgp {nbr}"])
        log(f"  reset the session so it must start again with TCP-AO: clear ip bgp {nbr} on {br}")
    except eapi.EapiError as err:
        log(f"  clear ip bgp {nbr} on {br} refused right after the commit: {err}")
        record["tcpao_clear_refused"] = str(err)
    wait("session down", lambda: peer(lab, br, nbr).get("peerState") != "Established", 10, poll=0.2)
    t = wait("Established with TCP-AO", lambda: peer(lab, br, nbr).get("peerState") == "Established", 90, poll=1)
    states_ = (peer(lab, br, nbr).get("peerState"), peer(lab, CORE, f"10.{n}.1.3").get("peerState"))
    try:
        text = lab.run(br, [f"show ip bgp neighbors {nbr}"], "text")[0].get("output", "")
        for l in text.splitlines():
            if re.search(r"auth|\bao\b|shared|md5|password", l, re.I) and "Received" not in l:
                log(f"    {l.strip()}")
    except eapi.EapiError as err:
        log(f"    show ip bgp neighbors {nbr} on {br} failed: {err}")
    if test == "tcpao":
        record["tcpao"] = "established" if t is not None else "not established"
        log(f"  TCP-AO TRIAL: {record['tcpao'].upper()}" + (f" after {t} s" if t is not None else " in 90 s")
            + f" ({br} {states_[0]}, {CORE} {states_[1]})")
        check("TCP-AO trial result recorded (either outcome is a result, docs/03 D7)", True, record["tcpao"])
    else:
        record["tcpao_wrong"] = "established" if t is not None else "not established"
        check("mismatched TCP-AO keys: the session stays down for 90 s (TCP-AO enforced)", t is None,
              f"{br} {states_[0]}, {CORE} {states_[1]}" if t is None else f"ESTABLISHED after {t} s: not enforced")
    p = peer(lab, br, f"10.{n}.1.0")
    check(f"{br} session to dc-core-01 stays Established", p.get("peerState") == "Established",
          f"state {p.get('peerState')}")


def build(lab, test, n, noop_router):
    """-> (faults [(router, lines)], timer seconds, extra) for the test."""
    extra = {}
    if test == "leak":
        target, extra["prefix"], cfg = fault_leak(n, n % 4 + 1)
        return [(target, cfg)], TIMER_S, extra
    if test in READ_ONLY:
        return [], 0, extra
    if test in ("tcpao", "tcpao-wrong"):
        return fault_tcpao(n, wrong=test == "tcpao-wrong"), LONG_TIMER_S, extra
    if test == "rekey":
        extra["base"] = rekey_read(lab, n)
        log(f"  baseline (state, upDownTime, msgReceived): {extra['base']}")
        return fault_rekey(n), LONG_TIMER_S, extra
    one = {"md5": fault_md5, "link": fault_link, "brlink": fault_brlink, "policy": fault_policy,
           "maxroutes": fault_maxroutes, "ibgplink": fault_ibgplink, "bfd": fault_bfd,
           "tcp179-control": fault_tcp179ctl}
    if test == "noop":
        if noop_router not in lab.r:
            sys.exit(f"refused: {noop_router} is not a router in Nautobot")
        return [fault_noop(noop_router)], TIMER_S, extra
    target, cfg = one[test](n)
    return [(target, cfg)], LONG_TIMER_S if test == "ibgplink" else TIMER_S, extra


def effect(lab, test, n, t_commit, extra):
    br = f"br{n}-rtr-01"
    if test == "leak":
        effect_leak(lab, n, extra["prefix"])
    elif test == "md5":
        effect_md5(lab, n)
    elif test == "link":
        effect_link(lab, n, t_commit)
    elif test == "brlink":
        t = wait("failover", lambda: lab.default_next_hops(br) == [f"10.{n}.1.2"], EFFECT_S, poll=0.1)
        check(f"{br} default route moves to dc-core-02", t is not None, f"after {t} s" if t is not None else "did not move")
        time.sleep(3)
    elif test == "noop":
        time.sleep(3)
        log("  (no effect to check: only the abort is under test)")
    elif test == "rekey":
        effect_rekey(lab, n, t_commit, test, extra)
    else:
        {"policy": effect_policy, "maxroutes": effect_maxroutes, "tcp179": effect_tcp179,
         "tcp179-control": effect_tcp179, "tcp179-diag": effect_tcp179_diag, "ibgpreset": effect_ibgpreset,
         "ibgplink": effect_ibgplink, "bfd": effect_bfd, "defaults": effect_defaults,
         "tcpao": effect_tcpao, "tcpao-wrong": effect_tcpao}[test](lab, n, t_commit, test)


def recover(lab, test, n, extra=None):
    """After the abort: reset what EOS keeps on its own (an AO session, a limit-stopped peer)."""
    if test == "rekey":
        recover_rekey(lab, n, extra)
    elif test in ("tcpao", "tcpao-wrong"):
        lab.run(f"br{n}-rtr-01", [f"clear ip bgp 10.{n}.1.2"])
        log(f"  reset the session again so it comes back on MD5: clear ip bgp 10.{n}.1.2 on br{n}-rtr-01")
    elif test == "maxroutes":
        t = wait("iBGP back by itself", lambda: lab.bgp_peers(CORE)["10.0.0.1"]["peerState"] == "Established", 30, poll=1)
        record["ibgp_back_by_itself_s"] = t
        if t is None:
            lab.run(CORE, ["clear ip bgp 10.0.0.1"])
            log(f"  iBGP not back 30 s after the abort: reset it (clear ip bgp 10.0.0.1 on {CORE})")
        else:
            log(f"  iBGP came back by itself {t} s after the abort")
    elif test == "policy":
        lab.run(CORE, [f"clear ip bgp 10.{n}.1.3 soft"])
        log(f"  soft reset (no session drop) so the restored route-maps apply now: clear ip bgp 10.{n}.1.3 soft")
        # proves the path check above looks at the right next hop: the eBGP path must come back
        t = wait("path back", lambda: f"10.{n}.1.3" in paths(lab, CORE, f"10.{n}.0.0/16"), EFFECT_S)
        check(f"{CORE} has br{n}'s path (via 10.{n}.1.3) again after the abort", t is not None,
              f"after {t} s; paths {paths(lab, CORE, f'10.{n}.0.0/16')}" if t is not None else "not back")


def main():
    hold = 0
    if "--hold" in sys.argv:
        i = sys.argv.index("--hold")
        hold = int(sys.argv[i + 1])
        del sys.argv[i:i + 2]
        if not 0 < hold <= 600:
            sys.exit("--hold: 1 to 600 seconds")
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
    faults, timer_s, extra = build(lab, test, n, noop_router)
    if hold and faults:
        timer_s = max(timer_s, hold + 90)
        record["hold_s"] = hold
    for target, _ in faults:
        if lab.pending(target):
            sys.exit(f"refused: {target} has a config session pending")
    before = hashes(lab)
    record["hashes_before"] = before
    record["timer_s"] = timer_s

    session = f"bgpfault-{test}-{time.strftime('%H%M%S')}"
    committed, t_commit = [], time.monotonic()
    try:
        timer = time.strftime("%H:%M:%S", time.gmtime(timer_s))
        for target, cfg in faults:
            log(f"### fault on {target}, session {session}, EOS timer {timer}")
            lab.run(target, [f"configure session {session}", *cfg, "end"])
            diff = lab.run(target, [f"show session-config named {session} diffs"], "text")[0]["output"]
            log(diff.rstrip())
        stamps = []
        for target, _ in faults:     # back to back: no log line or read between the commits
            lab.run(target, [f"configure session {session} commit timer {timer}"])
            committed.append(target)
            t_commit = time.monotonic()
            stamps.append(t_commit)
        if len(stamps) > 1:
            record["commit_gap_s"] = round(stamps[-1] - stamps[0], 3)
        for target in committed:
            log(f"  {target}: committed with timer; EOS removes it by itself after {timer_s} s")
        if not faults:
            log("### read-only test: nothing is configured")
        log("### effect")
        effect(lab, test, n, t_commit, extra)
        if hold and faults:
            log(f"### holding the fault {hold} s (--hold), then the abort")
            time.sleep(hold)
    except Exception as err:
        check("test ran to the end", False, f"{type(err).__name__}: {err}")
    finally:
        log("### remove the fault" if faults else "### after")
        aborted, failed, a_stamps = [], [], []
        for target, _ in reversed(faults):   # back to back too (rekey: the rollback path)
            try:
                lab.run(target, [f"configure session {session} abort"])
                aborted.append(target)
                a_stamps.append(time.monotonic())
            except Exception as err:
                failed.append((target, err))
        if a_stamps:
            record["abort_at_monotonic"] = a_stamps[-1]
            record["abort_gap_s"] = round(a_stamps[-1] - a_stamps[0], 3)
        for target in aborted:
            log(f"  {target}: aborted {session}" + ("" if target in committed else " (never committed)"))
        for target, err in failed:
            log(f"  {target}: abort failed ({err}); waiting for EOS's timer instead")
            wait("timer", lambda: not lab.pending(target), timer_s + 30, poll=5)
        if faults:
            try:
                recover(lab, test, n, extra)
            except Exception as err:
                log(f"  recovery step failed: {type(err).__name__}: {err}")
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
        for target, _ in faults:
            check(f"no config session left pending on {target}", not lab.pending(target))

    ok = all(c["ok"] for c in record["checks"])
    record["result"] = "pass" if ok else "fail"
    out.with_suffix(".txt").write_text("\n".join(lines) + "\n")
    out.with_suffix(".json").write_text(json.dumps(record, indent=2) + "\n")
    print(f"\n{test} on br{n}: {record['result'].upper()}. Wrote {out}.txt and .json")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
