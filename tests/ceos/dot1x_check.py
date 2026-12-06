"""Does cEOS enforce 802.1X with EAP-TLS over RadSec, and what does an outage do? (docs/02 §5.16, h5)

§5.16 R7: cEOS 4.34.0F accepts every R6 line (tests/ceos/dot1x_syntax_check.sh, 2026-12-06),
but accepted is not working. This proves it live on br3, with br3-host-01's real supplicant
(the sidecar from h4) and both RADIUS servers, before any template renders it (T1-T6, agreed
2026-12-06):

  T1  all of R6 in ONE EOS timed commit that is never confirmed:
        configure session <name> -> the lines -> commit timer 00:15:00 -> the cases -> abort
      If the script dies, EOS's timer removes the lines by itself. Startup config and
      intent are never touched.
  T2  server-group members as `server <ip> vrf MGMT tls` (--member tls, the default) or
      without `tls` (--member plain): EOS accepts both; this run shows which one authenticates
  T4  for this proof only: `dot1x timeout reauth-period 60`, so case 5 can see what an outage
      does to an authorised host at re-authentication (EOS default 3600 s)

The cases, in order (T3):
  1 authorised   the host authenticates (supplicant AUTHENTICATED, router authorised, a
                 server logs Login OK for br3-host-01 from client br3-rtr-01: RadSec carried
                 it) and all 8 VLANs reach their gateway from their own address
  2 unauthorised (a) the supplicant logs off (`wpa_cli logoff`, an EAPOL-Logoff): the port
                 must go unauthorised and every VLAN ping must FAIL within 30 s;
                 (b) the sidecar is stopped: wpa_supplicant (wired driver) sends NO logoff
                 when it exits (run 1, 2026-12-06: still SUCCESS after 32 s), so the router
                 learns only at re-authentication: blocked within the reauth period plus
                 its EAPOL retries. If traffic still passes, cEOS does not enforce 802.1X
  3 back         the sidecar is started: authorised again, traffic back
  4 each alone   radius-02 stopped, the host re-authenticates (wpa_cli logoff/logon), the
                 Login OK must come from radius-01; then the other way round
  5 both down    MEASURED, not pass/fail, for R8: (a) the authorised host across at least
                 one re-authentication; (b) a new authentication; (c) recovery once both
                 servers start again. Each: when traffic stopped or came back, the states seen

The script stops and starts the two RADIUS containers and br3's sidecar (T5); its cleanup
always starts all three again, aborts the session, and checks: br3's running and startup
config as before, no session pending, both servers answering, `executor supplicants --check`
and the host's data-plane check green for br3-host-01. Only br3-host-01 loses traffic, and
only in cases 2 and 5. No wrong-certificate case (T6: check_radius.py proves it at the server).

Logs in as svc-executor over eAPI, TLS verified against the lab root.
Usage (from the repo's top folder):
    uv run python tests/ceos/dot1x_check.py [--member tls|plain]
Writes /mnt/c/Users/tonyt/Downloads/dot1x-check-br3-<member>.txt and .json
"""

import hashlib
import importlib.util
import json
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from executor import dhcp_hosts, eapi                    # noqa: E402
from executor import hosts as host_intent                # noqa: E402
from executor import supplicants, vault                  # noqa: E402
from executor.accounts import EXECUTOR, read_accounts    # noqa: E402
from executor.inventory import routers                   # noqa: E402
from executor.precheck import GREEN                      # noqa: E402

spec = importlib.util.spec_from_file_location("bootstrap", ROOT / "topology" / "bootstrap.py")
bootstrap = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bootstrap)

N = 3
RTR, HOST = f"br{N}-rtr-01", f"br{N}-host-01"
IDENTITY = f"{HOST}.netops.internal"
PORT = "Ethernet3"
SIDECAR = f"netops-services-supplicant-{HOST}-1"
RADIUS = {"radius-01": ("10.255.100.81", "netops-services-radius-01-1"),
          "radius-02": ("10.255.100.82", "netops-services-radius-02-1")}
TIMER_S = 1200         # covers every case with room: run 1 took ~11 min without case 2b (~2 min)
REAUTH_S = 60          # T4, this proof only
AUTH_WAIT_S = 45       # supplicant start or logon -> AUTHENTICATED and traffic
BLOCK_WAIT_S = 30      # logoff -> unauthorised and traffic blocked
GONE_WAIT_S = REAUTH_S + 75   # no supplicant, no logoff: the next re-authentication, 2 requests 5 s apart, margin
OUTAGE_EXISTING_S = 2 * REAUTH_S + 30   # 5a: at least one full re-authentication with no server
OUTAGE_NEW_S = 90      # 5b
RECOVER_S = 150        # 5c: servers start, then the supplicant's held period (60 s) at most
POLL_S = 3
CLI = "wpa_cli -p /run/wpa_supplicant -i eth1"
DOT1X_SHOWS = [f"show dot1x interface {PORT} details", "show dot1x hosts", f"show dot1x interface {PORT}"]
lines: list[str] = []
record: dict = {"checks": [], "measured": {}}


def log(text=""):
    lines.append(str(text))
    print(text, flush=True)


def check(name, ok, detail=""):
    record["checks"].append({"check": name, "ok": ok, "detail": detail})
    log(f"  {'PASS' if ok else 'FAIL'}  {name}{': ' + detail if detail else ''}")
    return ok


def sh(*cmd, timeout=60) -> subprocess.CompletedProcess:
    return subprocess.run(list(cmd), capture_output=True, text=True, timeout=timeout)


def r6_lines(member: str) -> list[str]:
    tls = " tls" if member == "tls" else ""
    r1, r2 = RADIUS["radius-01"][0], RADIUS["radius-02"][0]
    return [
        "management security", "ssl profile LAB-RADIUS", "tls versions 1.2 1.3",
        "certificate mgmt.crt key mgmt.key", "trust certificate lab-root.crt", "chain certificate lab-int.crt",
        "exit", "exit",
        f"radius-server host {r1} vrf MGMT tls ssl-profile LAB-RADIUS",
        f"radius-server host {r2} vrf MGMT tls ssl-profile LAB-RADIUS",
        "aaa group server radius LAB-RADIUS", f"server {r1} vrf MGMT{tls}", f"server {r2} vrf MGMT{tls}", "exit",
        "ip radius vrf MGMT source-interface Management0",
        "aaa authentication dot1x default group LAB-RADIUS",
        "dot1x system-auth-control",
        "logging level DOT1X informational",
        f"interface {PORT}", "dot1x pae authenticator", "dot1x reauthentication", "dot1x port-control auto",
        "dot1x host-mode single-host", "dot1x timeout quiet-period 10",
        f"dot1x timeout reauth-period {REAUTH_S}",      # T4: this proof only
        "exit",
    ]


# --- the host side ------------------------------------------------------------------------------

def supplicant_state() -> dict:
    r = sh("docker", "exec", SIDECAR, "sh", "-c", f"pidof wpa_supplicant >/dev/null && {CLI} status 2>&1 || echo down")
    out = dict(l.split("=", 1) for l in r.stdout.splitlines() if "=" in l)
    return {"pae": out.get("Supplicant PAE state", "down" if "down" in r.stdout else "?"),
            "eap": out.get("EAP state"), "port": out.get("suppPortStatus")}


def wpa(cmd: str) -> str:
    return sh("docker", "exec", SIDECAR, "sh", "-c", f"{CLI} {cmd}").stdout.strip()


def traffic(h) -> tuple[int, int]:
    """(VLANs that reach their gateway from their own address, VLANs tried)."""
    ok = 0
    for v in h.vlans:
        good, _ = dhcp_hosts.ping(h, v.gateway, v.ip)
        ok += bool(good)
    return ok, len(h.vlans)


# --- the router and the servers ------------------------------------------------------------------

def port_view(run) -> tuple[str, str]:
    """('authorized' | 'unauthorized' | 'none' | 'unknown', the text), from the
    `Port status:` line of `show dot1x interface <port> details` (cEOS 4.34.0F; run 1's
    parser matched the setting "Unauthorized access VLAN egress" instead). 'none': no
    authenticator client listed. The view is recorded; traffic and the supplicant decide."""
    texts = []
    for c in DOT1X_SHOWS:
        try:
            texts.append(f"--- {c}\n" + run([c], "text")[0]["output"].rstrip())
        except Exception as err:
            texts.append(f"--- {c}\n(refused: {err})")
    blob = "\n".join(texts)
    m = re.search(r"^\s*Port status:\s*(\S+)", blob, re.M | re.I)
    if m:
        view = m.group(1).lower()
    elif "Dot1X Information for" in blob:
        view = "none"
    else:
        view = "unknown"
    return view, blob


def radius_logins(since: str) -> dict:
    """Login OK lines for the host from client br3-rtr-01, per server, since a UTC time."""
    out = {}
    for name, (_, c) in RADIUS.items():
        r = sh("docker", "logs", "--since", since, c)
        out[name] = [l for l in (r.stdout + r.stderr).splitlines()
                     if "Login OK" in l and IDENTITY in l and RTR in l]
    return out


def radius_stop(name):
    sh("docker", "stop", "-t", "5", RADIUS[name][1])
    log(f"  stopped {name}")


def radius_start(name, wait_s=60) -> bool:
    t0 = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 1))
    sh("docker", "start", RADIUS[name][1])
    end = time.monotonic() + wait_s
    while time.monotonic() < end:
        r = sh("docker", "logs", "--since", t0, RADIUS[name][1])
        if "Ready to process requests" in r.stdout + r.stderr:
            log(f"  started {name} (ready)")
            return True
        time.sleep(2)
    log(f"  started {name}, NOT ready within {wait_s} s")
    return False


def running(container) -> bool:
    return sh("docker", "inspect", "-f", "{{.State.Running}}", container).stdout.strip() == "true"


def utc(t=None) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t or time.time()))


def startup_hash(name):
    body = "\n".join(l for l in bootstrap.cli(name, "show startup-config").splitlines()
                     if not l.startswith(("! Command:", "! Startup-config last modified")))
    return hashlib.sha256(body.encode()).hexdigest()[:16]


# --- waiting and watching -------------------------------------------------------------------------

def wait_authorised(h, run, label, wait_s=AUTH_WAIT_S) -> dict:
    """Until the supplicant is AUTHENTICATED and all VLANs pass, or the wait ends."""
    t0 = time.monotonic()
    while True:
        s = supplicant_state()
        ok, n = traffic(h) if s["pae"] == "AUTHENTICATED" else (0, len(h.vlans))
        if (s["pae"] == "AUTHENTICATED" and ok == n) or time.monotonic() - t0 >= wait_s:
            view, text = port_view(run)
            took = round(time.monotonic() - t0, 1)
            log(f"  {label}: supplicant {s['pae']}/{s['port']}, router {view}, traffic {ok}/{n} after {took} s")
            return {"supplicant": s, "router": view, "traffic": ok, "of": n, "after_s": took, "router_text": text}
        time.sleep(POLL_S)


def wait_blocked(h, run, label, wait_s=BLOCK_WAIT_S) -> dict:
    t0 = time.monotonic()
    while True:
        ok, n = traffic(h)
        if ok == 0 or time.monotonic() - t0 >= wait_s:
            s = supplicant_state()
            view, text = port_view(run)
            took = round(time.monotonic() - t0, 1)
            log(f"  {label}: supplicant {s['pae']}, router {view}, traffic {ok}/{n} after {took} s")
            return {"supplicant": s, "router": view, "traffic": ok, "of": n, "after_s": took, "router_text": text}
        time.sleep(POLL_S)


def watch(h, run, label, seconds) -> list[dict]:
    """Measure: every POLL_S, the supplicant, the router's view and traffic; each change logged."""
    t0, seen, last = time.monotonic(), [], None
    while time.monotonic() - t0 < seconds:
        s = supplicant_state()
        ok, n = traffic(h)
        view, _ = port_view(run)
        now = (s["pae"], s["port"], view, ok)
        if now != last:
            t = round(time.monotonic() - t0, 1)
            seen.append({"t_s": t, "supplicant": s["pae"], "port": s["port"], "router": view, "traffic": f"{ok}/{n}"})
            log(f"    t+{t:>6} s  supplicant {s['pae']}/{s['port']}  router {view}  traffic {ok}/{n}")
            last = now
        time.sleep(POLL_S)
    return seen


# --- the run --------------------------------------------------------------------------------------

def main():
    args = sys.argv[1:]
    member = "tls"
    if args[:1] == ["--member"] and len(args) == 2 and args[1] in ("tls", "plain"):
        member = args[1]
    elif args:
        sys.exit("usage: dot1x_check.py [--member tls|plain]")
    out = Path(f"/mnt/c/Users/tonyt/Downloads/dot1x-check-br{N}-{member}")
    record.update(router=RTR, host=HOST, member=member, reauth_period_s=REAUTH_S, started=utc())

    x = next((r for r in routers() if r.name == RTR), None)
    acct = read_accounts()[EXECUTOR]

    def run(cmds, fmt="json"):
        return eapi.run(x.ip, acct, cmds, x.status, fmt)

    def pending():
        s = run(["show configuration sessions detail"])[0]
        return bool(s.get("commitTimerSessionName")) or any(
            "pending" in str(v.get("state", "")).lower() for v in (s.get("sessions") or {}).values())

    h = host_intent.hosts([HOST])[0]
    sup = supplicants.Supplicant(HOST)
    ca = vault.ca_pem("pki_8021x")

    log(f"### before: R6 on {RTR} {PORT} (members {member}), host {HOST}")
    if x is None or x.status != "Active":
        sys.exit(f"refused: {RTR} is not Active in Nautobot")
    if pending():
        sys.exit(f"refused: {RTR} has a config session pending")
    if supplicants.check(sup, ca)["status"] != GREEN:
        sys.exit(f"refused: {HOST}'s supplicant is not green (executor supplicants --check {HOST})")
    if dhcp_hosts.check(h)["status"] != GREEN:
        sys.exit(f"refused: {HOST}'s data plane is not green (executor hosts --check {HOST})")
    for name, (_, c) in RADIUS.items():
        if not running(c):
            sys.exit(f"refused: {name} is not running")
    ok, n = traffic(h)
    if ok != n:
        sys.exit(f"refused: only {ok} of {n} VLANs reach their gateway before any change")
    before = (bootstrap.running_hash(RTR), startup_hash(RTR))
    record["hashes_before"] = before
    log(f"  all green; {n} VLANs pass; config hashes {before}")

    session = f"dot1x-{member}-{time.strftime('%H%M%S')}"
    committed = False
    try:
        timer = time.strftime("%H:%M:%S", time.gmtime(TIMER_S))
        log(f"### {RTR}: session {session}, EOS timer {timer}")
        run([f"configure session {session}", *r6_lines(member), "end"])
        diff = run([f"show session-config named {session} diffs"], "text")[0]["output"].rstrip()
        log(diff)
        record["diff"] = diff
        run([f"configure session {session} commit timer {timer}"])
        committed = True
        t_commit = time.time()
        log(f"  committed with timer; EOS removes it by itself after {TIMER_S} s")

        # 1 authorised ---------------------------------------------------------------------
        log("### case 1: authorised")
        wpa("logoff")
        time.sleep(1)
        since = utc(time.time() - 1)
        wpa("logon")
        a = wait_authorised(h, run, "authorised")
        record["case1"] = a
        logins = radius_logins(since)
        record["case1"]["logins"] = logins
        check("1 supplicant AUTHENTICATED", a["supplicant"]["pae"] == "AUTHENTICATED", str(a["supplicant"]))
        check("1 a server logged Login OK for the host from client br3-rtr-01 (RadSec)",
              any(logins.values()), "; ".join(f"{k}: {len(v)}" for k, v in logins.items()))
        check("1 every VLAN reaches its gateway", a["traffic"] == a["of"], f"{a['traffic']}/{a['of']}")
        check("1 the router shows the port authorised", a["router"] == "authorized", a["router"])
        log(a["router_text"])
        if a["supplicant"]["pae"] != "AUTHENTICATED":
            raise RuntimeError(f"not authenticated with members `{member}`: the other form is the next run "
                               f"(--member {'plain' if member == 'tls' else 'tls'}); no further case is meaningful")

        # 2 unauthorised -------------------------------------------------------------------
        log("### case 2a: the supplicant logs off (EAPOL-Logoff); the port must block")
        wpa("logoff")
        b = wait_blocked(h, run, "logged off")
        record["case2a"] = b
        check("2a every VLAN blocked after EAPOL-Logoff (cEOS enforces 802.1X)", b["traffic"] == 0,
              f"{b['traffic']}/{b['of']} still pass, router {b['router']}" if b["traffic"]
              else f"blocked after {b['after_s']} s, router {b['router']}")
        log(b["router_text"])
        wpa("logon")
        back = wait_authorised(h, run, "logged on again")
        if back["supplicant"]["pae"] != "AUTHENTICATED" or back["traffic"] != back["of"]:
            raise RuntimeError("not authorised again after the logoff case")

        log(f"### case 2b: the sidecar stops (no logoff): blocked by re-authentication within {GONE_WAIT_S} s")
        sh("docker", "stop", "-t", "5", SIDECAR)
        b = wait_blocked(h, run, "sidecar stopped", wait_s=GONE_WAIT_S)
        record["case2b"] = b
        check(f"2b every VLAN blocked once the router re-authenticates a host that is gone", b["traffic"] == 0,
              f"{b['traffic']}/{b['of']} still pass after {b['after_s']} s, router {b['router']}" if b["traffic"]
              else f"blocked after {b['after_s']} s (reauth period {REAUTH_S} s), router {b['router']}")
        log(b["router_text"])

        # 3 back --------------------------------------------------------------------------
        log("### case 3: the supplicant starts again")
        sh("docker", "start", SIDECAR)
        c = wait_authorised(h, run, "sidecar started", wait_s=AUTH_WAIT_S + 30)
        record["case3"] = c
        check("3 authorised again and every VLAN passes",
              c["supplicant"]["pae"] == "AUTHENTICATED" and c["traffic"] == c["of"],
              f"{c['supplicant']['pae']}, {c['traffic']}/{c['of']} after {c['after_s']} s")

        # 4 each server alone -------------------------------------------------------------
        for alone, down in (("radius-01", "radius-02"), ("radius-02", "radius-01")):
            log(f"### case 4: {down} down, {alone} alone")
            radius_stop(down)
            wpa("logoff")
            time.sleep(2)
            since = utc(time.time() - 1)
            wpa("logon")
            d = wait_authorised(h, run, f"{alone} alone")
            logins = radius_logins(since)
            record[f"case4_{alone}"] = {**d, "logins": logins}
            check(f"4 {alone} alone authenticates the host",
                  d["supplicant"]["pae"] == "AUTHENTICATED" and d["traffic"] == d["of"] and bool(logins[alone]),
                  f"{d['supplicant']['pae']}, {d['traffic']}/{d['of']}, Login OK on {alone}: {len(logins[alone])}"
                  f", on {down}: {len(logins[down])}")
            radius_start(down)

        # 5 both down, measured -----------------------------------------------------------
        log("### case 5: both servers down (measured for R8, not pass/fail)")
        w = wait_authorised(h, run, "authorised before the outage")
        for name in RADIUS:
            radius_stop(name)
        t_out = time.monotonic()
        log(f"  5a the authorised host, {OUTAGE_EXISTING_S} s (re-authentication every {REAUTH_S} s):")
        record["measured"]["5a_existing_session"] = watch(h, run, "5a", OUTAGE_EXISTING_S)
        log(f"  5b a new authentication (logoff, logon), {OUTAGE_NEW_S} s:")
        wpa("logoff")
        time.sleep(2)
        wpa("logon")
        record["measured"]["5b_new_authentication"] = watch(h, run, "5b", OUTAGE_NEW_S)
        log(f"  5c both servers start; recovery watched for up to {RECOVER_S} s:")
        t_back = time.monotonic()
        for name in RADIUS:
            radius_start(name)
        seen, t0 = [], time.monotonic()
        while time.monotonic() - t0 < RECOVER_S:
            seen += watch(h, run, "5c", 15)
            if supplicant_state()["pae"] == "AUTHENTICATED" and traffic(h)[0] == len(h.vlans):
                break
        record["measured"]["5c_recovery"] = seen
        record["measured"]["outage_s"] = round(t_back - t_out, 1)
        record["measured"]["recovered_after_servers_s"] = round(time.monotonic() - t_back, 1)
        log(f"  recovered {record['measured']['recovered_after_servers_s']} s after the servers started"
            f" (outage {record['measured']['outage_s']} s)")
        record["case5_before"] = {k: w[k] for k in ("supplicant", "traffic", "of")}
        record["elapsed_since_commit_s"] = round(time.time() - t_commit)
    except Exception as err:
        check("test ran to the end", False, f"{type(err).__name__}: {err}")
    finally:
        log("### clean-up: the servers and the sidecar run, the session is removed")
        for name, (_, c) in RADIUS.items():
            if not running(c):
                radius_start(name)
        if not running(SIDECAR):
            sh("docker", "start", SIDECAR)
        try:
            run([f"configure session {session} abort"])
            log(f"  aborted {session}" + ("" if committed else " (never committed)"))
        except Exception as err:
            log(f"  abort failed ({err}); waiting for EOS's timer instead")
            t0 = time.monotonic()
            while pending() and time.monotonic() - t0 < TIMER_S + 30:
                time.sleep(5)
        log("### after")
        time.sleep(5)
        ok, n = traffic(h)
        check(f"every VLAN passes again with 802.1X removed", ok == n, f"{ok}/{n}")
        after = (bootstrap.running_hash(RTR), startup_hash(RTR))
        record["hashes_after"] = after
        check(f"{RTR} running and startup config as before", after == before, f"{before} -> {after}")
        check(f"no config session left pending on {RTR}", not pending())
        for name, (_, c) in RADIUS.items():
            check(f"{name} running", running(c))
        t0 = time.monotonic()
        while time.monotonic() - t0 < 30 and supplicants.check(sup, ca)["status"] != GREEN:
            time.sleep(3)
        check(f"executor supplicants --check {HOST} green", supplicants.check(sup, ca)["status"] == GREEN)
        dp = dhcp_hosts.check(h)
        check(f"executor hosts --check {HOST} green", dp["status"] == GREEN,
              "; ".join(f"{c['check']}: {c['detail']}" for c in dp["checks"] if c["status"] != GREEN)[:300])

    passed = all(c["ok"] for c in record["checks"])
    record["result"] = "pass" if passed else "fail"
    out.with_suffix(".txt").write_text("\n".join(lines) + "\n")
    out.with_suffix(".json").write_text(json.dumps(record, indent=2) + "\n")
    print(f"\n802.1X on {RTR} (members {member}): {record['result'].upper()}. Wrote {out}.txt and .json")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
