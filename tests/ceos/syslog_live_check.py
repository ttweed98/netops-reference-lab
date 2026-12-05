"""The last two syslog tests from docs/05 §7, live from a router (default br1-rtr-01).

  events    test 5: a real SSH login, a failed login and a config change on the router
            must each reach BOTH receivers. The router's own log is the reference:
            every line it wrote about these events must be stored at syslog-01 and
            syslog-02 (rsyslog files per source address, docs/05 §6).
              - login: svc-executor over SSH (management VRF, from the NUC), runs
                "show clock", logs out. Logged by "aaa authentication policy on-success
                log" and exec accounting to "logging".
              - failed login: one SSH attempt as a user that does not exist (named
                lab-fail-<time>), so no real account moves toward its lockout
                (3 failures, 15 minutes). Logged by "on-failure log".
              - config change: Loopback0's description in an EOS timed commit, then
                aborted (EOS restores the previous config; startup is never written).
                Logged as config-session messages and command accounting.
  failover  test 4 with the router sending: syslog-01 is stopped (docker stop); a
            message from the router must still reach syslog-02. syslog-01 is started
            again (it gets a new certificate from Vault at start, so Vault must be
            unsealed); the router must reconnect over TLS by itself. The script sends a
            new message every 5 s until one reaches syslog-01, and reports how long the
            router took. It also reports whether the message sent while syslog-01 was
            down arrived there later (EOS queued it) or not (lost on that path).

Before and after: the router's running and startup config hashes must match, and no
config session is left pending. Logs in as svc-executor over eAPI, TLS verified
against the lab root. The SSH host key is accepted without a stored copy: this is a
test login on the lab's management network, not the executor's path.

Usage (from the repo's top folder):
    uv run python tests/ceos/syslog_live_check.py events|failover [router]
Writes /mnt/c/Users/tonyt/Downloads/syslog-live-<test>-<router>.txt and .json
"""

import hashlib
import importlib.util
import json
import re
import subprocess
import sys
import time
from pathlib import Path

import paramiko

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from executor import eapi                                # noqa: E402
from executor.accounts import EXECUTOR, read_accounts    # noqa: E402
from executor.inventory import routers                   # noqa: E402
from orchestrator.receivers import RECEIVERS             # noqa: E402

spec = importlib.util.spec_from_file_location("bootstrap", ROOT / "topology" / "bootstrap.py")
bootstrap = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bootstrap)

TESTS = ("events", "failover")
WAIT_S = 30          # for a message to reach a receiver
RECONNECT_S = 180    # for the router to reach a restarted receiver again
lines: list[str] = []
record: dict = {"checks": []}


def log(text=""):
    lines.append(str(text))
    print(text)


def check(name, ok, detail=""):
    record["checks"].append({"check": name, "ok": bool(ok), "detail": str(detail)})
    log(f"  {'PASS' if ok else 'FAIL'}  {name}{': ' + str(detail) if detail else ''}")
    return ok


def stored(container: str, ip: str, text: str) -> bool:
    """Fixed-string search in the receiver's files for this source (no regex surprises)."""
    r = subprocess.run(["docker", "exec", container, "grep", "-rqF", "--", text, f"/var/log/remote/{ip}/"],
                       capture_output=True, text=True)
    return r.returncode == 0


def wait_for(test, limit, poll=1.0):
    t0 = time.monotonic()
    while time.monotonic() - t0 < limit:
        if test():
            return round(time.monotonic() - t0, 1)
        time.sleep(poll)
    return None


def router_log(name) -> list[str]:
    return [l for l in bootstrap.cli(name, "show logging last 10 minutes").splitlines() if "%" in l]


def message(line: str) -> str:
    """The part every copy shares: from the %FACILITY- tag on, cut short for grep."""
    return line[line.index("%"):][:110]


def startup_hash(name):
    body = "\n".join(l for l in bootstrap.cli(name, "show startup-config").splitlines()
                     if not l.startswith(("! Command:", "! Startup-config last modified")))
    return hashlib.sha256(body.encode()).hexdigest()[:16]


def ssh_login(ip, user, password):
    """One SSH login. Returns (ok, detail)."""
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())   # lab test login, see the module notes
    try:
        c.connect(ip, username=user, password=password, look_for_keys=False, allow_agent=False,
                  timeout=10, banner_timeout=10, auth_timeout=10)
        _, out, _ = c.exec_command("show clock", timeout=10)
        return True, out.read().decode(errors="replace").strip().splitlines()[-1:]
    except paramiko.AuthenticationException:
        return False, "authentication refused"
    except Exception as err:
        return False, f"{type(err).__name__}: {err}"
    finally:
        c.close()


def events(r, run, acct):
    name, ip = r.name, r.ip
    tag = time.strftime("%H%M%S")
    bad_user = f"lab-fail-{tag}"
    session = f"syslog-evt-{tag}"
    before = set(router_log(name))

    log("### 1. login: svc-executor over SSH")
    ok, detail = ssh_login(ip, acct.username, acct.password)
    check("SSH login as svc-executor accepted", ok, detail)

    log(f"### 2. failed login: {bad_user} over SSH (no such user)")
    ok, detail = ssh_login(ip, bad_user, "not-a-password-" + tag)
    check(f"SSH login as {bad_user} refused", not ok, detail)

    log(f"### 3. config change: timed commit {session}, then abort")
    run([f"configure session {session}", "interface Loopback0",
         f"description Router ID (syslog test {tag})", "exit", "end"])
    run([f"configure session {session} commit timer 00:02:00"])
    time.sleep(2)
    run([f"configure session {session} abort"])
    log(f"  committed with a 2-minute timer, then aborted {session}")

    time.sleep(5)
    new = [l for l in router_log(name) if l not in before]
    log(f"### the router wrote {len(new)} new log line(s); the ones about the three events:")
    groups = {
        "login": [l for l in new if acct.username in l and re.search(r"login|logged|LOGIN|AUTH|exec", l)
                  and session not in l and "command-api" not in l],
        "failed login": [l for l in new if bad_user in l],
        "config change": [l for l in new if session in l or "syslog test" in l],
    }
    for g, found in groups.items():
        for l in found:
            log(f"    [{g}] {l.strip()[:220]}")
        check(f"the router logged the {g}", bool(found), f"{len(found)} line(s)" if found else "none")
    record["router_lines"] = {g: [l.strip() for l in found] for g, found in groups.items()}

    log("### at the receivers")
    for g, found in groups.items():
        for rx, container in RECEIVERS.items():
            missing = []
            for l in found:
                m = message(l)
                if wait_for(lambda: stored(container, ip, m), WAIT_S) is None:
                    missing.append(m)
            check(f"{rx} holds every {g} line ({len(found)})", found and not missing,
                  "all present" if found and not missing else ("missing: " + "; ".join(missing))[:300])
    if not any(groups.values()):
        log("  (no matching lines: the new lines were)")
        for l in new[:40]:
            log(f"    {l.strip()[:220]}")


def failover(r, run, acct):
    ip = r.ip
    c1, c2 = RECEIVERS["syslog-01"], RECEIVERS["syslog-02"]

    def send(marker):
        run([f"send log level informational message {marker}"])

    base = f"netops-lab-failover-{time.strftime('%H%M%S')}"
    send(f"{base}-before")
    t = wait_for(lambda: stored(c1, ip, f"{base}-before") and stored(c2, ip, f"{base}-before"), WAIT_S)
    check("before: a message reaches both receivers", t is not None, f"after {t} s" if t is not None else "not both")

    log("### syslog-01 stopped")
    subprocess.run(["docker", "stop", c1], capture_output=True, text=True)
    t_stop = time.monotonic()
    send(f"{base}-down")
    t = wait_for(lambda: stored(c2, ip, f"{base}-down"), WAIT_S)
    check("with syslog-01 stopped, the message still reaches syslog-02", t is not None,
          f"after {t} s" if t is not None else "not received")

    log("### syslog-01 started again (new certificate from Vault)")
    subprocess.run(["docker", "start", c1], capture_output=True, text=True)
    health = None
    for _ in range(60):
        health = subprocess.run(["docker", "inspect", "-f", "{{.State.Health.Status}}", c1],
                                capture_output=True, text=True).stdout.strip()
        if health == "healthy":
            break
        time.sleep(2)
    check("syslog-01 healthy again", health == "healthy", f"health {health}; down {time.monotonic() - t_stop:.0f} s")

    t0, n, got = time.monotonic(), 0, None
    while time.monotonic() - t0 < RECONNECT_S:
        n += 1
        m = f"{base}-after-{n}"
        send(m)
        if wait_for(lambda: stored(c1, ip, m), 5) is not None:
            got = (m, round(time.monotonic() - t0, 1))
            break
    record["reconnect"] = {"message": got[0], "seconds": got[1], "attempts": n} if got else None
    check("the router reaches syslog-01 again by itself", got is not None,
          f"{got[0]} stored {got[1]} s after syslog-01 was healthy ({n} message(s) sent)" if got
          else f"nothing in {RECONNECT_S} s")
    if got:
        check("... and syslog-02 has that message too", stored(c2, ip, got[0]))
    queued = stored(c1, ip, f"{base}-down")
    record["down_message_at_syslog_01_later"] = queued
    log(f"  the message sent while syslog-01 was down {'DID' if queued else 'did NOT'} reach it later "
        f"({'EOS queued it' if queued else 'lost on that path; syslog-02 has it'})")


def main():
    if len(sys.argv) < 2 or sys.argv[1] not in TESTS:
        sys.exit(f"usage: syslog_live_check.py {'|'.join(TESTS)} [router]")
    test = sys.argv[1]
    device = sys.argv[2] if len(sys.argv) > 2 else "br1-rtr-01"
    out = Path(f"/mnt/c/Users/tonyt/Downloads/syslog-live-{test}-{device}")
    record.update(test=test, router=device, started=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    r = {x.name: x for x in routers()}.get(device)
    if r is None or r.status != "Active":
        sys.exit(f"refused: {device} is not an Active router in Nautobot")
    acct = read_accounts()[EXECUTOR]

    def run(cmds, fmt="json"):
        return eapi.run(r.ip, acct, cmds, r.status, fmt)

    for rx, c in RECEIVERS.items():
        h = subprocess.run(["docker", "inspect", "-f", "{{.State.Health.Status}}", c],
                           capture_output=True, text=True).stdout.strip()
        if h != "healthy":
            sys.exit(f"refused: {rx} is {h or 'not running'}")
    hashes_before = (bootstrap.running_hash(device), startup_hash(device))
    log(f"### {test} on {device} ({r.ip}); config hashes {hashes_before}")
    try:
        (events if test == "events" else failover)(r, run, acct)
    except Exception as err:
        check("test ran to the end", False, f"{type(err).__name__}: {err}")
    finally:
        if test == "failover":
            subprocess.run(["docker", "start", RECEIVERS["syslog-01"]], capture_output=True, text=True)
        log("### after")
        sessions = run(["show configuration sessions detail"])[0]
        pending = bool(sessions.get("commitTimerSessionName")) or any(
            "pending" in str(v.get("state", "")).lower() for v in (sessions.get("sessions") or {}).values())
        check("no config session left pending", not pending)
        hashes_after = (bootstrap.running_hash(device), startup_hash(device))
        check("running and startup config as before", hashes_after == hashes_before, f"{hashes_after}")
    ok = all(c["ok"] for c in record["checks"])
    record["result"] = "pass" if ok else "fail"
    out.with_suffix(".txt").write_text("\n".join(lines) + "\n")
    out.with_suffix(".json").write_text(json.dumps(record, indent=2) + "\n")
    print(f"\n{test} on {device}: {record['result'].upper()}. Wrote {out}.txt and .json")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
