"""Prove NAPALM commit confirm on one router (design doc §4.7 steps 6 and 9, §4.11, §4.14).

Uses NAPALM 5.2.0 and pyeapi 1.0.4 (the Nautobot image's versions) the way the
executor will on a Staged router: the local account from Vault, eAPI over HTTPS
without certificate checks (DV-8). Each test merges one harmless line, an alias
(a CLI shortcut that changes nothing on the network), so a test that goes wrong
leaves nothing that matters.

  T1  commit with a timer, then confirm on the SAME connection
  T2  commit with a timer, release the connection, open a NEW one, confirm by the
      recorded session name (what the executor does after eAPI moves to LAB-MGMT).
      NAPALM's close() aborts a pending session, so the old driver's session name is
      cleared before it is closed (found 2026-12-04: a plain close() rolled T2 back).
  T3  commit with a timer and do NOT confirm: EOS must roll back by itself
  T4  commit with a timer, then NAPALM rollback() (the orchestrator's "roll back")
  Each step's duration is recorded: design doc §4.7 sets timeouts from measured runs.

WHAT IT CHANGES ON THE ROUTER, AND HOW IT UNDOES IT
  - Running config: aliases chkcc1 to chkcc4, briefly. All removed at the end.
  - Startup config: NAPALM saves it ("write memory") on every confirm and on
    rollback, and copies it to flash:rollback-0 before each timed commit. So the
    script first copies startup-config to flash:chk-startup.cfg, puts it back at
    the end, and deletes the copy (and flash:rollback-0 if this run created it).
  - The running-config and startup-config hashes are taken before and after and
    must match; no config session may be left pending.
Takes about 3 minutes (T3 waits for EOS's timer to expire).

Usage (from the repo's top folder):
    uv run --with hvac==1.0.2 --with napalm==5.2.0 python tests/ceos/commit_confirm_check.py [router]
Writes the full output to /mnt/c/Users/tonyt/Downloads/<router>-commit-confirm.txt
"""

import hashlib
import importlib.util
import sys
import time
from pathlib import Path

import urllib3
from napalm import get_network_driver

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("bootstrap", ROOT / "topology" / "bootstrap.py")
bootstrap = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bootstrap)

DEVICE = sys.argv[1] if len(sys.argv) > 1 else "br1-rtr-01"
OUT = Path(f"/mnt/c/Users/tonyt/Downloads/{DEVICE}-commit-confirm.txt")
TIMER = 120          # seconds; T1, T2 and T4 confirm or roll back well inside it
EXPIRY_TIMER = 60    # seconds; T3 lets it run out
BACKUP = "flash:chk-startup.cfg"
ALIASES = ["chkcc1", "chkcc2", "chkcc3", "chkcc4"]
CLEAN = "router back as it was (running and startup config, no pending sessions)"
lines, verdicts, timings = [], {}, {}


def log(text=""):
    lines.append(str(text))


def section(title):
    log("=" * 70)
    log(f"### {title}")
    log("=" * 70)


def startup_hash():
    body = "\n".join(l for l in bootstrap.cli(DEVICE, "show startup-config").splitlines()
                     if not l.startswith("! Command:") and not l.startswith("! Startup-config last modified"))
    return hashlib.sha256(body.encode()).hexdigest()[:16]


def alias_present(name):
    return f"alias {name} " in bootstrap.cli(DEVICE, "show running-config")


def pending_sessions():
    """Names of config sessions EOS lists as pending (including pending commit timers)."""
    out = bootstrap.cli(DEVICE, "show configuration sessions")
    return [p[0] for p in (l.split() for l in out.splitlines())
            if len(p) >= 2 and p[1].lower().startswith("pending")]


def driver(ip, user, password):
    d = get_network_driver("eos")(ip, user, password, timeout=60, optional_args={"transport": "https"})
    t = time.monotonic()
    d.open()
    timings.setdefault("open connection (s)", []).append(round(time.monotonic() - t, 2))
    return d


def timed(label, fn, *args, **kwargs):
    t = time.monotonic()
    result = fn(*args, **kwargs)
    timings.setdefault(label, []).append(round(time.monotonic() - t, 2))
    return result


def stage(d, name):
    """Load one alias as a merge candidate and return NAPALM's diff."""
    timed("load merge candidate (s)", d.load_merge_candidate, config=f"alias {name} show version")
    diff = timed("compare config (s)", d.compare_config)
    log(f"session {d.config_session} diff:\n{diff}")
    return diff


def main():
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)  # Staged router, DV-8
    ip = bootstrap.ceos_nodes()[DEVICE]
    user, password = bootstrap.vault_local_account()

    section(f"device {DEVICE} ({ip})")
    run_before, start_before = bootstrap.running_hash(DEVICE), startup_hash()
    rb0_existed = "rollback-0" in bootstrap.cli(DEVICE, "dir flash:")
    log(f"running-config hash BEFORE: {run_before}")
    log(f"startup-config hash BEFORE: {start_before}")
    log(f"flash:rollback-0 existed before: {rb0_existed}")
    log(bootstrap.cli(DEVICE, f"copy startup-config {BACKUP}"))

    try:
        section("T1. commit timer, confirm on the same connection")
        d = driver(ip, user, password)
        diff = stage(d, "chkcc1")
        timed("commit with timer (s)", d.commit_config, revert_in=TIMER)
        pending = d.has_pending_commit()
        log(f"pending after commit: {pending} {d._get_pending_commits()}")
        timed("confirm (s)", d.confirm_commit)
        verdicts["T1 diff shows only the test line"] = diff.strip() == "+alias chkcc1 show version"
        verdicts["T1 timer commit, confirm on the same connection"] = (
            pending and not d.has_pending_commit() and alias_present("chkcc1"))
        d.close()

        section("T2. commit timer, NEW connection confirms by session name")
        d = driver(ip, user, password)
        stage(d, "chkcc2")
        timed("commit with timer (s)", d.commit_config, revert_in=TIMER)
        name = d.config_session
        log(f"recorded session name: {name}")
        # NAPALM's EOS close() runs discard_config(), i.e. "configure session <name> abort",
        # which would roll the pending commit back. Release the connection WITHOUT that:
        # clear the driver's session name first (what the executor must do too).
        d.config_session = None
        d.close()
        d2 = driver(ip, user, password)
        seen = d2._get_pending_commits()
        log(f"new connection sees pending: {seen}")
        d2.config_session = name
        timed("confirm (s)", d2.confirm_commit)
        verdicts["T2 new connection confirms by recorded session name"] = (
            name in seen and not d2.has_pending_commit() and alias_present("chkcc2"))
        d2.close()

        section(f"T3. commit timer {EXPIRY_TIMER}s, NOT confirmed: EOS must roll back")
        d = driver(ip, user, password)
        stage(d, "chkcc3")
        timed("commit with timer (s)", d.commit_config, revert_in=EXPIRY_TIMER)
        applied = alias_present("chkcc3")
        log(f"applied while the timer runs: {applied}")
        t = time.monotonic()
        while d.has_pending_commit() and time.monotonic() - t < EXPIRY_TIMER + 90:
            time.sleep(5)
        waited = round(time.monotonic() - t, 1)
        timings["timer expiry to rollback seen (s)"] = [waited]
        gone = not alias_present("chkcc3")
        log(f"pending cleared after {waited}s; alias gone: {gone}")
        verdicts["T3 unconfirmed commit rolled back by EOS"] = applied and gone and not d.has_pending_commit()
        d.config_session = None  # the session ended with the timer; close() must not try to abort it
        d.close()

        section("T4. commit timer, then NAPALM rollback()")
        d = driver(ip, user, password)
        stage(d, "chkcc4")
        timed("commit with timer (s)", d.commit_config, revert_in=TIMER)
        applied = alias_present("chkcc4")
        timed("rollback (s)", d.rollback)
        verdicts["T4 rollback() removes a pending commit"] = (
            applied and not alias_present("chkcc4") and not d.has_pending_commit())
        d.close()
    except Exception as err:
        log(f"STOPPED: {type(err).__name__}: {err}")
    finally:
        section("cleanup")
        for name in pending_sessions():
            log(f"abort leftover session {name}: " + bootstrap.cli(DEVICE, f"configure session {name}\nabort"))
        cmds = "\n".join(f"no alias {a}" for a in ALIASES)
        log(bootstrap.cli(DEVICE, f"configure session chk-cc-clean\n{cmds}\ncommit"))
        log(bootstrap.cli(DEVICE, f"copy {BACKUP} startup-config"))
        log(bootstrap.cli(DEVICE, f"delete {BACKUP}"))
        if not rb0_existed:
            log(bootstrap.cli(DEVICE, "delete flash:rollback-0"))
        run_after, start_after = bootstrap.running_hash(DEVICE), startup_hash()
        left = pending_sessions()
        log(f"running-config hash AFTER: {run_after}")
        log(f"startup-config hash AFTER: {start_after}")
        log(f"pending sessions left: {left or 'none'}")
        verdicts[CLEAN] = run_after == run_before and start_after == start_before and not left

    section("timings (seconds, for the executor's timeouts)")
    for k, v in timings.items():
        log(f"{k:<40} {v}")
    OUT.write_text("\n".join(lines) + "\n")
    print(f"Wrote {OUT} ({len(lines)} lines)")
    for k, v in verdicts.items():
        print(f"  {'yes ' if v else 'NO  '} {k}")
    return 0 if verdicts.get(CLEAN) else 1


if __name__ == "__main__":
    sys.exit(main())
