"""Commit, confirm and roll back (design doc §4.7 steps 6 and 9). The executor acts; the
orchestrator decides. Nothing here chooses between confirm and rollback.

  commit_timed  step 6: commit the session that was loaded and approved (candidate.py,
                keep=True) with a commit-confirm timer. Logs in with the account for the
                AAA that is live BEFORE the commit (§4.8): breakglass on a Staged router.
  confirm       step 9, all checks passed: confirm by the recorded session name and save
                the startup config. Logs in for the AAA live WHILE the commit is pending:
                svc-executor (proven on br1: breakglass is refused once the AAA block commits).
  rollback      step 9, any check failed: abort the pending session (EOS restores the
                previous config) and save. Then logs in for the AAA live after a rollback
                (breakglass on a Staged router) to prove the router is back.

NAPALM rules followed (design doc §4.11, proven on br1 by tests/ceos/commit_confirm_check.py):
  - never close() a driver while its commit is pending: close() aborts the session.
    The session name is cleared on the driver before closing.
  - the confirm deadline is kept on the executor's own clock. NAPALM's "seconds left"
    is wrong on EOS 4.32 and later.
  - rollback() is called only while OUR commit is pending. With nothing pending,
    NAPALM's rollback() would run "configure replace flash:rollback-0", a new change.
  - the startup config is saved only at the confirm (or the rollback), so a router that
    reboots mid-change comes back on its previous config.
"""

import time

from nornir.core.task import Result, Task

from executor import eapi
from executor.accounts import Account, Phase, account_for
from executor.candidate import open_driver
from executor.precheck import GREEN, GREY, RED, check, overall

CONFIRM_MARGIN = 15  # seconds; no confirm is started this close to the deadline (kept after br1's
                     # measured runs: confirm 0.2 s, eAPI back 2.0 s after the commit; §4.7)
POLL_S = 2.0         # seconds between attempts while eAPI restarts

# EOS restarts its eAPI server when the SSL profile changes, and the first push moves eAPI
# onto LAB-MGMT (and a rollback moves it back). For a few seconds after the commit or the
# rollback, connections are refused (seen on br1, 2026-12-04, rehearsal R20261204T161817Z).
# So reads right after either one retry while the router is unreachable, for a bounded time.


def until_reachable(fn, wait_s: float):
    """Call fn() until it does not raise EapiUnreachable, or wait_s seconds pass.
    Returns (result, seconds waited). Other errors, such as a refused login, pass through."""
    t0 = time.monotonic()
    while True:
        try:
            return fn(), round(time.monotonic() - t0, 1)
        except eapi.EapiUnreachable:
            if time.monotonic() - t0 >= wait_s:
                raise
            time.sleep(POLL_S)


def wait_ready(task: Task, accounts: dict[str, Account], phase: Phase, wait_s: float,
               lab_tls: bool = False) -> Result:
    """Wait until eAPI answers and accepts the account for this phase.

    lab_tls=True also requires the TLS session to verify against the lab root, for this
    router's management IP: eAPI is then serving the lab certificate on LAB-MGMT, so its
    restart after the commit is finished. That is design doc §4.13 step 8, which closes
    DV-8 for the router. A TLS failure counts as "not ready yet" and is retried."""
    status, ip = task.host.data["status"], task.host.hostname
    account = accounts[account_for(status, phase)]
    ev = {"device": task.host.name, "account": account.username, "step": "wait for eAPI",
          "phase": phase.value, "lab_tls": lab_tls, "checks": []}
    verify = str(eapi.LAB_ROOT_CA) if lab_tls else None
    try:
        _, waited = until_reachable(lambda: eapi.run(ip, account, ["show version"], status, verify=verify), wait_s)
        ev["checks"].append(check("ready", GREEN, f"eAPI answers {account.username} after {waited} s"
                                  + (f"; TLS verified against the lab root for {ip}" if lab_tls else "")))
    except eapi.EapiUnreachable as err:
        ev["checks"].append(check("ready", GREY, f"no answer within {wait_s:.0f} s: {err}"))
    except eapi.EapiAuthError as err:
        ev["checks"].append(check("ready", RED, f"{err}: the live AAA is not the one this phase expects"))
    except eapi.EapiError as err:
        ev["checks"].append(check("ready", RED, str(err)))
    return finish(task, ev)


def utc(epoch: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def evidence(task: Task, account: Account, step: str, session: str) -> dict:
    return {"device": task.host.name, "ip": task.host.hostname, "nautobot_status": task.host.data["status"],
            "account": account.username, "step": step, "session": session, "source": "napalm-eos",
            "started_at": utc(time.time()), "checks": [], "timings": {}}


def finish(task: Task, ev: dict) -> Result:
    ev["status"] = overall(ev["checks"])
    return Result(host=task.host, result=ev, failed=ev["status"] != GREEN)


def session_state(ip: str, account: Account, status: str, session: str) -> tuple[str, bool]:
    """(state of the named session, whether its commit timer is running), from the router."""
    s = eapi.run(ip, account, ["show configuration sessions detail"], status)[0]
    state = str((s.get("sessions") or {}).get(session, {}).get("state", "absent"))
    timer = s.get("commitTimerSessionName") == session or "pendingcommittimer" in state.lower()
    return state, timer


def commit_timed(task: Task, accounts: dict[str, Account], session: str, revert_in: int) -> Result:
    """Step 6. Commit the open session with a timer of revert_in seconds."""
    status, ip = task.host.data["status"], task.host.hostname
    account = accounts[account_for(status, Phase.BEFORE_COMMIT)]
    ev = evidence(task, account, "commit", session)
    ev["timer_s"] = revert_in
    driver = None
    try:
        state, timer = session_state(ip, account, status, session)
        if "pending" not in state.lower() or timer:
            ev["checks"].append(check("session", RED, f"{session} is {state}, not an open session; nothing committed"))
            return finish(task, ev)
        t = time.monotonic()
        driver = open_driver(ip, account, status)
        driver.config_session = session
        driver.commit_config(revert_in=revert_in)   # copies startup to flash:rollback-0, then commits with a timer
        now = time.time()
        ev["deadline_monotonic"] = t + revert_in  # the executor's own clock, for this process
        ev["deadline_utc"] = utc(now + revert_in)
        ev["timings"]["commit with timer (s)"] = round(time.monotonic() - t, 2)
        ev["checks"].append(check("committed", GREEN, f"{session} committed; EOS rolls it back at "
                                  f"{ev['deadline_utc']} unless confirmed"))
    except eapi.EapiUnreachable as err:
        ev["checks"].append(check("reachable", GREY, str(err)))
    except Exception as err:   # NAPALM refused: another commit pending, or EOS refused the commit
        ev["checks"].append(check("committed", RED, f"{type(err).__name__}: {err}"))
    finally:
        if driver is not None:
            driver.config_session = None   # never let close() abort a pending commit
            driver.close()
    return finish(task, ev)


def confirm(task: Task, accounts: dict[str, Account], session: str, deadline_monotonic: float) -> Result:
    """Step 9, the orchestrator decided to keep the change. Confirm by session name."""
    status, ip = task.host.data["status"], task.host.hostname
    account = accounts[account_for(status, Phase.PENDING)]
    ev = evidence(task, account, "confirm", session)
    left = deadline_monotonic - time.monotonic()
    if left < CONFIRM_MARGIN:
        ev["checks"].append(check("in time", RED, f"{left:.0f} s left on the timer (needs {CONFIRM_MARGIN}); "
                                  "not confirming, EOS rolls the change back"))
        return finish(task, ev)
    driver = None
    try:
        t = time.monotonic()
        driver = open_driver(ip, account, status)
        driver.config_session = session
        driver.confirm_commit()   # "configure session <name> commit", then "write memory"
        ev["timings"]["confirm (s)"] = round(time.monotonic() - t, 2)
        state, timer = session_state(ip, account, status, session)
        ev["checks"].append(check("confirmed", RED if timer else GREEN,
                                  f"{session}: {state}, " + ("timer still running" if timer else "startup config saved")))
    except eapi.EapiUnreachable as err:
        ev["checks"].append(check("reachable", GREY, str(err)))
    except Exception as err:
        ev["checks"].append(check("confirmed", RED, f"{type(err).__name__}: {err}"))
    finally:
        if driver is not None:
            driver.config_session = None
            driver.close()
    return finish(task, ev)


def rollback(task: Task, accounts: dict[str, Account], session: str, wait_s: float = 0) -> Result:
    """Step 9, the orchestrator decided to undo the change. Abort our pending commit.
    wait_s: how long to keep retrying while eAPI restarts (after the commit, and again after
    the rollback). The orchestrator passes enough to cover EOS's own timer as well."""
    status, ip = task.host.data["status"], task.host.hostname
    account = accounts[account_for(status, Phase.PENDING)]
    ev = evidence(task, account, "rollback", session)
    driver = None
    try:
        (state, timer), waited = until_reachable(lambda: session_state(ip, account, status, session), wait_s)
        ev["timings"]["waited for eAPI (s)"] = waited
        if timer:
            t = time.monotonic()
            driver = open_driver(ip, account, status)
            driver.config_session = session
            driver.rollback()   # "configure session <name> abort", then "write memory"
            ev["timings"]["rollback (s)"] = round(time.monotonic() - t, 2)
            ev["checks"].append(check("rolled back", GREEN, f"{session} aborted by the executor"))
        else:
            ev["checks"].append(check("rolled back", GREEN, f"{session} is {state}: no commit pending "
                                      "(EOS's timer already rolled it back); nothing sent"))
    except eapi.EapiAuthError:
        # svc-executor refused: the router is no longer on the pushed AAA, so the commit is
        # already gone (timer expired). The check below proves it with the matching account.
        ev["checks"].append(check("rolled back", GREEN, "svc-executor refused: the pushed AAA is no longer live"))
    except eapi.EapiUnreachable as err:
        ev["checks"].append(check("reachable", GREY, str(err)))
    except Exception as err:
        ev["checks"].append(check("rolled back", RED, f"{type(err).__name__}: {err}"))
    finally:
        if driver is not None:
            driver.config_session = None
            driver.close()

    # Prove it with the account for the AAA that should now be live (§4.8)
    after = accounts[account_for(status, Phase.ROLLED_BACK)]
    ev["account_after"] = after.username
    try:
        (state, timer), waited = until_reachable(lambda: session_state(ip, after, status, session), wait_s)
        ev["timings"]["waited for eAPI after (s)"] = waited
        ev["checks"].append(check("back", RED if timer else GREEN,
                                  f"{after.username} logs in; {session}: {state}"
                                  + (", timer still running" if timer else "")))
    except eapi.EapiAuthError as err:
        ev["checks"].append(check("back", RED, f"{err}: the router is not on the previous AAA"))
    except eapi.EapiError as err:
        ev["checks"].append(check("back", GREY, str(err)))
    return finish(task, ev)
