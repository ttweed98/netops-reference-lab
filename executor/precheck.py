"""Read-only pre-check before any change (design doc §4.7 step 3).

Checks, for one router, with the account its status and the phase call for (§4.8):
  reachable      eAPI answers and the login is accepted
  eos-version    the router runs the pinned EOS release (standards/versions.md). cEOS
                 reports an engineering build, e.g. "4.34.0F-41661064.4340F (engineering
                 build)" (DV-7, docs/04): the release is the part before the first "-";
                 the full string is kept in the evidence.
  no-sessions    no config session is pending and no commit timer is running.
                 NAPALM refuses to start while another session is pending, and a
                 running commit timer means another change is still unconfirmed.

Evidence rules (SIF, *Observability Is Not Monitoring*): every result carries its
source, account, collection time and status. Three states only: green (as
expected), red (a problem found), grey (could not tell). Grey is never green.
"""

from datetime import datetime, timezone

from nornir.core.task import Result, Task

from executor import eapi
from executor.accounts import Account, Phase, account_for

EOS_VERSION = "4.34.0F"
GREEN, RED, GREY = "green", "red", "grey"


def check(name: str, status: str, detail: str) -> dict:
    return {"check": name, "status": status, "detail": detail}


def overall(checks: list[dict]) -> str:
    states = {c["status"] for c in checks}
    return RED if RED in states else GREY if GREY in states else GREEN


def pending_from(sessions: dict) -> tuple[str, str]:
    """Read 'show configuration sessions detail' (JSON). Returns (status, detail).

    Two kinds of leftover block a change:
      - a session left open (its state contains 'pending')
      - a commit timer still running: EOS 4.32 and later name it in
        commitTimerSessionName, while that session's own state reads 'committed'
        (seen on br1, 2026-12-04). Older EOS shows 'pendingCommitTimer' as the state.
    A reply with neither field can't be read: grey, never green.
    """
    if "sessions" not in sessions and "commitTimerSessionName" not in sessions:
        return GREY, f"unrecognised reply, keys: {sorted(sessions)}"
    found = []
    timer = sessions.get("commitTimerSessionName")
    if timer:
        found.append(f"{timer} (commit timer running)")
    for name, info in (sessions.get("sessions") or {}).items():
        state = str(info.get("state", ""))
        if "pending" in state.lower() and name != timer:
            found.append(f"{name} ({state})")
    if found:
        return RED, "pending: " + ", ".join(found)
    return GREEN, "no pending session, no commit timer"


def precheck(task: Task, accounts: dict[str, Account], phase: Phase = Phase.BEFORE_COMMIT) -> Result:
    """Nornir task. Never changes the router. The result is the evidence record."""
    status = task.host.data["status"]
    account = accounts[account_for(status, phase)]
    evidence = {
        "device": task.host.name,
        "ip": task.host.hostname,
        "nautobot_status": status,
        "account": account.username,
        "source": "eapi",
        "collected_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "checks": [],
    }
    checks = evidence["checks"]
    try:
        version, sessions = eapi.run(task.host.hostname, account,
                                     ["show version", "show configuration sessions detail"], status)
    except eapi.EapiAuthError as err:
        checks.append(check("reachable", RED, f"answers, but {err} (account does not match the live AAA?)"))
    except eapi.EapiError as err:  # unreachable, or eAPI refused the commands: state unknown
        checks.append(check("reachable", GREY, str(err)))
    else:
        checks.append(check("reachable", GREEN, f"{version.get('modelName', '?')}, uptime {version.get('uptime', '?')} s"))
        running = version.get("version", "?")
        release = running.split("-")[0].split()[0] if running.strip() else "?"
        checks.append(check("eos-version", GREEN if release == EOS_VERSION else RED,
                            f"release {release}, reported {running!r} (pinned {EOS_VERSION})"))
        checks.append(check("no-sessions", *pending_from(sessions)))
        evidence["raw_sessions"] = sessions  # kept for the record; holds names and states only
    if len(checks) == 1:  # not reachable: the other checks could not run
        checks += [check("eos-version", GREY, "not collected"), check("no-sessions", GREY, "not collected")]
    evidence["status"] = overall(checks)
    return Result(host=task.host, result=evidence, failed=evidence["status"] != GREEN)
