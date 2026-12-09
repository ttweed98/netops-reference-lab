"""Load the intended config into an EOS config session and return the diff (design doc §4.7 step 4).

A full replace (design doc §4.14: Phase 4 pushes full replaces only). NAPALM's
load_replace_candidate opens "configure session <name>", runs "rollback
clean-config" (empty the session), then loads every line. Nothing is committed.

Before the diff is trusted, the task reads back EOS's own version of what was
loaded ("show session-config named <name>") and compares it line by line with
the intended config, secrets masked (EOS stores keys as type 7). NAPALM sends
the lines without their indentation and EOS works out each line's mode; any
difference here means the loaded candidate is not the intended config, so the
result is red (the same comparison as tests/ceos/candidate_check.py).

Two modes:
  dry run (keep=False)  load, read back, diff, abort the session. The running
                        config never changes.
  keep (keep=True)      load, read back, diff, and leave the session open under its
                        recorded name, for the orchestrator's approval (§4.7 step 5)
                        and the commit (step 6). The open session also blocks any
                        other change. The driver's session name is cleared before it
                        is closed, because NAPALM's close() aborts the session.

Plan mode (plan={"text", "feature"}, docs/07 M12, J4-J5): a single-feature push. The plan's
text is MERGED (NAPALM load_merge_candidate: the same named session, no "rollback
clean-config"), and the read-back check becomes two: scope (every other feature, and every
line in no feature, the same in the session as in the running config) and result (the plan's
feature in the session equals the intended config's). Either failing is red and the session
is aborted, so nothing outside the feature can be committed and a stale plan can't be.

Secrets: the config passed in holds real secrets (Golden Config postprocessing).
It is never written anywhere; the diff kept in the evidence is redacted.
"""

import difflib
import re
import ssl
import time

from napalm import get_network_driver
from nornir.core.task import Result, Task

from executor import eapi
from executor.accounts import Account, Phase, account_for
from executor.precheck import GREEN, GREY, RED, check, overall

# Lines that carry a secret: BGP and TACACS+ keys, the NTP key (type 0 when sent, type 7
# when EOS shows them) and the local account's SHA-512 hash.
SECRET = re.compile(r"((?:tacacs-server key|authentication-key \d+ \w+|password) [07] |secret sha512 )\S+")
NAPALM_TIMEOUT = 60  # seconds; provisional until measured runs set it (design doc §4.7)


# For comparing intended (type 0, as sent) with EOS's version (type 7, as stored): mask the
# type and the value together, as tests/ceos/candidate_check.py does.
SECRET_VALUE = re.compile(r"((?:tacacs-server key|authentication-key \d+ \w+|password)) [07] \S+|(secret sha512) \S+")


def redact(text: str) -> str:
    """Hide secret values, keep the key type (evidence and output)."""
    return SECRET.sub(r"\1<redacted>", text)


def mask(line: str) -> str:
    """Hide the key type and value (comparison only)."""
    return SECRET_VALUE.sub(lambda m: f"{m.group(1) or m.group(2)} <secret>", line)


def config_body(text: str) -> list[str]:
    """Config lines from the '! device:' header to 'end', without blank lines (as candidate_check.py)."""
    lines, keep = [], False
    for line in text.splitlines():
        if line.startswith("! device:"):
            keep = True
            continue
        if keep:
            if line.strip():
                lines.append(line)
            if line == "end":
                break
    return lines


def drift(intended: str, session_config: str) -> list[str]:
    """Differences between the intended config and EOS's version of it, secrets masked."""
    ours = [mask(l) for l in config_body("! device:\n" + intended)]
    theirs = [mask(l) for l in config_body(session_config)]
    return [l for l in difflib.unified_diff(ours, theirs, "intended", "EOS session", lineterm="")
            if l[:1] in "+-" and l[:3] not in ("+++", "---")]


def summarize(diff: str) -> dict:
    """Counts and the top-level sections a diff touches (the orchestrator flags risky ones)."""
    added = removed = 0
    sections, parent, in_banner = [], None, False
    for line in diff.splitlines():
        mark, text = line[:1], line[1:]
        if in_banner:  # banner text is not indented, but it belongs to "banner ..." until EOF
            in_banner = text.strip() != "EOF"
        elif not text.strip() or text.strip().startswith("!"):
            continue  # blank and "!" separator lines are not configuration
        elif not text.startswith(" "):
            parent = text.strip()
            in_banner = parent.startswith("banner ")
        if mark in "+-" and line[:3] not in ("+++", "---"):
            added += mark == "+"
            removed += mark == "-"
            if parent and parent not in sections:
                sections.append(parent)
    return {"added": added, "removed": removed, "sections": sections}


def plan_checks(feature: str, session: str, intended: str, running: str) -> list[dict]:
    """J5: scope (nothing outside the feature changes) and result (the feature equals intent)."""
    from executor import features               # imports this module's mask(); loaded on use
    out = features.scope(session, running, feature)
    short = features.reaches(session, intended, feature)
    return [check("scope", RED if out else GREEN,
                  "; ".join(out) + ": the plan reaches outside its feature" if out else
                  f"only feature {feature} changes; every other feature and every line in no feature as running"),
            check("result", RED if short else GREEN,
                  f"feature {feature} would not equal intent: " + " | ".join(short[:6]) if short else
                  f"feature {feature} equals intent after the plan")]


def open_driver(ip: str, account: Account, status: str):
    """NAPALM's EOS driver over eAPI. TLS is verified against the lab root, except on a
    Planned or Staged router, which still presents EOS's self-signed certificate (DV-8)."""
    verify = eapi.tls_verify(status)
    context = ssl._create_unverified_context() if verify is False else ssl.create_default_context(cafile=verify)
    driver = get_network_driver("eos")(ip, account.username, account.password, timeout=NAPALM_TIMEOUT,
                                       optional_args={"transport": "https", "context": context})
    driver.open()
    return driver


def load_and_diff(task: Task, accounts: dict[str, Account], config: str, keep: bool = False,
                  phase: Phase = Phase.BEFORE_COMMIT, plan: dict | None = None) -> Result:
    """Nornir task. config is the postprocessed intended config for this router; plan, when given,
    is {"text": the plan's config set, "feature": its one compliance feature} (plan mode)."""
    status, ip = task.host.data["status"], task.host.hostname
    account = accounts[account_for(status, phase)]
    ev = {"device": task.host.name, "ip": ip, "nautobot_status": status, "account": account.username,
          "source": "napalm-eos", "mode": ("keep" if keep else "dry-run") + (" merge" if plan else ""),
          "collected_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
          "checks": [], "timings": {}}
    checks, timings = ev["checks"], ev["timings"]
    driver = session = None
    t0 = time.monotonic()

    def lap(label, start):
        timings[label] = round(time.monotonic() - start, 2)

    try:
        t = time.monotonic()
        driver = open_driver(ip, account, status)
        lap("open (s)", t)
        t = time.monotonic()
        if plan:
            driver.load_merge_candidate(config=plan["text"])
        else:
            driver.load_replace_candidate(config=config)
        session = driver.config_session
        lap("load merge candidate (s)" if plan else "load replace candidate (s)", t)
        ev["session"] = session if keep else None

        t = time.monotonic()
        loaded = eapi.run(ip, account, [f"show session-config named {session}"], status, "text")[0]["output"]
        lap("read back (s)", t)
        if plan:
            checks.extend(plan_checks(plan["feature"], loaded, config,
                                      eapi.run(ip, account, ["show running-config"], status, "text")[0]["output"]))
        else:
            bad = drift(config, loaded)
            if bad:
                checks.append(check("loaded", RED, f"{len(bad)} line(s) differ from the intended config: "
                                    + " | ".join(bad[:6])))
            else:
                checks.append(check("loaded", GREEN, f"EOS's version equals the intended config "
                                    f"({len(config_body(loaded))} lines, secrets masked)"))

        t = time.monotonic()
        diff = redact(driver.compare_config())
        lap("diff (s)", t)
        ev["diff"] = diff
        ev["summary"] = summarize(diff)
        s = ev["summary"]
        checks.append(check("diff", GREEN, "running config already matches intent" if not diff else
                            f"+{s['added']} -{s['removed']} lines in {len(s['sections'])} section(s)"))
    except eapi.EapiUnreachable as err:
        checks.append(check("reachable", GREY, str(err)))
    except Exception as err:  # NAPALM: connection refused, login refused, or EOS rejected a line
        checks.append(check("load", RED, redact(f"{type(err).__name__}: {err}")))
    finally:
        if driver is not None:
            if keep and session and all(c["status"] == GREEN for c in checks):
                driver.config_session = None   # leave the session open; close() would abort it
            else:
                try:
                    driver.discard_config()    # "configure session <name> abort"
                except Exception as err:
                    checks.append(check("abort", RED, f"could not abort {session}: {err}"))
                if keep:
                    ev["session"] = None       # failed in keep mode: aborted, nothing to approve
            driver.close()

    if session and not ev.get("session"):  # aborted (a dry run, or a failure): nothing may be left
        try:
            sessions = eapi.run(ip, account, ["show configuration sessions detail"], status)[0]
            state = str((sessions.get("sessions") or {}).get(session, {}).get("state", "gone"))
            left = "pending" in state.lower() or sessions.get("commitTimerSessionName") == session
            checks.append(check("aborted", RED if left else GREEN, f"session {session}: {state}"))
        except eapi.EapiError as err:
            checks.append(check("aborted", GREY, f"could not confirm: {err}"))
    timings["total (s)"] = round(time.monotonic() - t0, 2)
    ev["status"] = overall(checks)
    return Result(host=task.host, result=ev, failed=ev["status"] != GREEN)


def abort_open(task: Task, accounts: dict[str, Account], session: str) -> Result:
    """Abort a session left open by load_and_diff(keep=True), e.g. when approval is refused.
    Refuses a session whose commit timer is running: that is a rollback (commit.rollback)."""
    status, ip = task.host.data["status"], task.host.hostname
    account = accounts[account_for(status, Phase.BEFORE_COMMIT)]
    ev = {"device": task.host.name, "account": account.username, "step": "abort", "session": session,
          "source": "napalm-eos", "checks": []}
    driver = None
    try:
        s = eapi.run(ip, account, ["show configuration sessions detail"], status)[0]
        state = str((s.get("sessions") or {}).get(session, {}).get("state", "absent"))
        if s.get("commitTimerSessionName") == session or "pending" not in state.lower():
            ev["checks"].append(check("aborted", RED if s.get("commitTimerSessionName") == session else GREEN,
                                      f"{session} is {state}; nothing to abort"))
        else:
            driver = open_driver(ip, account, status)
            driver.config_session = session
            driver.discard_config()   # "configure session <name> abort"
            ev["checks"].append(check("aborted", GREEN, f"{session} aborted; nothing was committed"))
    except eapi.EapiUnreachable as err:
        ev["checks"].append(check("reachable", GREY, str(err)))
    except Exception as err:
        ev["checks"].append(check("aborted", RED, f"{type(err).__name__}: {err}"))
    finally:
        if driver is not None:
            driver.config_session = None
            driver.close()
    ev["status"] = overall(ev["checks"])
    return Result(host=task.host, result=ev, failed=ev["status"] != GREEN)
