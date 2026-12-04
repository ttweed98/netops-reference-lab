"""The pre-check's green / red / grey verdicts, with eAPI replaced by fixed replies."""

import pytest

from executor import eapi, precheck as pc
from executor.accounts import EXECUTOR, LOCAL, Account
from executor.inventory import Router, nornir_for

ACCOUNTS = {LOCAL: Account("breakglass", "x"), EXECUTOR: Account("svc-executor", "y")}
# As cEOS 4.34.0F reports itself on every lab router (2026-12-04, DV-7)
VERSION = {"modelName": "cEOSLab", "version": "4.34.0F-41661064.4340F (engineering build)", "uptime": 1234.5}
NO_SESSIONS = {"sessions": {}, "maxSavedSessions": 1, "maxOpenSessions": 5}


def run(monkeypatch, reply=None, error=None, status="Staged"):
    """Run the real Nornir task against one host, with eapi.run replaced."""
    calls = []

    def fake(ip, account, commands, st, fmt="json"):
        calls.append((ip, account.username, st))
        if error:
            raise error
        return reply

    monkeypatch.setattr(eapi, "run", fake)
    nr = nornir_for([Router("br1-rtr-01", "10.255.1.1", status)])
    result = nr.run(task=pc.precheck, accounts=ACCOUNTS)["br1-rtr-01"]
    assert result.exception is None, result.exception
    return result[0].result, calls


def statuses(evidence):
    return {c["check"]: c["status"] for c in evidence["checks"]}


def test_clean_router_is_green(monkeypatch):
    ev, calls = run(monkeypatch, [VERSION, NO_SESSIONS])
    assert ev["status"] == "green"
    assert statuses(ev) == {"reachable": "green", "eos-version": "green", "no-sessions": "green"}
    assert calls == [("10.255.1.1", "breakglass", "Staged")]  # Staged, before the commit: local account
    assert ev["collected_at"] and ev["source"] == "eapi"


def test_active_router_logs_in_as_svc_executor(monkeypatch):
    ev, calls = run(monkeypatch, [VERSION, NO_SESSIONS], status="Active")
    assert calls[0][1] == "svc-executor" and ev["account"] == "svc-executor"


def test_running_commit_timer_is_red_even_though_the_session_reads_committed(monkeypatch):
    # The shape seen on br1 (EOS 4.34) during a timed commit: state 'committed', timer named apart
    sessions = {"sessions": {"napalm_418676": {"state": "committed"}},
                "commitTimerSessionName": "napalm_418676", "commitTimerExpireTime": 1796376105}
    ev, _ = run(monkeypatch, [VERSION, sessions])
    assert statuses(ev)["no-sessions"] == "red" and ev["status"] == "red"
    assert "napalm_418676 (commit timer running)" in ev["checks"][2]["detail"]


def test_open_session_is_red(monkeypatch):
    ev, _ = run(monkeypatch, [VERSION, {"sessions": {"leftover": {"state": "pending"}}, "commitTimerSessionName": ""}])
    assert statuses(ev)["no-sessions"] == "red"


def test_older_eos_pending_commit_timer_state_is_red(monkeypatch):
    ev, _ = run(monkeypatch, [VERSION, {"sessions": {"s1": {"state": "pendingCommitTimer"}}}])
    assert statuses(ev)["no-sessions"] == "red"


def test_unreadable_sessions_reply_is_grey_not_green(monkeypatch):
    ev, _ = run(monkeypatch, [VERSION, {"somethingElse": 1}])
    assert statuses(ev)["no-sessions"] == "grey" and ev["status"] == "grey"


@pytest.mark.parametrize("reported", ["4.34.0F", "4.34.0F-41661064.4340F (engineering build)"])
def test_pinned_release_is_green_with_or_without_a_build_suffix(monkeypatch, reported):
    ev, _ = run(monkeypatch, [dict(VERSION, version=reported), NO_SESSIONS])
    assert statuses(ev)["eos-version"] == "green"
    assert reported in ev["checks"][1]["detail"]  # the full string stays in the evidence


@pytest.mark.parametrize("reported", ["4.33.1F", "4.34.1F-12345.4341F (engineering build)", "4.34.0", ""])
def test_any_other_release_is_red(monkeypatch, reported):
    ev, _ = run(monkeypatch, [dict(VERSION, version=reported), NO_SESSIONS])
    assert statuses(ev)["eos-version"] == "red"


def test_unreachable_router_is_grey_and_nothing_else_is_green(monkeypatch):
    ev, _ = run(monkeypatch, error=eapi.EapiUnreachable("ConnectTimeout"))
    assert set(statuses(ev).values()) == {"grey"} and ev["status"] == "grey"


def test_refused_login_is_red(monkeypatch):
    ev, _ = run(monkeypatch, error=eapi.EapiAuthError("login refused for breakglass"))
    assert statuses(ev)["reachable"] == "red" and ev["status"] == "red"


def test_failed_result_unless_green(monkeypatch):
    monkeypatch.setattr(eapi, "run", lambda *a, **k: [VERSION, NO_SESSIONS])
    nr = nornir_for([Router("br1-rtr-01", "10.255.1.1", "Staged")])
    assert not nr.run(task=pc.precheck, accounts=ACCOUNTS).failed


@pytest.mark.parametrize("status, expected", [("Staged", False), ("Planned", False), ("Active", str(eapi.LAB_ROOT_CA))])
def test_tls_verified_except_before_the_first_push(status, expected):
    assert eapi.tls_verify(status) == expected  # DV-8


@pytest.mark.parametrize("code", [404, 502, 503])
def test_eapi_restarting_is_unreachable_not_an_error(monkeypatch, code):
    class R:
        status_code = code
    monkeypatch.setattr(eapi.requests, "post", lambda *a, **k: R())
    with pytest.raises(eapi.EapiUnreachable):
        eapi.run("10.255.1.1", ACCOUNTS[LOCAL], ["show version"], "Staged")


def test_other_http_errors_stay_errors(monkeypatch):
    class R:
        status_code = 500
    monkeypatch.setattr(eapi.requests, "post", lambda *a, **k: R())
    with pytest.raises(eapi.EapiError) as e:
        eapi.run("10.255.1.1", ACCOUNTS[LOCAL], ["show version"], "Staged")
    assert not isinstance(e.value, eapi.EapiUnreachable)
