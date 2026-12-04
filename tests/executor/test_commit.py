"""Commit, confirm, roll back (design doc §4.7 steps 6 and 9) against a simulated router.

The simulation follows what br1 showed (tests/ceos/tacacs_switch_check.py and
commit_confirm_check.py): a timed commit puts the pushed AAA live, so breakglass is
refused and svc-executor works; a rollback or an expired timer puts the previous AAA
back. While the timer runs, the session reads 'committed' and EOS names it in
commitTimerSessionName. NAPALM's close() aborts a session still set on the driver.
"""

import time

import pytest

from executor import candidate, commit, eapi
from executor.accounts import EXECUTOR, LOCAL, Account
from executor.inventory import Router, nornir_for

ACCOUNTS = {LOCAL: Account("breakglass", "x"), EXECUTOR: Account("svc-executor", "y")}
S = "napalm_1"


class EOS:
    def __init__(self):
        self.aaa = "local"           # bootstrap: local accounts only
        self.sessions = {S: "pending"}  # loaded and approved, not committed
        self.timer = None
        self.log = []

    def login(self, user):
        ok = (user == "breakglass") if self.aaa == "local" else (user == "svc-executor")
        if not ok:
            raise eapi.EapiAuthError(f"login refused for {user}")

    def expire(self):  # EOS's own rollback when the timer runs out
        self.sessions[self.timer] = "completed"
        self.timer, self.aaa = None, self.before

    def eapi(self, ip, account, commands, status, fmt="json", verify=None):
        self.verify_seen = verify
        self.login(account.username)
        if commands == ["show version"]:
            return [{"version": "4.34.0F"}]
        assert commands == ["show configuration sessions detail"], commands
        out = {"sessions": {k: {"state": v} for k, v in self.sessions.items()}}
        if self.timer:
            out["commitTimerSessionName"] = self.timer
        return [out]


class Driver:
    def __init__(self, eos, account):
        eos.login(account.username)
        self.eos, self.config_session, self.closed = eos, None, False

    def commit_config(self, revert_in=None):
        assert revert_in, "always a timed commit"
        if self.eos.timer:
            raise RuntimeError("Pending commit confirm already in process!")
        self.eos.log.append(("commit", self.config_session, revert_in))
        self.eos.sessions[self.config_session] = "committed"
        self.eos.before = self.eos.aaa
        self.eos.timer, self.eos.aaa = self.config_session, "tacacs"   # the pushed AAA block is live

    def confirm_commit(self):
        if self.eos.timer != self.config_session:
            raise RuntimeError("No pending commit-confirm found!")
        self.eos.log.append(("confirm", self.config_session))
        self.eos.timer, self.config_session = None, None

    def rollback(self):
        if self.eos.timer != self.config_session:
            self.eos.log.append(("configure replace flash:rollback-0",))   # what NAPALM would do
            return
        self.eos.log.append(("abort", self.config_session))
        self.eos.sessions[self.config_session] = "aborted"
        self.eos.timer, self.eos.aaa, self.config_session = None, self.eos.before, None

    def close(self):
        if self.config_session:   # NAPALM's close() runs discard_config()
            self.eos.log.append(("abort on close", self.config_session))
            if self.eos.timer == self.config_session:
                self.eos.timer, self.eos.aaa = None, self.eos.before
            self.eos.sessions[self.config_session] = "aborted"
        self.closed = True


@pytest.fixture
def eos(monkeypatch):
    e = EOS()
    monkeypatch.setattr(eapi, "run", e.eapi)
    monkeypatch.setattr(commit, "open_driver", lambda ip, account, status: Driver(e, account))
    return e


def run(task, status="Staged", **kw):
    nr = nornir_for([Router("br1-rtr-01", "10.255.1.1", status, {})])
    res = nr.run(task=task, accounts=ACCOUNTS, **kw)["br1-rtr-01"]
    assert res.exception is None, res.exception
    return res[0].result


def states(ev):
    return {c["check"]: c["status"] for c in ev["checks"]}


def test_commit_as_breakglass_leaves_the_timer_running(eos):
    ev = run(commit.commit_timed, session=S, revert_in=300)
    assert ev["status"] == "green" and ev["account"] == "breakglass"
    assert eos.timer == S and eos.aaa == "tacacs"
    assert ("abort on close", S) not in eos.log       # closing did not undo it
    assert ev["deadline_monotonic"] > time.monotonic() + 290


def test_full_change_then_confirm_as_svc_executor(eos):
    c = run(commit.commit_timed, session=S, revert_in=300)
    ev = run(commit.confirm, session=S, deadline_monotonic=c["deadline_monotonic"])
    assert ev["status"] == "green" and ev["account"] == "svc-executor"
    assert eos.timer is None and eos.aaa == "tacacs" and ("confirm", S) in eos.log


def test_full_change_then_rollback_as_svc_executor_and_breakglass_is_back(eos):
    run(commit.commit_timed, session=S, revert_in=300)
    ev = run(commit.rollback, session=S)
    assert states(ev) == {"rolled back": "green", "back": "green"}
    assert ev["account"] == "svc-executor" and ev["account_after"] == "breakglass"
    assert eos.aaa == "local" and ("abort", S) in eos.log


def test_rollback_after_the_timer_expired_sends_nothing_staged(eos):
    # Staged: the timer put local AAA back, so svc-executor is refused; breakglass proves it
    run(commit.commit_timed, session=S, revert_in=300)
    eos.expire()
    ev = run(commit.rollback, session=S)
    assert states(ev) == {"rolled back": "green", "back": "green"}
    assert "no longer live" in ev["checks"][0]["detail"]
    assert not any(e[0].startswith(("abort", "configure replace")) for e in eos.log)


def test_rollback_after_the_timer_expired_sends_nothing_active(eos):
    # Active: the AAA was TACACS+ before and after, so svc-executor sees no pending commit
    eos.aaa = "tacacs"
    run(commit.commit_timed, session=S, revert_in=300, status="Active")
    eos.expire()
    ev = run(commit.rollback, session=S, status="Active")
    assert ev["status"] == "green" and "already" in ev["checks"][0]["detail"]
    assert not any(e[0].startswith(("abort", "configure replace")) for e in eos.log)


def test_confirm_too_close_to_the_deadline_is_not_attempted(eos):
    run(commit.commit_timed, session=S, revert_in=300)
    ev = run(commit.confirm, session=S, deadline_monotonic=time.monotonic() + 5)
    assert states(ev) == {"in time": "red"} and eos.timer == S   # left to EOS's timer


def test_confirm_after_the_timer_expired_is_red(eos):
    c = run(commit.commit_timed, session=S, revert_in=300)
    eos.expire()
    ev = run(commit.confirm, session=S, deadline_monotonic=c["deadline_monotonic"])
    assert ev["status"] == "red"   # svc-executor refused, or no pending commit: never green


def test_no_commit_while_another_commit_is_pending(eos):
    eos.sessions["other"] = "committed"
    eos.timer, eos.aaa = "other", "tacacs"
    ev = run(commit.commit_timed, session=S, revert_in=300, status="Active")
    assert states(ev)["committed"] == "red" and eos.sessions[S] == "pending"


def test_no_commit_of_a_session_that_is_not_open(eos):
    eos.sessions[S] = "aborted"
    ev = run(commit.commit_timed, session=S, revert_in=300)
    assert states(ev) == {"session": "red"} and not eos.log


def test_active_router_uses_svc_executor_throughout(eos):
    eos.aaa = "tacacs"   # an Active router is already on the pushed AAA
    c = run(commit.commit_timed, session=S, revert_in=300, status="Active")
    ev = run(commit.rollback, session=S, status="Active")
    assert c["account"] == "svc-executor" and ev["account_after"] == "svc-executor"
    assert ev["status"] == "green"


def test_commit_module_uses_the_same_driver_as_the_candidate():
    assert commit.open_driver is candidate.open_driver


def test_rollback_waits_through_refused_connections_after_the_commit(eos, monkeypatch):
    # Rehearsal R20261204T161817Z: eAPI refused connections while it restarted on the new SSL profile
    run(commit.commit_timed, session=S, revert_in=300)
    monkeypatch.setattr(commit, "POLL_S", 0)
    real, refusals = eos.eapi, {"left": 3}

    def flaky(*a, **k):
        if refusals["left"]:
            refusals["left"] -= 1
            raise eapi.EapiUnreachable("ConnectionRefusedError")
        return real(*a, **k)
    monkeypatch.setattr(eapi, "run", flaky)
    ev = run(commit.rollback, session=S, wait_s=30)
    assert states(ev) == {"rolled back": "green", "back": "green"} and ("abort", S) in eos.log


def test_rollback_without_waiting_reports_grey_not_green(eos, monkeypatch):
    run(commit.commit_timed, session=S, revert_in=300)

    def down(*a, **k):
        raise eapi.EapiUnreachable("ConnectionRefusedError")
    monkeypatch.setattr(eapi, "run", down)
    ev = run(commit.rollback, session=S, wait_s=0)
    assert ev["status"] == "grey" and eos.timer == S   # nothing sent; EOS's timer remains the backstop


def test_wait_ready_green_once_svc_executor_answers(eos):
    from executor.accounts import Phase
    run(commit.commit_timed, session=S, revert_in=300)
    ev = run(commit.wait_ready, phase=Phase.PENDING, wait_s=5)
    assert ev["status"] == "green" and ev["account"] == "svc-executor"


def test_wait_ready_red_when_the_live_aaa_is_not_the_expected_one(eos):
    from executor.accounts import Phase
    ev = run(commit.wait_ready, phase=Phase.PENDING, wait_s=5)   # nothing committed: still local AAA
    assert ev["status"] == "red"


def test_http_404_while_eapi_restarts_is_retried(eos, monkeypatch):
    # Rehearsal R20261204T163403Z: right after the rollback eAPI answered HTTP 404 for a moment
    run(commit.commit_timed, session=S, revert_in=300)
    monkeypatch.setattr(commit, "POLL_S", 0)
    real, n = eos.eapi, {"left": 2}

    def restarting(*a, **k):
        if a[2] == ["show configuration sessions detail"] and k.get("verify") is None and n["left"] and eos.aaa == "local":
            n["left"] -= 1
            raise eapi.EapiUnreachable("eAPI not serving yet (HTTP 404)")
        return real(*a, **k)
    monkeypatch.setattr(eapi, "run", restarting)
    ev = run(commit.rollback, session=S, wait_s=30)
    assert states(ev) == {"rolled back": "green", "back": "green"} and n["left"] == 0


def test_wait_ready_with_lab_tls_checks_against_the_lab_root(eos):
    from executor.accounts import Phase
    run(commit.commit_timed, session=S, revert_in=300)
    ev = run(commit.wait_ready, phase=Phase.PENDING, wait_s=5, lab_tls=True)
    assert ev["status"] == "green" and eos.verify_seen == str(eapi.LAB_ROOT_CA)
    assert "TLS verified against the lab root" in ev["checks"][0]["detail"]
