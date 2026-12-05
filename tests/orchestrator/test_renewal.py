"""Certificate renewal runs (orchestrator/renewal.py) with the executor and receivers simulated.

Every outcome is driven once; for each, the test checks what the executor was asked
to do: nothing is renewed without approval, and a renewal that did not end with the
new certificate in service is never reported as renewed.
"""

import json

import pytest

from executor.precheck import GREEN, RED
from orchestrator import renewal, runrecord

PLAN_DUE = {"status": GREEN, "due": True, "checks": [{"check": "due", "status": GREEN, "detail": "9.0 days left"}],
            "current": {"serial": "aa", "days_left": 9.0, "not_after": "2026-12-14T00:00:00Z"}}
DONE = {"status": GREEN, "checks": [], "previous": {"serial": "aa"},
        "certificate": {"serial": "bb", "not_after": "2027-01-13T00:00:00Z"}}


class Router:
    ip = "10.255.0.2"


class FakeClient:
    def __init__(self, status="Active", plan=PLAN_DUE, renew=DONE, precheck=None, sent=None):
        self.status, self.router, self.calls = status, Router(), []
        self.r = {"plan": plan, "renew": renew, "precheck": precheck or {"status": GREEN, "checks": []},
                  "send_log": sent or {"ok": True}}

    def precheck(self):
        self.calls.append("precheck")
        return self.r["precheck"]

    def renewal(self, plan, early=False):
        self.calls.append(("plan" if plan else "renew", early))
        return self.r["plan" if plan else "renew"]

    def send_log(self, phase, message):
        self.calls.append("send_log")
        self.marker = message
        return self.r["send_log"]


class Receivers:
    def __init__(self, ok=True):
        self.ok = ok

    def check_all(self, ip, text):
        return {"syslog-01": (self.ok, "f"), "syslog-02": (True, "f")}


class Store:
    def __init__(self):
        self.saved = []

    def ready(self):
        return None

    def save(self, rec):
        self.saved.append(json.loads(json.dumps(rec.data)))
        return {"file": "f", "pushed": True}


box = {}


@pytest.fixture(autouse=True)
def capture_run_id(monkeypatch):
    real = runrecord.RunRecord.__init__

    def init(self, *a, **k):
        real(self, *a, **k)
        box["id"] = self.data["run_id"]
    monkeypatch.setattr(runrecord.RunRecord, "__init__", init)
    monkeypatch.setattr(renewal, "SYSLOG_WAIT_S", 0.1)


def run(tmp_path, client, typed="RUNID", early=False, receivers=None):
    store, out = Store(), []
    rec = renewal.run_renewal("dc-core-02", lambda d: client, store, early=early,
                              read=lambda p: box["id"] if typed == "RUNID" else typed,
                              write=out.append, lock_root=tmp_path, receivers=receivers or Receivers(),
                              poll_s=0.01)
    return rec, store, out


def test_due_and_approved_is_renewed_and_syslog_checked(tmp_path):
    client = FakeClient()
    rec, store, out = run(tmp_path, client)
    assert rec.data["outcome"] == "renewed", rec.data["reason"]
    assert client.calls == ["precheck", ("plan", False), ("renew", False), "send_log"]
    assert rec.data["certificate_after"]["serial"] == "bb" and "aa -> bb" in rec.data["reason"]
    assert rec.run_id in client.marker and store.saved[0]["mode"] == "renew"
    assert not list(tmp_path.glob("*.lock"))


def test_not_due_is_no_change_and_asks_nothing(tmp_path):
    plan = {"status": GREEN, "due": False, "checks": [{"check": "due", "status": GREEN, "detail": "not due: 25 days"}]}
    client = FakeClient(plan=plan)
    rec, *_ = run(tmp_path, client, typed="never asked")
    assert rec.data["outcome"] == "no change" and ("renew", False) not in client.calls


def test_wrong_run_id_cancels_before_anything_changes(tmp_path):
    client = FakeClient()
    rec, *_ = run(tmp_path, client, typed="yes")
    assert rec.data["outcome"] == "cancelled" and ("renew", False) not in client.calls


def test_early_is_passed_to_the_executor(tmp_path):
    client = FakeClient()
    rec, *_ = run(tmp_path, client, early=True)
    assert ("plan", True) in client.calls and ("renew", True) in client.calls and rec.data["early"] is True


def test_staged_router_is_refused_untouched(tmp_path):
    client = FakeClient(status="Staged")
    rec, *_ = run(tmp_path, client)
    assert rec.data["outcome"] == "refused" and client.calls == []


def test_red_precheck_refuses(tmp_path):
    client = FakeClient(precheck={"status": RED, "checks": []})
    rec, *_ = run(tmp_path, client)
    assert rec.data["outcome"] == "refused" and client.calls == ["precheck"]


def test_certificate_not_renewable_is_refused(tmp_path):
    plan = {"status": RED, "checks": [{"check": "due", "status": RED, "detail": "not renewable: IP SAN missing"}]}
    rec, *_ = run(tmp_path, FakeClient(plan=plan))
    assert rec.data["outcome"] == "refused" and "IP SAN" in rec.data["reason"]


def test_new_certificate_not_served_but_previous_back_is_failed(tmp_path):
    client = FakeClient(renew={"status": RED, "checks": [], "restored": True})
    rec, *_ = run(tmp_path, client)
    assert rec.data["outcome"] == "failed" and "previous one is back" in rec.data["reason"]
    assert "send_log" not in client.calls


def test_previous_not_proven_back_is_restore_unconfirmed(tmp_path):
    rec, *_ = run(tmp_path, FakeClient(renew={"status": RED, "checks": [], "restored": False}))
    assert rec.data["outcome"] == "restore unconfirmed"


def test_stopped_before_the_replace_is_failed_with_nothing_changed(tmp_path):
    rec, *_ = run(tmp_path, FakeClient(renew={"status": RED, "checks": []}))
    assert rec.data["outcome"] == "failed" and "nothing changed" in rec.data["reason"]


def test_syslog_missing_at_a_receiver_is_failed_not_renewed(tmp_path):
    rec, *_ = run(tmp_path, FakeClient(), receivers=Receivers(ok=False))
    assert rec.data["outcome"] == "failed" and "syslog" in rec.data["reason"]
    assert [s for s in rec.data["steps"] if s["step"] == 6][0]["status"] == RED


def test_locked_router_is_refused(tmp_path):
    (tmp_path / "dc-core-02.lock").write_text("R-other pid 1\n")
    client = FakeClient()
    rec, *_ = run(tmp_path, client)
    assert rec.data["outcome"] == "refused" and client.calls == []


class LateReceivers:
    """syslog-02 lost the first message (LAB-SYSLOG's TLS session was reopening) and holds the second."""

    def check_all(self, ip, text):
        return {"syslog-01": (True, "f"), "syslog-02": (text.endswith("-2"), "f")}


def test_syslog_lost_first_message_is_renewed_after_a_resend(tmp_path):
    client = FakeClient()
    rec, *_ = run(tmp_path, client, receivers=LateReceivers())
    assert rec.data["outcome"] == "renewed", rec.data["reason"]
    assert client.calls.count("send_log") == 2 and client.marker.endswith("-2")
