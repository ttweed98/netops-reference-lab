"""The single-feature push from an approved plan (docs/07 M12, J1-J9), router and Nautobot simulated.

Every outcome is driven once; for each the test checks what reached the router (nothing is
committed without the plan's checks and the typed run ID) and what the plan's status became (J8).
"""

import datetime as dt
import json
import time

import pytest

from executor.precheck import GREEN, RED
from orchestrator import planpush, plans, runrecord

T0 = dt.datetime(2026, 12, 9, 20, 0, tzinfo=dt.timezone.utc)
MGMT0 = "interface Management0\n  no lldp transmit\n  no lldp receive"
G = {"status": GREEN, "checks": []}
J5_GREEN = [{"check": "scope", "status": GREEN, "detail": "only interfaces"},
            {"check": "result", "status": GREEN, "detail": "equals intent"}]


class Client:
    def __init__(self, status="Active", **over):
        self.status, self.calls, self.loaded_with = status, [], None
        self.r = {"precheck": G, "certificate": G, "commit": {"status": GREEN, "deadline_monotonic": time.monotonic() + 300},
                  "confirm": G, "rollback": G, "abort": G, "wait_ready": G,
                  "load_plan": {"status": GREEN, "session": "napalm_1", "checks": J5_GREEN,
                                "diff": " interface Management0\n+   no lldp transmit\n+   no lldp receive\n",
                                "summary": {"added": 2, "removed": 0, "sections": ["interface Management0"]}}}
        self.r.update(over)

    def _do(self, name, *a):
        self.calls.append(name)
        return self.r[name]

    def precheck(self): return self._do("precheck")
    def certificate(self): return self._do("certificate")
    def postprocessed_config(self): return "hostname br4-rtr-01\nend\n"
    def load_plan(self, config, text, feature):
        self.loaded_with = (text, feature)
        return self._do("load_plan")
    def commit(self, s, t): return self._do("commit")
    def confirm(self, s, d): return self._do("confirm")
    def rollback(self, s, wait_s=0): return self._do("rollback")
    def wait_ready(self, phase, wait_s, lab_tls=False): return self._do("wait_ready")
    def abort(self, s): return self._do("abort")
    def snapshot(self, phase=None):
        self.calls.append("snapshot")
        return {"config": "before", "sha256": "same", "lines": 1}


class Intent:
    def golden_check(self, d): return True, "equals"
    def intended_hash(self, d): return "h1"
    def template_commit(self): return "abc"


class NB:
    def __init__(self, **over):
        self.p = plans.Plan(id="p1", device="br4-rtr-01", plan_type="remediation", features=["interfaces"],
                            status="Approved", created=T0, text=MGMT0,
                            approver={"user": "tony", "time": "2026-12-09T20:01:00Z"})
        for k, v in over.items():
            setattr(self.p, k, v)
        self.comp = {"compliance": False, "last_updated": "2026-12-09T19:59:00Z"}
        self.statuses, self.notes = [], []
    def plan(self, pid): return self.p
    def compliance(self, d, f): return self.comp
    def set_status(self, pid, name, change_control_id=None): self.statuses.append((name, change_control_id))
    def note(self, pid, text): self.notes.append(text)


class Store:
    def __init__(self): self.saved = []
    def ready(self): return None
    def save(self, rec): self.saved.append(json.loads(json.dumps(rec.data))); return {"file": "f", "pushed": True}


box = {}


@pytest.fixture(autouse=True)
def capture_run_id(monkeypatch):
    real = runrecord.RunRecord.__init__

    def init(self, *a, **k):
        real(self, *a, **k)
        box["id"] = self.data["run_id"]
    monkeypatch.setattr(runrecord.RunRecord, "__init__", init)


def ok_verify(client, rec, deadline):
    assert rec.data["plan"]["feature"] == "interfaces"        # verify runs in plan mode (J7)
    return {"ok": True, "status": GREEN, "checks": []}


def go(tmp_path, client=None, nb=None, typed="RUNID", verify=ok_verify, feature=None, backup=None):
    client, nb, store, out = client or Client(), nb or NB(), Store(), []
    rec = planpush.run_plan("br4-rtr-01", "p1", feature, lambda d: client, Intent(), nb, store, verify,
                            read=lambda prompt: box["id"] if typed == "RUNID" else typed, write=out.append,
                            lock_root=tmp_path, backup=backup)
    return rec, client, nb, store, out


def test_an_approved_plan_is_merged_verified_confirmed_and_marked_completed(tmp_path):
    seen = []
    rec, client, nb, store, out = go(tmp_path, backup=lambda d: seen.append(d) or {"status": GREEN})
    assert rec.data["outcome"] == "confirmed", rec.data.get("reason")
    assert client.loaded_with == (MGMT0, "interfaces")
    assert client.calls == ["precheck", "certificate", "snapshot", "load_plan", "commit", "wait_ready", "confirm",
                            "snapshot"]
    assert nb.statuses == [("In Progress", rec.run_id), ("Completed", None)]
    assert nb.notes and "feature interfaces at intent" in nb.notes[0]
    assert rec.data["mode"] == "plan" and rec.data["plan"]["approver"]["user"] == "tony"
    assert any("approved in Nautobot by tony" in o for o in out)
    assert seen == ["br4-rtr-01"] and store.saved[0]["plan_status_after"] == "Completed"


def test_a_plan_that_reaches_outside_its_feature_is_refused_and_marked_failed(tmp_path):
    bad = [{"check": "scope", "status": RED, "detail": "feature ntp changed: the plan reaches outside its feature"},
           J5_GREEN[1]]
    client = Client(load_plan={"status": RED, "session": None, "checks": bad, "diff": "+ntp server x"})
    rec, client, nb, *_ = go(tmp_path, client=client)
    assert rec.data["outcome"] == "refused" and "feature ntp changed" in rec.data["reason"]
    assert "commit" not in client.calls
    assert nb.statuses == [("Failed", None)] and "feature ntp changed" in nb.notes[0]


def test_a_plan_that_leaves_the_feature_short_of_intent_is_refused(tmp_path):
    bad = [J5_GREEN[0], {"check": "result", "status": RED, "detail": "feature interfaces would not equal intent"}]
    rec, client, nb, *_ = go(tmp_path, client=Client(load_plan={"status": RED, "session": None, "checks": bad}))
    assert rec.data["outcome"] == "refused" and "commit" not in client.calls and nb.statuses == [("Failed", None)]


def test_cancel_at_the_terminal_leaves_the_plan_approved(tmp_path):
    rec, client, nb, *_ = go(tmp_path, typed="no")
    assert rec.data["outcome"] == "cancelled"
    assert "commit" not in client.calls and client.calls[-1] == "abort"
    assert nb.statuses == [] and nb.notes == []


def test_a_plan_not_approved_never_touches_the_router_or_the_plan(tmp_path):
    rec, client, nb, *_ = go(tmp_path, nb=NB(status="Not Approved", approver=None))
    assert rec.data["outcome"] == "refused" and client.calls == [] and nb.statuses == []


def test_a_stale_plan_is_refused_and_marked_failed(tmp_path):
    nb = NB()
    nb.comp = {"compliance": False, "last_updated": "2026-12-09T20:30:00Z"}
    rec, client, nb, *_ = go(tmp_path, nb=nb)
    assert rec.data["outcome"] == "refused" and client.calls == []
    assert nb.statuses == [("Failed", None)] and "stale" in nb.notes[0]


def test_failed_verification_rolls_back_and_marks_failed(tmp_path):
    rec, client, nb, *_ = go(tmp_path, verify=lambda c, r, d: {"ok": False, "status": RED, "checks": []})
    assert rec.data["outcome"] == "rolled back"
    assert "confirm" not in client.calls and "rollback" in client.calls
    assert nb.statuses == [("In Progress", rec.run_id), ("Failed", None)] and "rolled back" in nb.notes[0]


def test_a_router_not_active_is_refused_before_loading(tmp_path):
    rec, client, nb, *_ = go(tmp_path, client=Client(status="Staged"))
    assert rec.data["outcome"] == "refused" and "full replace" in rec.data["reason"]
    assert "load_plan" not in client.calls and nb.statuses == []


def test_an_empty_session_diff_is_no_change(tmp_path):
    loaded = {**Client().r["load_plan"], "diff": ""}
    rec, client, nb, *_ = go(tmp_path, client=Client(load_plan=loaded))
    assert rec.data["outcome"] == "no change" and "commit" not in client.calls and nb.statuses == []


def test_a_manual_plan_with_its_feature(tmp_path):
    rec, client, nb, *_ = go(tmp_path, nb=NB(plan_type="manual", features=[]), feature="interfaces")
    assert rec.data["outcome"] == "confirmed" and client.loaded_with[1] == "interfaces"


def test_nautobot_unreachable_at_in_progress_commits_nothing(tmp_path):
    class Down(NB):
        def set_status(self, pid, name, change_control_id=None):
            raise RuntimeError("HTTP 502")
    rec, client, nb, *_ = go(tmp_path, nb=Down())
    assert rec.data["outcome"] == "refused" and "In Progress" in rec.data["reason"]
    assert "commit" not in client.calls
