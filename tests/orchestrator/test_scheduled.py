"""Scheduled certificate renewal (orchestrator/scheduled.py, standing.py) with everything simulated.

What must hold: nothing runs without a valid, committed standing approval; nothing asks
for input; a renewal with the standing approval records it as the approver; --early is
never covered; a sealed Vault stops everything; a receiver is restarted only when due,
only while the other one is healthy, and never both; anything not green leaves a file.
"""

import datetime
import json
import subprocess
from pathlib import Path

import pytest

from executor.precheck import GREEN, GREY, RED
from orchestrator import renewal, scheduled
from orchestrator import standing as sa

SCOPE = sa.RENEWAL_SCOPE
TODAY = datetime.date(2026, 12, 5)
APPROVAL = {"id": "SA-001", "approved_by": "Boyd Tweed", "approved_on": datetime.date(2026, 12, 5),
            "review_by": datetime.date(2027, 12, 5), "covers": SCOPE, "file": "approvals/x.yml",
            "commit": "abc1234def"}


# --- the standing approval -------------------------------------------------------------

def test_repo_approval_file_is_valid_for_the_approved_scope():
    data = sa.load(today=TODAY, commit_of=lambda p: "c0ffee")
    assert data["id"] == "SA-001" and data["commit"] == "c0ffee" and data["file"] == "approvals/certificate-renewal.yml"


def test_past_review_date_is_refused():
    with pytest.raises(sa.NotApproved, match="review date"):
        sa.load(today=datetime.date(2027, 12, 6), commit_of=lambda p: "c")


def test_wider_scope_is_refused(tmp_path):
    p = tmp_path / "a.yml"
    p.write_text(sa.RENEWAL.read_text().replace("when: due                    # 10", "when: always # 10"))
    with pytest.raises(sa.NotApproved, match="not the approved scope"):
        sa.load(p, today=TODAY, commit_of=lambda p: "c")


def test_missing_field_and_missing_file_are_refused(tmp_path):
    p = tmp_path / "a.yml"
    p.write_text("id: SA-001\ncovers: {}\n")
    with pytest.raises(sa.NotApproved, match="missing approved_by"):
        sa.load(p, today=TODAY, commit_of=lambda p: "c")
    with pytest.raises(sa.NotApproved, match="not found"):
        sa.load(tmp_path / "none.yml", today=TODAY)


def test_uncommitted_approval_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(sa, "_git", lambda *a: subprocess.CompletedProcess(a, 0, " M approvals/x.yml\n", ""))
    with pytest.raises(sa.NotApproved, match="uncommitted"):
        sa.committed(sa.RENEWAL)


def test_decision_names_the_approval_and_its_commit():
    d = sa.decision(APPROVAL)
    assert d["approved"] and "SA-001" in d["approver"] and d["standing_approval"]["commit"] == "abc1234def"


# --- a router renewal with the standing approval ----------------------------------------

from test_renewal import FakeClient, Receivers, Store  # noqa: E402


def renew(tmp_path, client, **kw):
    store = Store()
    rec = renewal.run_renewal("dc-core-02", lambda d: client, store, read=scheduled.never_asked,
                              write=lambda *_: None, lock_root=tmp_path, receivers=Receivers(), poll_s=0.01,
                              standing=APPROVAL, **kw)
    return rec, store


def test_standing_approval_replaces_the_typed_run_id(tmp_path, monkeypatch):
    monkeypatch.setattr(renewal, "SYSLOG_WAIT_S", 0.1)
    client = FakeClient()
    rec, store = renew(tmp_path, client, keep_no_change=False)
    assert rec.data["outcome"] == "renewed", rec.data["reason"]
    assert rec.data["approval"]["standing_approval"]["id"] == "SA-001" and rec.data["scheduled"] is True
    assert store.saved and store.saved[0]["approval"]["approver"].startswith("standing approval SA-001")


def test_standing_approval_never_covers_early(tmp_path):
    client = FakeClient()
    rec, _ = renew(tmp_path, client, early=True)
    assert rec.data["outcome"] == "refused" and client.calls == []


def test_scheduled_no_change_writes_no_run_record(tmp_path):
    plan = {"status": GREEN, "due": False, "checks": [{"check": "due", "status": GREEN, "detail": "not due"}]}
    rec, store = renew(tmp_path, FakeClient(plan=plan), keep_no_change=False)
    assert rec.data["outcome"] == "no change" and store.saved == []


def test_manual_no_change_still_writes_a_run_record(tmp_path):
    plan = {"status": GREEN, "due": False, "checks": [{"check": "due", "status": GREEN, "detail": "not due"}]}
    _, store = renew(tmp_path, FakeClient(plan=plan))
    assert len(store.saved) == 1


# --- the scheduled run --------------------------------------------------------------------

class R:
    def __init__(self, name, status="Active"):
        self.name, self.status = name, status


class Rec:
    def __init__(self, outcome, reason=""):
        self.data = {"outcome": outcome, "reason": reason}


def enddate(days: float) -> str:
    end = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=days)
    return "notAfter=" + end.strftime("%b %d %H:%M:%S %Y GMT") + "\n"


class Docker:
    """docker exec/inspect/restart, simulated per container."""

    def __init__(self, sealed=False, days=None, health=None, restart_fails=False, new_days=30):
        self.sealed, self.calls = sealed, []
        self.days = days or {"netops-services-syslog-01-1": 29, "netops-services-syslog-02-1": 28}
        self.health = health or {}
        self.restart_fails, self.new_days = restart_fails, new_days

    def __call__(self, *args, timeout=60):
        self.calls.append(args)
        out = lambda o, rc=0: subprocess.CompletedProcess(args, rc, o, "")  # noqa: E731
        if args[:2] == ("exec", scheduled.VAULT):
            return out(json.dumps({"sealed": self.sealed}), 2 if self.sealed else 0)
        if args[0] == "exec":
            return out(enddate(self.days[args[1]]))
        if args[0] == "inspect":
            return out(self.health.get(args[-1], "healthy") + "\n")
        if args[0] == "restart":
            if self.restart_fails:
                return subprocess.CompletedProcess(args, 1, "", "boom")
            self.days[args[1]] = self.new_days
            return out(args[1])
        raise AssertionError(args)

    def restarts(self):
        return [a[1] for a in self.calls if a[0] == "restart"]


class RStore(Store):
    pass


def sched(tmp_path, routers=None, renew_out=None, docker=None, approval=None, clock=(GREEN, "PASS"), store=None):
    seen = []

    def renew_fn(name, approval_):
        seen.append((name, approval_["id"]))
        return Rec(*(renew_out or {}).get(name, ("no change", "not due")))

    def approval_fn():
        if isinstance(approval, Exception):
            raise approval
        return approval or APPROVAL
    docker = docker or Docker()
    overall, lines = scheduled.run_scheduled(
        lambda: routers if routers is not None else [R("br1-rtr-01"), R("dc-core-02")],
        renew_fn, store or RStore(), approval_fn=approval_fn, run=docker, clock=lambda: clock,
        write=lambda *_: None, downloads=tmp_path, sleep=lambda s: None)
    return overall, lines, seen, docker


def test_nothing_due_is_green_and_leaves_no_file(tmp_path):
    overall, lines, seen, docker = sched(tmp_path)
    assert overall == GREEN and [n for n, _ in seen] == ["br1-rtr-01", "dc-core-02"]
    assert docker.restarts() == [] and list(tmp_path.iterdir()) == []


def test_approval_not_usable_does_nothing_and_leaves_a_red_file(tmp_path):
    overall, lines, seen, docker = sched(tmp_path, approval=sa.NotApproved("past its review date"))
    assert overall == RED and seen == [] and docker.calls == []
    assert len(list(tmp_path.glob("scheduled-renewal-*-RED.txt"))) == 1


def test_sealed_vault_does_nothing(tmp_path):
    overall, lines, seen, docker = sched(tmp_path, docker=Docker(sealed=True))
    assert overall == RED and seen == [] and docker.restarts() == []


def test_records_repo_not_ready_does_nothing(tmp_path):
    class NotReady(RStore):
        def ready(self):
            return "uncommitted changes"
    overall, lines, seen, _ = sched(tmp_path, store=NotReady())
    assert overall == RED and seen == []


def test_staged_router_is_grey_and_not_touched(tmp_path):
    overall, lines, seen, _ = sched(tmp_path, routers=[R("br1-rtr-01"), R("br5-rtr-01", "Staged")])
    assert overall == GREY and [n for n, _ in seen] == ["br1-rtr-01"]
    assert list(tmp_path.glob("*-GREY.txt"))


def test_a_failed_router_is_red_and_the_rest_still_run(tmp_path):
    overall, lines, seen, _ = sched(tmp_path, renew_out={"br1-rtr-01": ("failed", "previous one is back")})
    assert overall == RED and len(seen) == 2


def test_host_clock_off_is_red_but_blocks_nothing(tmp_path):
    overall, lines, seen, _ = sched(tmp_path, clock=(RED, "FAIL host clock is 0.36 s"))
    assert overall == RED and len(seen) == 2


def test_due_receiver_is_restarted_alone_and_recorded(tmp_path):
    store = RStore()
    docker = Docker(days={"netops-services-syslog-01-1": 9, "netops-services-syslog-02-1": 28})
    overall, lines, _, docker = sched(tmp_path, docker=docker, store=store)
    assert overall == GREEN and docker.restarts() == ["netops-services-syslog-01-1"]
    assert store.saved[0]["mode"] == "renew-receiver" and store.saved[0]["outcome"] == "renewed"


def test_receiver_not_restarted_while_the_other_is_unhealthy(tmp_path):
    docker = Docker(days={"netops-services-syslog-01-1": 9, "netops-services-syslog-02-1": 28},
                    health={"netops-services-syslog-02-1": "unhealthy"})
    overall, lines, _, docker = sched(tmp_path, docker=docker)
    assert overall == RED and docker.restarts() == []


def test_failed_receiver_stops_before_the_second(tmp_path):
    docker = Docker(days={"netops-services-syslog-01-1": 9, "netops-services-syslog-02-1": 9}, restart_fails=True)
    overall, lines, _, docker = sched(tmp_path, docker=docker)
    assert overall == RED and docker.restarts() == ["netops-services-syslog-01-1"]
    assert ("syslog-02", GREY) in [(i, s) for i, s, _ in lines]


def test_receiver_healthy_without_a_new_certificate_is_red(tmp_path):
    docker = Docker(days={"netops-services-syslog-01-1": 9, "netops-services-syslog-02-1": 28}, new_days=9)
    overall, lines, _, docker = sched(tmp_path, docker=docker)
    assert overall == RED and "still has" in dict((i, d) for i, _, d in lines)["syslog-01"]


def test_never_asked_raises():
    with pytest.raises(RuntimeError):
        scheduled.never_asked("Type the run ID")


def test_repo_has_the_systemd_units():
    units = Path(scheduled.ROOT, "ops", "systemd")
    service = (units / "netops-cert-renewal.service").read_text()
    timer = (units / "netops-cert-renewal.timer").read_text()
    assert "renew --scheduled" in service and "Type=oneshot" in service
    assert "Persistent=true" in timer and "OnCalendar=" in timer
