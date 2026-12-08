"""Scheduled certificate renewal (orchestrator/scheduled.py, standing.py) with everything simulated.

What must hold: nothing runs without a valid, committed standing approval; nothing asks
for input; a renewal with the standing approval records it as the approver; --early is
never covered; a sealed Vault stops everything; a receiver is restarted only when due,
only while the other one is healthy, and never both; a Kea server only when due, standby
first, only while both are hot-standby, and done only when both are hot-standby again with
a new certificate; anything not green leaves a file.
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

    def __init__(self, sealed=False, days=None, health=None, restart_fails=False, new_days=30, ha=None,
                 ha_after_restart="hot-standby true"):
        self.sealed, self.calls = sealed, []
        self.days = {"netops-services-syslog-01-1": 29, "netops-services-syslog-02-1": 28,
                     KEA1: 29, KEA2: 29, RAD1: 29, RAD2: 29, **(days or {})}
        self.health = health or {}
        self.restart_fails, self.new_days = restart_fails, new_days
        self.ha = {KEA1: "hot-standby true", KEA2: "hot-standby true", **(ha or {})}
        self.ha_after_restart = ha_after_restart
        self.serial = {KEA1: "01", KEA2: "02", RAD1: "0A", RAD2: "0B"}
        self.new_serial = True

    def __call__(self, *args, timeout=60):
        self.calls.append(args)
        out = lambda o, rc=0: subprocess.CompletedProcess(args, rc, o, "")  # noqa: E731
        if args[:2] == ("exec", scheduled.VAULT):
            return out(json.dumps({"sealed": self.sealed}), 2 if self.sealed else 0)
        if args[0] == "exec" and args[2] == "sh":       # a Kea server's status-get
            return out(self.ha[args[1]] + "\n")
        if args[0] == "exec" and "-serial" in args:
            return out(f"serial={self.serial[args[1]]}\n")
        if args[0] == "exec":
            return out(enddate(self.days[args[1]]))
        if args[0] == "inspect":
            return out(self.health.get(args[-1], "healthy") + "\n")
        if args[0] == "restart":
            if self.restart_fails:
                return subprocess.CompletedProcess(args, 1, "", "boom")
            self.days[args[1]] = self.new_days
            if args[1] in self.ha:
                self.ha[args[1]] = self.ha_after_restart
            if args[1] in self.serial and self.new_serial:
                self.serial[args[1]] += "FF"
            return out(args[1])
        raise AssertionError(args)

    def restarts(self):
        return [a[1] for a in self.calls if a[0] == "restart"]


class RStore(Store):
    pass


KEA1, KEA2 = "netops-services-kea-dc-srv-01-1", "netops-services-kea-dc-srv-02-1"
RAD1, RAD2 = "netops-services-radius-01-1", "netops-services-radius-02-1"
PAIR = [{"name": "dc-srv-02", "role": "standby", "mgmt": "10.255.0.11", "container": KEA2},
        {"name": "dc-srv-01", "role": "primary", "mgmt": "10.255.0.10", "container": KEA1}]


def sched(tmp_path, routers=None, renew_out=None, docker=None, approval=None, clock=(GREEN, "PASS"), store=None,
          radius_fn=None, hosts=(), host_out=None):
    seen = []

    def renew_fn(name, approval_):
        seen.append((name, approval_["id"]))
        return Rec(*(renew_out or {}).get(name, ("no change", "not due")))

    def approval_fn():
        if isinstance(approval, Exception):
            raise approval
        return approval or APPROVAL
    docker = docker or Docker()

    def default_radius(name, other, store_, run, sleep, approval=None):
        return scheduled.renew_radius(name, other, store_, run, sleep, approval=approval,
                                      probe=Probe(docker), identity_fn=lambda: "br1-host-01.netops.internal")

    def host_fn(name, approval_, store_):
        seen.append((name, approval_["id"]))
        return (host_out or {}).get(name, (GREEN, "applied: renewed"))
    overall, lines = scheduled.run_scheduled(
        lambda: routers if routers is not None else [R("br1-rtr-01"), R("dc-core-02")],
        renew_fn, store or RStore(), approval_fn=approval_fn, run=docker, clock=lambda: clock,
        write=lambda *_: None, downloads=tmp_path, sleep=lambda s: None, kea_fn=lambda: PAIR,
        radius_fn=radius_fn or default_radius, hosts_fn=lambda: list(hosts), host_fn=host_fn)
    return overall, lines, seen, docker


class Probe:
    """eap_probe against the fake docker: logs in, and presents the server's current file."""

    def __init__(self, docker, ok=True, stale=False):
        self.docker, self.ok, self.stale, self.calls = docker, ok, stale, []

    def __call__(self, server, identity):
        self.calls.append((server, identity))
        c = f"netops-services-{server}-1"
        served = self.docker.serial[c][:2] if self.stale else self.docker.serial[c]
        return {"ok": self.ok, "served_serial": served,
                "detail": f"EAP-TLS {identity.split('.')[0]}: {'SUCCESS' if self.ok else 'FAILURE'}; served certificate serial {served}"}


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


def test_kea_servers_are_read_standby_first(tmp_path):
    f = tmp_path / "servers.txt"
    f.write_text("primary dc-srv-01 10.0.30.10 10.255.0.10\nstandby dc-srv-02 10.0.31.11 10.255.0.11\n")
    assert [k["name"] for k in scheduled.kea_servers(f)] == ["dc-srv-02", "dc-srv-01"]
    assert scheduled.kea_servers(f)[1]["container"] == KEA1


def test_due_kea_pair_is_renewed_standby_first_and_recorded(tmp_path):
    store = RStore()
    docker = Docker(days={KEA1: 9, KEA2: 9})
    overall, lines, _, docker = sched(tmp_path, docker=docker, store=store)
    assert overall == GREEN, lines
    assert docker.restarts() == [KEA2, KEA1]
    assert [r["mode"] for r in store.saved] == ["renew-kea", "renew-kea"]
    assert store.saved[0]["approval"]["standing_approval"]["id"] == "SA-001"


def test_kea_not_restarted_while_ha_is_not_settled(tmp_path):
    docker = Docker(days={KEA1: 9, KEA2: 9}, ha={KEA1: "partner-down false"})
    overall, lines, _, docker = sched(tmp_path, docker=docker)
    assert overall == RED and docker.restarts() == []
    assert ("kea dc-srv-01", GREY) in [(i, s) for i, s, _ in lines]   # the primary is not even tried


def test_kea_that_does_not_return_to_hot_standby_is_red_and_the_primary_is_left_alone(tmp_path):
    docker = Docker(days={KEA1: 9, KEA2: 9}, ha_after_restart="waiting false")
    overall, lines, _, docker = sched(tmp_path, docker=docker)
    assert overall == RED and docker.restarts() == [KEA2]
    assert "HA not back" in dict((i, d) for i, _, d in lines)["kea dc-srv-02"]


def test_kea_not_due_is_not_touched(tmp_path):
    overall, lines, _, docker = sched(tmp_path)
    assert overall == GREEN and docker.restarts() == []
    assert "no change" in dict((i, d) for i, _, d in lines)["kea dc-srv-02"]


def test_never_asked_raises():
    with pytest.raises(RuntimeError):
        scheduled.never_asked("Type the run ID")


def test_repo_has_the_systemd_units():
    units = Path(scheduled.ROOT, "ops", "systemd")
    service = (units / "netops-cert-renewal.service").read_text()
    timer = (units / "netops-cert-renewal.timer").read_text()
    assert "renew --scheduled" in service and "Type=oneshot" in service
    assert "Persistent=true" in timer and "OnCalendar=" in timer


def test_a_proof_run_can_treat_a_kea_certificate_as_due_but_needs_a_newer_one():
    """A person's proof run (due_at above the days left) restarts and must see a newer
    certificate; the scheduled run never passes due_at."""
    store = RStore()
    docker = Docker()                                   # Kea certificates at 29 days, new ones at 30
    status, detail = scheduled.renew_kea(PAIR[0], PAIR[1], store, docker, sleep=lambda s: None, due_at=40)
    assert status == GREEN and docker.restarts() == [KEA2] and "29.0 -> 30.0" in detail
    assert store.saved[0]["proof"] is True and store.saved[0]["scheduled"] is False and store.saved[0]["approval"] is None
    docker = Docker(new_days=29)                         # the same days left, as on the day of a recreate:
    status, detail = scheduled.renew_kea(PAIR[0], PAIR[1], RStore(), docker, sleep=lambda s: None, due_at=40)
    assert status == GREEN                               # the serial, not the days, proves the new certificate
    docker = Docker()
    docker.new_serial = False
    status, detail = scheduled.renew_kea(PAIR[0], PAIR[1], RStore(), docker, sleep=lambda s: None, due_at=40)
    assert status == RED and "no new certificate" in detail


# --- step h7: RADIUS servers and 802.1X hosts (E1-E4) ----------------------------------------

def test_repo_approval_covers_the_radius_servers_and_the_8021x_hosts():
    data = sa.load(today=datetime.date(2026, 12, 6), commit_of=lambda p: "c")
    assert data["covers"]["radius_servers"]["order"] == "radius-02-first"
    assert data["covers"]["hosts_8021x"]["key"] == "kept" and data["covers"]["hosts_8021x"]["before"] == "authenticated"


def test_radius_not_due_is_not_touched_and_writes_no_record(tmp_path):
    store = RStore()
    overall, lines, _, docker = sched(tmp_path, store=store)
    assert overall == GREEN and docker.restarts() == [] and store.saved == []
    assert "no change" in dict((i, d) for i, _, d in lines)["radius-02"]


def test_due_radius_pair_is_renewed_radius02_first_and_proven_by_a_login(tmp_path):
    store = RStore()
    docker = Docker(days={RAD1: 9, RAD2: 9})
    overall, lines, _, docker = sched(tmp_path, docker=docker, store=store)
    assert overall == GREEN, lines
    assert docker.restarts() == [RAD2, RAD1]
    rec = store.saved[0]
    assert rec["mode"] == "renew-radius" and rec["outcome"] == "renewed"
    assert rec["serial_before"] == "0B" and rec["serial_after"] == "0BFF"
    assert rec["approval"]["standing_approval"]["id"] == "SA-001"
    assert any(st["name"] == "EAP-TLS login with the new certificate" for st in rec["steps"])


def test_radius_not_restarted_while_the_other_is_unhealthy(tmp_path):
    docker = Docker(days={RAD1: 9, RAD2: 9}, health={RAD1: "unhealthy"})
    overall, lines, _, docker = sched(tmp_path, docker=docker)
    assert overall == RED and docker.restarts() == []
    assert ("radius-01", GREY) in [(i, s) for i, s, _ in lines]


def test_radius_with_no_new_serial_is_red_and_the_second_is_left_alone(tmp_path):
    docker = Docker(days={RAD1: 9, RAD2: 9}, new_days=29)
    docker.new_serial = False
    overall, lines, _, docker = sched(tmp_path, docker=docker)
    assert overall == RED and docker.restarts() == [RAD2]
    assert "no new certificate" in dict((i, d) for i, _, d in lines)["radius-02"]


@pytest.mark.parametrize("probe_kw, why", [({"ok": False}, "FAILURE"), ({"stale": True}, "probe login says")])
def test_radius_probe_must_log_in_with_the_new_certificate(tmp_path, probe_kw, why):
    docker = Docker(days={RAD1: 9, RAD2: 9})

    def radius_fn(name, other, store_, run, sleep, approval=None):
        return scheduled.renew_radius(name, other, store_, run, sleep, approval=approval,
                                      probe=Probe(docker, **probe_kw), identity_fn=lambda: "br1-host-01.netops.internal")
    overall, lines, _, _ = sched(tmp_path, docker=docker, radius_fn=radius_fn)
    assert overall == RED and docker.restarts() == [RAD2]
    assert why in dict((i, d) for i, _, d in lines)["radius-02"]


def test_radius_proof_run_types_the_run_id_and_needs_no_due_date():
    docker = Docker()
    store, asked = RStore(), []

    def read(prompt):
        asked.append(prompt)
        return store_run_id[0]
    store_run_id = [None]
    real_init = scheduled.RunRecord.__init__

    def init(self, *a, **kw):
        real_init(self, *a, **kw)
        store_run_id[0] = self.run_id
    scheduled.RunRecord.__init__ = init
    try:
        status, detail = scheduled.renew_radius("radius-02", "radius-01", store, docker, sleep=lambda s: None,
                                                due_at=40, probe=Probe(docker), read=read, write=lambda *_: None,
                                                identity_fn=lambda: "br1-host-01.netops.internal")
    finally:
        scheduled.RunRecord.__init__ = real_init
    assert status == GREEN and asked and docker.restarts() == [RAD2]
    assert store.saved[0]["proof"] is True and store.saved[0]["scheduled"] is False


def test_radius_without_any_approval_is_refused():
    docker = Docker()
    status, detail = scheduled.renew_radius("radius-02", "radius-01", RStore(), docker, sleep=lambda s: None,
                                            due_at=40, probe=Probe(docker))
    assert status == RED and "no approval" in detail and docker.restarts() == []


def test_due_hosts_are_renewed_one_at_a_time_and_stop_at_the_first_red(tmp_path):
    hosts = [("br1-host-01", 30.0), ("br2-host-01", 9.0), ("br3-host-01", 8.0), ("br4-host-01", 7.0)]
    overall, lines, seen, _ = sched(tmp_path, hosts=hosts, host_out={"br3-host-01": (RED, "rolled back: no login")})
    assert overall == RED
    assert [n for n, _ in seen if n.endswith("host-01")] == ["br2-host-01", "br3-host-01"]
    got = {i: (st, d) for i, st, d in lines}
    assert got["br1-host-01"][0] == GREEN and "no change" in got["br1-host-01"][1]
    assert got["br4-host-01"][0] == GREY


def test_hosts_wait_for_both_radius_servers(tmp_path):
    docker = Docker(days={RAD1: 9, RAD2: 9}, restart_fails=True)
    overall, lines, seen, _ = sched(tmp_path, docker=docker, hosts=[("br1-host-01", 5.0)])
    assert overall == RED and not [n for n, _ in seen if n.endswith("host-01")]
    assert ("br1-host-01", GREY) in [(i, s) for i, s, _ in lines]


def test_an_unreadable_host_certificate_is_red(tmp_path):
    overall, lines, seen, _ = sched(tmp_path, hosts=[("br1-host-01", None), ("br2-host-01", 5.0)])
    assert overall == RED and not [n for n, _ in seen if n.endswith("host-01")]


def test_hex_compares_openssl_and_cryptography_serials():
    assert scheduled._hex("0A1B") == scheduled._hex("A1B") == "A1B"
    assert scheduled._hex("0a:1b") == "A1B" and scheduled._hex(None) is None


# --- run records that did not reach GitHub (docs/07 W3) ------------------------------------------

class NotPushedStore(RStore):
    def save(self, rec):
        super().save(rec)
        return {"file": f"runs/{rec.run_id}.json", "pushed": False,
                "error": "git fetch: could not read Username (the record is committed locally)"}


def test_record_problem_tells_pushed_from_not_saved_on_purpose():
    assert scheduled.record_problem({"file": "f", "pushed": True}) is None
    assert scheduled.record_problem({"file": None, "pushed": None, "error": "not due: no run record (scheduled run)"}) is None
    assert scheduled.record_problem(None) is None
    assert "committed locally" in scheduled.record_problem({"file": "f", "pushed": False,
                                                            "error": "git push: x (the record is committed locally)"})
    assert scheduled.record_problem({"file": "f", "error": "git commit: nothing"}) == "git commit: nothing"


def test_a_renewal_whose_record_is_not_on_github_stands_and_the_run_is_grey(tmp_path):
    store = NotPushedStore()
    docker = Docker(days={"netops-services-syslog-01-1": 9, "netops-services-syslog-02-1": 9})
    overall, lines, _, docker = sched(tmp_path, docker=docker, store=store)
    status = {i: s for i, s, _ in lines}
    # both receivers renewed: a record left behind never stops the order of the run
    assert docker.restarts() == ["netops-services-syslog-01-1", "netops-services-syslog-02-1"]
    assert status["syslog-01"] == GREEN and status["syslog-02"] == GREEN
    assert overall == GREY and status["run records"] == GREY
    detail = dict((i, d) for i, _, d in lines)["run records"]
    assert detail.startswith("2 not on GitHub (") and store.saved[0]["run_id"] in detail and "committed locally" in detail
    assert len(list(tmp_path.glob("scheduled-renewal-*-GREY.txt"))) == 1


def test_a_router_renewal_whose_record_is_not_on_github_is_named(tmp_path):
    class RouterRec(Rec):
        run_id = "R20261224T104707Z-br1-rtr-01-9d95"

    def renew_fn(name, approval_):
        rec = RouterRec("renewed" if name == "br1-rtr-01" else "no change", "")
        rec.data["saved"] = ({"file": "f", "pushed": False, "error": "git fetch: no login (the record is committed locally)"}
                             if name == "br1-rtr-01" else
                             {"file": None, "pushed": None, "error": "not due: no run record (scheduled run)"})
        return rec
    overall, lines = scheduled.run_scheduled(
        lambda: [R("br1-rtr-01"), R("dc-core-02")], renew_fn, RStore(), approval_fn=lambda: APPROVAL,
        run=Docker(), clock=lambda: (GREEN, "PASS"), write=lambda *_: None, downloads=tmp_path,
        sleep=lambda s: None, kea_fn=lambda: PAIR,
        radius_fn=lambda n, o, s, r, sl, approval=None: (GREEN, "no change"), hosts_fn=list)
    status = {i: s for i, s, _ in lines}
    assert status["br1-rtr-01"] == GREEN and status["run records"] == GREY and overall == GREY
    assert "1 not on GitHub (R20261224T104707Z-br1-rtr-01-9d95)" in dict((i, d) for i, _, d in lines)["run records"]


def test_records_pushed_leave_no_run_records_line(tmp_path):
    docker = Docker(days={"netops-services-syslog-01-1": 9, "netops-services-syslog-02-1": 28})
    overall, lines, _, _ = sched(tmp_path, docker=docker)
    assert overall == GREEN and "run records" not in [i for i, _, _ in lines]
