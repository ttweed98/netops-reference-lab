"""orchestrator/topology.py with containerlab, the router, Nautobot and the receivers simulated.

What must hold: nothing is applied without the topology committed, the cables in
Nautobot, a green pre-check, containerlab's plan exactly as expected and a typed run
ID; two routers are never restarted in one step; after the apply, the router must come
back with its config, BGP, NTP and syslog, and the known boot drift is reported as
"applied (push required)", never as plain success.
"""

import json
from pathlib import Path

import pytest

from executor import topology as real
from executor.precheck import GREEN, RED
from orchestrator import runrecord
from orchestrator import topology as orch

CONFIG = "! Command: show running-config\nhostname dc-core-02\ninterface Management0\n   vrf MGMT\n" \
         "   no lldp transmit\n   no lldp receive\n!\nend\n"
DRIFTED = CONFIG.replace("   no lldp transmit\n   no lldp receive\n", "")
BGP = {"vrfs": {"default": {"peers": {"10.0.0.1": {"peerState": "Established"}, "10.0.1.0": {"peerState": "Established"}}}}}
STEP = {"node": "dc-srv-02", "links": [["dc-core-02:eth7", "dc-srv-02:eth1"]], "restart": ["dc-core-02"],
        "stage": {"x": 1}, "later": ["dc-ns-01"]}
PLAN = {"added_nodes": ["dc-srv-02"], "added_links": [["dc-core-02:eth7", "dc-srv-02:eth1"]],
        "restarted": ["dc-core-02"], "other": []}


class Ex:
    TOPOLOGY = Path("/nonexistent/lab.clab.yml")

    def __init__(self, tmp_path, step=STEP, plan=PLAN, dry_ok=True, apply_ok=True, up_after=True, sudo=True):
        self.step, self.plan, self.dry_ok, self.apply_ok = step, plan, dry_ok, apply_ok
        self.up_after, self.sudo, self.calls, self.applied = up_after, sudo, [], False
        self.stage = tmp_path / ".stage-x.clab.yml"

    def load(self): return {}
    def next_step(self, topo, up): return self.step
    def running(self): return {"dc-srv-02"} if self.applied and self.up_after else set()
    def interface_name(self, topo, e): return real.interface_name(real.load(), e) if not e.startswith("dc-srv-02") else ("dc-srv-02", "eth1")
    def authorize(self): self.calls.append("sudo"); return self.sudo
    def write_stage(self, stage, run_id): self.stage.write_text("staged"); return self.stage
    def parse_plan(self, text): return self.plan
    def expected_plan(self, step): return real.expected_plan(step)

    def deploy(self, path, dry_run):
        self.calls.append("dry-run" if dry_run else "apply")
        if not dry_run:
            self.applied = True
            return self.apply_ok, "applied"
        return self.dry_ok, "plan text"


class Router:
    ip = "10.255.0.2"


class Client:
    def __init__(self, status="Active", pre=GREEN, after=CONFIG, ntp="synchronised", bgp_after=BGP, ready=GREEN):
        self.status, self.router, self.calls = status, Router(), []
        self.pre, self.after, self.ntp, self.bgp_after, self.ready = pre, after, ntp, bgp_after, ready
        self.restarted = False

    def precheck(self):
        self.calls.append("precheck")
        return {"status": self.pre, "checks": []}

    def snapshot(self, phase):
        self.calls.append("snapshot")
        text = self.after if self.restarted else CONFIG
        return {"config": text, "sha256": str(hash(text))}

    def collect(self, phase, commands):
        self.calls.append("collect")
        bgp = self.bgp_after if self.restarted else BGP
        res = [bgp] + ([{"status": self.ntp}] if len(commands) > 1 else [])
        return {"ok": True, "results": res}

    def wait_ready(self, phase, wait_s, lab_tls=False):
        self.calls.append("wait_ready")
        self.restarted = True
        return {"status": self.ready, "checks": []}

    def send_log(self, phase, message):
        self.calls.append("send_log")
        return {"ok": True}


class Receivers:
    def __init__(self, ok=True):
        self.ok = ok

    def check_all(self, ip, text):
        return {"syslog-01": (self.ok, "f"), "syslog-02": (self.ok, "f")}


class Intent:
    def __init__(self, ok=True):
        self.ok = ok

    def cabled(self, a, ai, b, bi):
        return self.ok, f"{a} {ai} <-> {b} {bi}"


class Store:
    def __init__(self):
        self.saved = []

    def ready(self):
        return None

    def save(self, rec):
        self.saved.append(json.loads(json.dumps(rec.data, default=str)))
        return {"file": "f", "pushed": True}


box = {}


@pytest.fixture(autouse=True)
def capture_run_id(monkeypatch):
    real_init = runrecord.RunRecord.__init__

    def init(self, *a, **k):
        real_init(self, *a, **k)
        box["id"] = self.data["run_id"]
    monkeypatch.setattr(runrecord.RunRecord, "__init__", init)


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t

    def sleep(self, s):
        self.t += s


def run(tmp_path, ex=None, client=None, intent=None, receivers=None, typed="RUNID", committed=(True, "at abc")):
    ex, client, clock = ex or Ex(tmp_path), client or Client(), Clock()
    store = Store()
    rec = orch.run_topology(lambda d: client, store, ex=ex, intent=intent or Intent(),
                            receivers=receivers or Receivers(),
                            read=lambda p: box["id"] if typed == "RUNID" else typed, write=lambda *_: None,
                            lock_root=tmp_path / "locks", committed=lambda: committed, sleep=clock.sleep,
                            clock=clock, window_s=30, poll_s=5)
    return rec, ex, client, store


def test_boot_drift_is_applied_push_required(tmp_path):
    rec, ex, client, store = run(tmp_path, client=Client(after=DRIFTED))
    assert rec.data["outcome"] == orch.APPLIED_PUSH, rec.data["reason"]
    assert "push dc-core-02" in rec.data["reason"] and "dc-ns-01" in rec.data["reason"]
    assert ex.calls == ["sudo", "dry-run", "apply"] and not ex.stage.exists()
    assert store.saved[0]["mode"] == "topology" and store.saved[0]["snapshots_before"]["dc-core-02"] == CONFIG


def test_identical_config_is_applied(tmp_path):
    rec, *_ = run(tmp_path)
    assert rec.data["outcome"] == "applied"


def test_nothing_to_add_returns_none(tmp_path):
    rec, ex, *_ = run(tmp_path, ex=Ex(tmp_path, step=None))
    assert rec is None and ex.calls == []


def test_two_restarts_in_one_step_are_refused(tmp_path):
    step = dict(STEP, restart=["dc-core-01", "dc-core-02"])
    rec, ex, client, _ = run(tmp_path, ex=Ex(tmp_path, step=step))
    assert rec.data["outcome"] == "refused" and ex.calls == [] and client.calls == []


def test_uncommitted_topology_is_refused(tmp_path):
    rec, ex, *_ = run(tmp_path, committed=(False, "uncommitted changes"))
    assert rec.data["outcome"] == "refused" and ex.calls == []


def test_cables_missing_in_nautobot_are_refused(tmp_path):
    rec, ex, client, _ = run(tmp_path, intent=Intent(ok=False))
    assert rec.data["outcome"] == "refused" and "seed" in rec.data["reason"] and ex.calls == [] and client.calls == []


def test_staged_router_is_refused(tmp_path):
    rec, ex, *_ = run(tmp_path, client=Client(status="Staged"))
    assert rec.data["outcome"] == "refused" and ex.calls == []


def test_red_precheck_is_refused(tmp_path):
    rec, ex, *_ = run(tmp_path, client=Client(pre=RED))
    assert rec.data["outcome"] == "refused" and ex.calls == []


def test_unexpected_plan_is_refused_without_applying_and_stage_removed(tmp_path):
    plan = dict(PLAN, restarted=["dc-core-01", "dc-core-02"])
    rec, ex, *_ = run(tmp_path, ex=Ex(tmp_path, plan=plan))
    assert rec.data["outcome"] == "refused" and "apply" not in ex.calls and not ex.stage.exists()


def test_wrong_run_id_cancels(tmp_path):
    rec, ex, *_ = run(tmp_path, typed="yes")
    assert rec.data["outcome"] == "cancelled" and "apply" not in ex.calls


def test_failed_apply_is_failed(tmp_path):
    rec, *_ = run(tmp_path, ex=Ex(tmp_path, apply_ok=False))
    assert rec.data["outcome"] == "failed" and "containerlab apply failed" in rec.data["reason"]


def test_other_config_change_is_failed(tmp_path):
    rec, *_ = run(tmp_path, client=Client(after=CONFIG.replace("hostname dc-core-02", "hostname other")))
    assert rec.data["outcome"] == "failed"


def test_bgp_not_back_is_failed_after_the_window(tmp_path):
    bgp = {"vrfs": {"default": {"peers": {"10.0.0.1": {"peerState": "Established"}, "10.0.1.0": {"peerState": "Active"}}}}}
    rec, _, client, _ = run(tmp_path, client=Client(bgp_after=bgp))
    assert rec.data["outcome"] == "failed" and client.calls.count("send_log") > 1


def test_syslog_sends_a_new_message_each_round(tmp_path):
    rec, _, client, _ = run(tmp_path, receivers=Receivers(ok=False))
    assert rec.data["outcome"] == "failed" and client.calls.count("send_log") > 1


def test_new_node_not_running_is_failed(tmp_path):
    rec, *_ = run(tmp_path, ex=Ex(tmp_path, up_after=False))
    assert rec.data["outcome"] == "failed"


def test_config_drift_classes():
    assert orch.config_drift(CONFIG, CONFIG)[0] == "identical"
    assert orch.config_drift(CONFIG, DRIFTED)[0] == "boot drift"
    assert orch.config_drift(CONFIG, DRIFTED.replace("vrf MGMT", "vrf X"))[0] == "changed"


# dc-ns-01, 2026-12-05 (R20261205T173028Z-dc-ns-01-c4d4): containerlab created Ethernet8 on
# dc-core-01, and EOS listed it as an empty block next to the boot drift.
NEW_PORT = DRIFTED.replace("interface Management0\n", "interface Ethernet8\n!\ninterface Management0\n")


def test_new_port_names_from_the_step_links():
    links = [["dc-core-01:eth8", "dc-ns-01:eth1"]]
    assert orch.new_ports("dc-core-01", links) == ["Ethernet8"]
    assert orch.new_ports("dc-core-02", links) == []


def test_empty_block_for_the_new_port_is_boot_drift():
    kind, removed, added = orch.config_drift(CONFIG, NEW_PORT, ["Ethernet8"])
    assert kind == "boot drift" and added == ["interface Ethernet8 (new, empty)"]


def test_empty_block_for_a_port_not_in_this_step_is_changed():
    assert orch.config_drift(CONFIG, NEW_PORT)[0] == "changed"
    assert orch.config_drift(CONFIG, NEW_PORT.replace("Ethernet8", "Ethernet9"), ["Ethernet8"])[0] == "changed"


def test_new_port_with_lines_under_it_is_changed():
    configured = NEW_PORT.replace("interface Ethernet8\n!", "interface Ethernet8\n   shutdown\n!")
    assert orch.config_drift(CONFIG, configured, ["Ethernet8"])[0] == "changed"


def test_port_that_existed_before_is_not_excused():
    before = CONFIG.replace("interface Management0\n", "interface Ethernet8\n   description x\n!\ninterface Management0\n")
    assert orch.config_drift(before, NEW_PORT, ["Ethernet8"])[0] == "changed"
