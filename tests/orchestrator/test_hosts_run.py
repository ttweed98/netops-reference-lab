"""orchestrator/hosts.py with the executor's node access simulated.

What must hold: nothing changes without intent from Nautobot, a saveable run record
and a typed run ID; a conflict on a node refuses the whole run; after the apply each
node must hold its intent, keep its management default route and reach its gateway
and the other nodes; otherwise exactly what this run added is taken back and proved
gone.
"""

import pytest

from executor import hosts as real
from orchestrator import hosts as orch

A = real.HostIntent("dc-srv-01", "server", "10.0.30.10/24", "10.0.30.1", "dc-core-01 Vlan30 (via Ethernet7)")
B = real.HostIntent("dc-srv-02", "server", "10.0.31.11/24", "10.0.31.1", "dc-core-02 Vlan31 (via Ethernet7)")
DEFAULT = {"via": "10.255.255.254", "dev": "eth0"}


class Node:
    def __init__(self, h, configured=False):
        self.h, self.up, self.addresses = h, configured, [h.address] if configured else []
        self.routes = {"default": dict(DEFAULT)}
        if configured:
            self.routes[h.route] = {"via": h.gateway, "dev": "eth1"}


class Ex:
    """executor.hosts with the nodes in memory."""
    IntentError = real.IntentError
    plan = staticmethod(real.plan)
    conformance = staticmethod(real.conformance)
    is_dhcp = staticmethod(real.is_dhcp)
    describe = staticmethod(real.describe)
    summary = staticmethod(real.summary)

    def __init__(self, intents=(A, B), configured=False, unreadable=(), apply_fail=None, ping_ok=True,
                 undo_fail=False, extra=None, intent_error=None):
        self.intents, self.nodes = list(intents), {h.name: Node(h, configured) for h in intents}
        self.unreadable, self.apply_fail, self.ping_ok, self.undo_fail = unreadable, apply_fail, ping_ok, undo_fail
        self.intent_error, self.calls = intent_error, []
        if extra:
            self.nodes[extra[0]].addresses.append(extra[1])

    def hosts(self, names):
        if self.intent_error:
            raise real.IntentError(self.intent_error)
        return [h for h in self.intents if not names or h.name in names]

    def read_state(self, h):
        if h.name in self.unreadable:
            return {"ok": False, "error": "docker exec: no such container"}
        n = self.nodes[h.name]
        return {"ok": True, "up": n.up, "addresses": list(n.addresses), "routes": {k: dict(v) for k, v in n.routes.items()}}

    def _do(self, h, cmd, undo=False):
        n = self.nodes[h.name]
        if cmd[1] == "link":
            n.up = cmd[-1] == "up"
        elif cmd[1] == "addr":
            (n.addresses.append if cmd[2] == "add" else n.addresses.remove)(cmd[3])
        elif cmd[2] == "add":
            n.routes[cmd[3]] = {"via": cmd[5], "dev": cmd[7]}
        else:
            n.routes.pop(cmd[3], None)

    def apply(self, h, actions):
        self.calls.append(("apply", h.name))
        done = []
        for a in actions:
            if self.apply_fail and self.apply_fail in a["what"] and h.name == self.intents[-1].name:
                return {"ok": False, "applied": done, "error": f"{a['what']}: RTNETLINK answers: denied"}
            self._do(h, a["do"])
            done.append(a)
        return {"ok": True, "applied": done}

    def undo(self, h, applied):
        self.calls.append(("undo", h.name))
        if self.undo_fail:
            return {"ok": False, "errors": ["undo route: denied"]}
        for a in reversed(applied):
            self._do(h, a["undo"])
        return {"ok": True, "errors": []}

    def ping(self, h, target):
        n = self.nodes[h.name]
        ok = self.ping_ok and n.up and h.address in n.addresses
        return ok, "2 received" if ok else "0 received"


class Store:
    def __init__(self, problem=None):
        self.problem, self.saved = problem, []

    def ready(self):
        return self.problem

    def save(self, rec):
        self.saved.append(rec)
        return {"file": "runs/x.json", "pushed": True}


def run(ex, read=lambda prompt: RUN_ID[0], store=None, tmp=None, names=None):
    store = store or Store()
    out = []
    rec = orch.run_hosts(names or [], store, ex=ex, read=lambda p: RUN_ID[0], write=out.append, lock_root=tmp,
                         sleep=lambda s: None, clock=iter(range(0, 10_000, 10)).__next__, window_s=30)
    return rec, out, store


RUN_ID = [None]


@pytest.fixture(autouse=True)
def typed_run_id(monkeypatch):
    """The operator types whatever run ID the record was given."""
    real_init = orch.RunRecord.__init__

    def init(self, *a, **kw):
        real_init(self, *a, **kw)
        RUN_ID[0] = self.run_id if RUN_ID[0] != "cancel" else "cancel"
    monkeypatch.setattr(orch.RunRecord, "__init__", init)
    RUN_ID[0] = None
    yield


def test_bare_servers_are_configured_verified_and_recorded(tmp_path):
    ex = Ex()
    rec, out, store = run(ex, tmp=tmp_path)
    assert rec.data["outcome"] == "applied", rec.data["reason"]
    assert all(ex.nodes[n].addresses and ex.nodes[n].routes["default"] == DEFAULT for n in ("dc-srv-01", "dc-srv-02"))
    checks = [c["check"] for c in rec.data["steps"][-1]["evidence"]["checks"]]
    assert "dc-srv-01 reaches dc-srv-02" in checks and "dc-srv-02 reaches gateway" in checks
    assert store.saved == [rec] and rec.data["mode"] == "hosts"


def test_nodes_already_on_intent_need_no_approval_and_are_no_change(tmp_path):
    ex = Ex(configured=True)
    rec, out, _ = run(ex, tmp=tmp_path)
    assert rec.data["outcome"] == "no change" and not any(c[0] == "apply" for c in ex.calls)


def test_anything_but_the_typed_run_id_cancels_with_nothing_changed(tmp_path):
    RUN_ID[0] = "cancel"
    ex = Ex()
    rec, _, _ = run(ex, tmp=tmp_path)
    assert rec.data["outcome"] == "cancelled" and ex.calls == []


@pytest.mark.parametrize("kw, words", [
    ({"extra": ("dc-srv-02", "10.0.31.99/24")}, "intent does not hold"),
    ({"unreadable": ("dc-srv-02",)}, "could not be read"),
    ({"intent_error": "dc-srv-02 eth1 has no cable in Nautobot"}, "no cable"),
])
def test_conflict_unreadable_node_or_bad_intent_refuses_the_whole_run(tmp_path, kw, words):
    ex = Ex(**kw)
    rec, _, store = run(ex, tmp=tmp_path)
    assert rec.data["outcome"] == "refused" and words in rec.data["reason"]
    assert ex.calls == [] and store.saved == [rec]


def test_no_run_record_no_change(tmp_path):
    ex = Ex()
    rec, _, _ = run(ex, store=Store(problem="no Git identity"), tmp=tmp_path)
    assert rec.data["outcome"] == "refused" and ex.calls == []


def test_a_locked_node_refuses(tmp_path):
    (tmp_path / "dc-srv-02.lock").write_text("R-other")
    ex = Ex()
    rec, _, _ = run(ex, tmp=tmp_path)
    assert rec.data["outcome"] == "refused" and "locked" in rec.data["reason"] and ex.calls == []


def test_red_verify_takes_back_exactly_what_this_run_added(tmp_path):
    ex = Ex(ping_ok=False)
    rec, _, _ = run(ex, tmp=tmp_path)
    assert rec.data["outcome"] == "rolled back", rec.data["reason"]
    for n in ("dc-srv-01", "dc-srv-02"):
        assert ex.nodes[n].addresses == [] and set(ex.nodes[n].routes) == {"default"} and not ex.nodes[n].up


def test_apply_failure_on_the_second_node_undoes_both(tmp_path):
    ex = Ex(apply_fail="route")
    rec, _, _ = run(ex, tmp=tmp_path)
    assert rec.data["outcome"] == "rolled back" and "apply failed on dc-srv-02" in rec.data["reason"]
    assert all(ex.nodes[n].addresses == [] for n in ("dc-srv-01", "dc-srv-02"))


def test_undo_that_leaves_changes_behind_says_so(tmp_path):
    ex = Ex(ping_ok=False, undo_fail=True)
    rec, out, _ = run(ex, tmp=tmp_path)
    assert rec.data["outcome"] == "rollback failed" and "still has" in rec.data["reason"]
    assert any("ROLLBACK FAILED" in line for line in out)


def test_one_node_named_is_the_run_label_and_has_no_peer_pings(tmp_path):
    ex = Ex()
    rec, _, _ = run(ex, tmp=tmp_path, names=["dc-srv-01"])
    assert rec.data["outcome"] == "applied" and rec.data["device"] == "dc-srv-01"
    assert not any("reaches dc-srv-02" in c["check"] for c in rec.data["steps"][-1]["evidence"]["checks"])
