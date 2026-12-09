"""BGP key rotation (docs/02 §5.15, K1-K4) with the routers, intent and record store simulated.

Which routers hold a key comes from the real fixtures (tests/fixtures/*.json, Nautobot's
SoTAgg data). The fake routers keep each session's state, up/down time and message count,
and a fake clock replaces the hold-time wait, so every path runs in milliseconds. Each test
checks what reached the routers: nothing committed without one approval and a clean scope,
every commit back to back, and anything wrong after the first commit rolls back all of them.
"""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from executor.precheck import GREEN, RED
from orchestrator import keydiff, rekey, runrecord, workflow

FIX = Path("tests/fixtures")
ROUTERS = sorted(p.stem for p in FIX.glob("*.json"))
G = {"status": GREEN, "checks": []}


def sot(name):
    return json.loads((FIX / f"{name}.json").read_text())


def key_diff(asn, nbrs, extra="", context=" "):
    """A redacted diff as the executor keeps it: context lines carry one leading space
    (" router bgp 65001"), as NAPALM returns EOS's diff (br1, 2026-12-06). context="" gives
    the unmarked form EOS's own command can print; the parser reads both."""
    body = "-tacacs-server key 7 <redacted>\n+tacacs-server key 7 <redacted>\n"   # EOS re-encodes it
    body += "-ntp authentication-key 2 sha1 7 <redacted>\n+ntp authentication-key 2 sha1 7 <redacted>\n"
    body += f"{context}router bgp {asn}\n"
    for n in nbrs:
        body += f"{context}   neighbor {n} remote-as 65000\n"
        body += f"-   neighbor {n} password 7 <redacted>\n+   neighbor {n} password 7 <redacted>\n"
    return body + extra


class Clock:
    def __init__(self):
        self.t = 1000.0
    def now(self):
        return self.t
    def sleep(self, s):
        self.t += s


class Lab:
    """The routers' BGP sessions, shared by the fake clients."""
    def __init__(self, clock, hold=180):
        self.clock, self.hold, self.calls = clock, hold, []
        self.msgs, self.updown, self.state = {}, {}, {}
        self.drop_after_commit = None      # (router, neighbor): re-established during the watch
        self.silent = False                # no messages arrive after the commit

    def peers(self, name, nbrs, committed):
        out = {}
        for n in nbrs:
            k = (name, n)
            self.msgs.setdefault(k, 100)
            self.updown.setdefault(k, 1796491568.869046)
            if not (self.silent and committed):
                self.msgs[k] += 1
            ud = self.updown[k]
            if committed and self.drop_after_commit == k:
                ud = self.clock.now() + 5.0
            out[n] = {"peerState": self.state.get(k, "Established"), "upDownTime": ud + 0.000001,
                      "msgReceived": self.msgs[k]}
        return out


class Client:
    def __init__(self, name, lab, asn, **over):
        self.device, self.lab, self.asn = name, lab, asn
        self.nbrs = sorted(ep["peer"]["source_ip"]["host"] for ri in sot(name)["bgp_routing_instances"]
                           for ep in ri["endpoints"])
        mine = sorted(ep["peer"]["source_ip"]["host"] for ri in sot(name)["bgp_routing_instances"]
                      for ep in ri["endpoints"] if ep["secret"]["name"] == f"lab-bgp-as{asn}")
        local = sot(name)["bgp_routing_instances"][0]["autonomous_system"]["asn"]
        self.r = {"precheck": G, "certificate": G, "wait_ready": G, "confirm": G, "rollback": G, "abort": G,
                  "load": {"status": GREEN, "session": f"napalm_{name}", "diff": key_diff(local, mine)},
                  "commit": None}
        self.r.update(over)
        self.committed = False
        self.snaps = 0

    def _do(self, what, *a):
        self.lab.calls.append((self.device, what, self.lab.clock.now()))
        return self.r[what]

    def precheck(self): return self._do("precheck")
    def certificate(self): return self._do("certificate")
    def postprocessed_config(self): return f"hostname {self.device}\nend\n"
    def load(self, config): return self._do("load")
    def wait_ready(self, phase, wait_s, lab_tls=False): return self._do("wait_ready")
    def abort(self, s): return self._do("abort")

    def commit(self, s, timer):
        self.timer = timer
        r = self._do("commit")
        if r is None:
            self.committed = True
            return {"status": GREEN, "deadline_monotonic": self.lab.clock.now() + timer, "deadline_utc": "T"}
        return r

    def confirm(self, s, d):
        r = self._do("confirm")
        return r

    def rollback(self, s, wait_s=0):
        r = self._do("rollback")
        self.committed = False
        return r

    def snapshot(self, phase=None):
        self.snaps += 1
        return {"sha256": "same", "lines": 300}

    def collect(self, phase, commands, fmt="json"):
        cmd = commands[0]
        if cmd.startswith("show ip bgp neighbors"):
            return {"ok": True, "results": [{"output": f"  Hold time is {self.lab.hold}, keepalive interval is 60 seconds"}]}
        if cmd == "show ip bgp summary":
            return {"ok": True, "results": [{"vrfs": {"default": {"peers": self.lab.peers(
                self.device, self.nbrs, self.committed)}}}]}
        raise AssertionError(cmd)


class Intent:
    def __init__(self, status=None):
        self.status = status or {}
    def sotagg(self, name):
        s = sot(name)
        if name in self.status:
            s["status"] = {"name": self.status[name]}
        return s
    def golden_check(self, d): return True, "equals"
    def intended_hash(self, d): return "h1"
    def template_commit(self): return "abc"


class Store:
    def __init__(self):
        self.saved = []
    def ready(self): return None
    def save(self, rec): self.saved.append(json.loads(json.dumps(rec.data))); return {"file": "f", "pushed": True}


box = {}


@pytest.fixture(autouse=True)
def run_id(monkeypatch):
    real = runrecord.RunRecord.__init__

    def init(self, *a, **k):
        real(self, *a, **k)
        box["id"] = self.data["run_id"]
    monkeypatch.setattr(runrecord.RunRecord, "__init__", init)


@pytest.fixture
def clock(monkeypatch):
    c = Clock()
    monkeypatch.setattr(rekey, "_now", c.now)
    monkeypatch.setattr(rekey, "_sleep", c.sleep)
    return c


def go(tmp_path, clock, asn=65001, typed="RUNID", verify=None, over=None, lab=None, intent=None, marker=False):
    rot = tmp_path / "rotations"
    rot.mkdir(exist_ok=True)
    if marker:
        (rot / f"as{asn}").write_text("version 1 -> 2\n")
    lab = lab or Lab(clock)
    clients = {}

    def factory(name):
        clients[name] = Client(name, lab, asn, **(over or {}).get(name, {}))
        return clients[name]
    verify = verify or (lambda c, r, d: {"ok": True, "status": GREEN, "checks": []})
    out = []
    rec = rekey.run_rekey(asn, factory, intent or Intent(), Store(), verify, lambda: ROUTERS,
                          read=lambda p: box["id"] if typed == "RUNID" else typed, write=out.append,
                          lock_root=tmp_path, rotation_root=rot)
    return rec, clients, lab, out


def did(lab, what):
    return [n for n, w, _ in lab.calls if w == what]


# ---------- who holds a key, and in what order ----------

def test_holders_of_a_branch_key_come_from_nautobot_and_branch_goes_first():
    h = rekey.holders(65001, ROUTERS, sot)
    assert rekey.order(h) == ["br1-rtr-01", "dc-core-02", "dc-core-01"]
    assert h["br1-rtr-01"]["neighbors"] == ["10.1.1.0", "10.1.1.2"]
    assert h["dc-core-01"]["neighbors"] == ["10.1.1.1"] and h["dc-core-02"]["neighbors"] == ["10.1.1.3"]


def test_holders_of_the_core_key_are_the_two_cores_core_01_last():
    h = rekey.holders(65000, ROUTERS, sot)
    assert rekey.order(h) == ["dc-core-02", "dc-core-01"]
    assert h["dc-core-01"]["neighbors"] == ["10.0.0.2"] and h["dc-core-02"]["neighbors"] == ["10.0.0.1"]


# ---------- the run ----------

def test_rotation_is_committed_back_to_back_watched_past_the_hold_time_and_confirmed(tmp_path, clock):
    rec, clients, lab, _ = go(tmp_path, clock)
    d = rec.data
    assert d["outcome"] == "confirmed", d.get("reason")
    assert did(lab, "commit") == ["br1-rtr-01", "dc-core-02", "dc-core-01"]
    assert did(lab, "confirm") == ["br1-rtr-01", "dc-core-02", "dc-core-01"]
    assert not did(lab, "rollback")
    assert d["timer_s"] == 240 and all(c.timer == 240 for c in clients.values())   # 180 + 20 + 40
    commit_t = [t for _, w, t in lab.calls if w == "commit"]
    confirm_t = [t for _, w, t in lab.calls if w == "confirm"]
    assert max(commit_t) - min(commit_t) < 1                  # back to back
    assert min(confirm_t) - max(commit_t) >= 200              # not before the hold time + 20 s
    assert d["key_changes"]["br1-rtr-01"] == ["10.1.1.0", "10.1.1.2"]
    assert all(v >= 2 for v in d["watch"]["messages_received_rise"].values())


def test_core_key_uses_the_ibgp_hold_time_and_the_usual_timer(tmp_path, clock):
    rec, _, lab, _ = go(tmp_path, clock, asn=65000, lab=Lab(clock, hold=9))
    assert rec.data["outcome"] == "confirmed" and rec.data["timer_s"] == 120 and rec.data["watch_s"] == 29
    assert did(lab, "commit") == ["dc-core-02", "dc-core-01"]


def test_as65005_is_not_rotated(tmp_path, clock):
    rec, clients, _, _ = go(tmp_path, clock, asn=65005)
    assert rec.data["outcome"] == "refused" and not clients


def test_no_key_change_in_the_diffs_means_no_change_and_every_session_aborted(tmp_path, clock):
    over = {n: {"load": {"status": GREEN, "session": "s", "diff": key_diff(65000, [])}} for n in ROUTERS}
    rec, _, lab, _ = go(tmp_path, clock, over=over)
    assert rec.data["outcome"] == "no change" and "--rotate as65001" in rec.data["reason"]
    assert not did(lab, "commit") and sorted(did(lab, "abort")) == ["br1-rtr-01", "dc-core-01", "dc-core-02"]


def test_a_diff_with_more_than_the_keys_is_refused_before_anything_is_committed(tmp_path, clock):
    extra = " interface Ethernet3\n+   description changed\n"
    over = {"dc-core-02": {"load": {"status": GREEN, "session": "s", "diff": key_diff(65000, ["10.1.1.3"], extra)}}}
    rec, _, lab, _ = go(tmp_path, clock, over=over)
    assert rec.data["outcome"] == "refused" and "dc-core-02" in rec.data["reason"]
    assert not did(lab, "commit") and "dc-core-02" in did(lab, "abort")


def test_management0_lldp_lines_and_reencoded_keys_are_allowed_in_the_diff(tmp_path, clock):
    extra = " interface Management0\n+   no lldp transmit\n+   no lldp receive\n"
    over = {"dc-core-01": {"load": {"status": GREEN, "session": "s", "diff": key_diff(65000, ["10.1.1.1"], extra)}}}
    rec, _, _, _ = go(tmp_path, clock, over=over)
    assert rec.data["outcome"] == "confirmed", rec.data.get("reason")


def test_a_key_changing_on_one_end_only_is_refused(tmp_path, clock):
    over = {"dc-core-01": {"load": {"status": GREEN, "session": "s", "diff": key_diff(65000, [])}}}
    rec, _, lab, _ = go(tmp_path, clock, over=over)
    assert rec.data["outcome"] == "refused" and "dc-core-01 10.1.1.1" in rec.data["reason"]
    assert not did(lab, "commit")


def test_wrong_run_id_cancels_and_commits_nothing(tmp_path, clock):
    rec, _, lab, _ = go(tmp_path, clock, typed="no")
    assert rec.data["outcome"] == "cancelled" and not did(lab, "commit") and len(did(lab, "abort")) == 3


def test_a_router_not_active_is_refused(tmp_path, clock):
    rec, _, lab, _ = go(tmp_path, clock, intent=Intent({"dc-core-02": "Staged"}))
    assert rec.data["outcome"] == "refused" and "dc-core-02" in rec.data["reason"] and not lab.calls


def test_a_session_down_before_the_change_is_refused(tmp_path, clock):
    lab = Lab(clock)
    lab.state[("dc-core-01", "10.1.1.1")] = "Active"
    rec, _, lab, _ = go(tmp_path, clock, lab=lab)
    assert rec.data["outcome"] == "refused" and "not Established" in rec.data["reason"] and not did(lab, "commit")


def test_a_session_re_established_during_the_watch_rolls_every_router_back(tmp_path, clock):
    lab = Lab(clock)
    lab.drop_after_commit = ("dc-core-01", "10.1.1.1")
    rec, _, lab, _ = go(tmp_path, clock, lab=lab)
    d = rec.data
    assert d["outcome"] == "rolled back" and "re-established" in d["reason"]
    assert did(lab, "rollback") == ["br1-rtr-01", "dc-core-02", "dc-core-01"] and not did(lab, "confirm")
    rb = [t for _, w, t in lab.calls if w == "rollback"]
    assert max(rb) - min(rb) < 1                              # back to back too
    assert "Vault still holds the NEW key for as65001" in d["reason"] and "kv rollback" in d["reason"]


def test_too_few_messages_under_the_new_key_rolls_back(tmp_path, clock):
    lab = Lab(clock)
    lab.silent = True
    rec, _, lab, _ = go(tmp_path, clock, lab=lab)
    assert rec.data["outcome"] == "rolled back" and "too few messages" in rec.data["reason"]
    assert len(did(lab, "rollback")) == 3


def test_red_verification_on_one_router_rolls_all_back(tmp_path, clock):
    def verify(c, r, d):
        ok = c.device != "dc-core-01"
        return {"ok": ok, "status": GREEN if ok else RED, "checks": []}
    rec, _, lab, _ = go(tmp_path, clock, verify=verify)
    assert rec.data["outcome"] == "rolled back" and "dc-core-01" in rec.data["reason"]
    assert did(lab, "rollback") == ["br1-rtr-01", "dc-core-02", "dc-core-01"]


def test_failed_commit_on_the_second_router_stops_and_rolls_back_the_first(tmp_path, clock):
    over = {"dc-core-02": {"commit": {"status": RED, "checks": []}}}
    rec, _, lab, _ = go(tmp_path, clock, over=over)
    assert rec.data["outcome"] == "failed" and "dc-core-02" in rec.data["reason"]
    assert did(lab, "commit") == ["br1-rtr-01", "dc-core-02"]        # dc-core-01 never committed
    assert did(lab, "rollback") == ["br1-rtr-01", "dc-core-02"] and "dc-core-01" in did(lab, "abort")


def test_failed_confirm_names_the_repair(tmp_path, clock):
    over = {"dc-core-01": {"confirm": {"status": RED, "checks": []}}}
    rec, _, lab, _ = go(tmp_path, clock, over=over)
    assert rec.data["outcome"] == "failed" and "--bgp-key" in rec.data["reason"]
    assert did(lab, "rollback") == ["dc-core-01"]                    # the confirmed two are kept


def test_a_locked_router_is_refused(tmp_path, clock):
    (tmp_path / "dc-core-02.lock").write_text("other run\n")
    rec, _, lab, _ = go(tmp_path, clock)
    assert rec.data["outcome"] == "refused" and "locked" in rec.data["reason"] and not lab.calls
    assert not (tmp_path / "br1-rtr-01.lock").exists()                # locks taken are released


# ---------- the diff parser and the push guard ----------

def test_a_new_neighbor_is_not_a_key_change():
    diff = "router bgp 65000\n+   neighbor 10.5.1.1 password 7 <redacted>\n"
    assert keydiff.password_changes(diff) == set()


def test_key_change_pairs_are_found_under_router_bgp_only():
    diff = key_diff(65001, ["10.1.1.0"])
    assert keydiff.password_changes(diff) == {"10.1.1.0"}
    changed, outside = keydiff.scope(diff, {"10.1.1.0"})
    assert changed == {"10.1.1.0"} and outside == []
    changed, outside = keydiff.scope(diff, {"10.1.1.2"})
    assert changed == set() and len(outside) == 2


class PushClient:
    def __init__(self, diff):
        self.device, self.status, self.calls = "br1-rtr-01", "Active", []
        self.diff = diff
    def precheck(self): return G
    def certificate(self): return G
    def snapshot(self, phase=None): return {"sha256": "same", "lines": 1}
    def postprocessed_config(self): return "x"
    def load(self, config): return {"status": GREEN, "session": "s", "diff": self.diff,
                                    "summary": {"added": 1, "removed": 1, "sections": ["router bgp 65001"]}}
    def commit(self, s, t):
        self.calls.append("commit")
        return {"status": GREEN, "deadline_monotonic": 10 ** 9}
    def wait_ready(self, *a, **k): return G
    def confirm(self, s, d): self.calls.append("confirm"); return G
    def rollback(self, s, wait_s=0): self.calls.append("rollback"); return G
    def abort(self, s): self.calls.append("abort"); return G


def push(tmp_path, allow):
    client = PushClient(key_diff(65001, ["10.1.1.0"]))
    intent = SimpleNamespace(golden_check=lambda d: (True, "ok"), intended_hash=lambda d: "h",
                             template_commit=lambda: "abc", set_status=lambda d, s: s)
    rec = workflow.run_change("br1-rtr-01", lambda d: client, intent, Store(),
                              lambda c, r, d: {"ok": True, "status": GREEN, "checks": []},
                              read=lambda p: box["id"], write=lambda *a: None, lock_root=tmp_path,
                              allow_bgp_key=allow)
    return rec, client


def test_push_refuses_to_change_an_existing_bgp_key(tmp_path):
    rec, client = push(tmp_path, allow=False)
    assert rec.data["outcome"] == "refused" and "orchestrator rekey" in rec.data["reason"]
    assert "commit" not in client.calls and "abort" in client.calls


def test_push_with_bgp_key_repairs_a_router_and_records_the_override(tmp_path):
    rec, client = push(tmp_path, allow=True)
    assert rec.data["outcome"] == "confirmed" and rec.data["bgp_key_override"] == ["10.1.1.0"]


def test_both_context_forms_read_the_key_lines_under_router_bgp():
    for ctx in (" ", ""):
        diff = key_diff(65001, ["10.1.1.0", "10.1.1.2"], context=ctx)
        assert keydiff.scope(diff, {"10.1.1.0", "10.1.1.2"}) == ({"10.1.1.0", "10.1.1.2"}, []), repr(ctx)


def test_the_br1_diff_that_was_refused_on_2026_12_06_is_in_scope():
    """The shape of br1's first live rekey diff (R20261206T184744Z-as65001-d6cc): NTP's key line
    is the last top-level line before ' router bgp 65001', which the parser then missed."""
    diff = ("-tacacs-server key 7 <redacted>\n+tacacs-server key 7 <redacted>\n"
            "-ntp authentication-key 2 sha1 7 <redacted>\n+ntp authentication-key 2 sha1 7 <redacted>\n"
            " router bgp 65001\n"
            "-   neighbor 10.1.1.0 password 7 <redacted>\n+   neighbor 10.1.1.0 password 7 <redacted>\n"
            "    neighbor 10.1.1.0 send-community\n"
            "-   neighbor 10.1.1.2 password 7 <redacted>\n+   neighbor 10.1.1.2 password 7 <redacted>\n")
    assert keydiff.scope(diff, {"10.1.1.0", "10.1.1.2"}) == ({"10.1.1.0", "10.1.1.2"}, [])


def test_a_refused_run_keeps_the_diff_that_caused_it(tmp_path, clock):
    extra = " interface Ethernet3\n+   description changed\n"
    over = {"dc-core-02": {"load": {"status": GREEN, "session": "s", "diff": key_diff(65000, ["10.1.1.3"], extra)}}}
    rec, _, _, _ = go(tmp_path, clock, over=over)
    assert "description changed" in rec.data["diffs"]["dc-core-02"]


# ---------- one AS at a time ----------

def test_a_confirmed_run_clears_its_rotation_marker(tmp_path, clock):
    rec, _, _, _ = go(tmp_path, clock, marker=True)
    assert rec.data["outcome"] == "confirmed" and not (tmp_path / "rotations" / "as65001").exists()


def test_no_change_clears_the_marker_too(tmp_path, clock):
    over = {n: {"load": {"status": GREEN, "session": "s", "diff": key_diff(65000, [])}} for n in ROUTERS}
    rec, _, _, _ = go(tmp_path, clock, over=over, marker=True)
    assert rec.data["outcome"] == "no change" and not (tmp_path / "rotations" / "as65001").exists()


def test_a_rolled_back_run_keeps_the_marker(tmp_path, clock):
    lab = Lab(clock)
    lab.silent = True
    rec, _, _, _ = go(tmp_path, clock, lab=lab, marker=True)
    assert rec.data["outcome"] == "rolled back" and (tmp_path / "rotations" / "as65001").exists()


def test_another_rotated_key_in_a_core_diff_names_the_cause(tmp_path, clock):
    """2026-12-06: four keys rotated at once; each core's diff held the other ASes' keys."""
    other = "-   neighbor 10.3.1.3 password 7 <redacted>\n+   neighbor 10.3.1.3 password 7 <redacted>\n"
    over = {"dc-core-02": {"load": {"status": GREEN, "session": "s",
                                    "diff": key_diff(65000, ["10.1.1.3"]) + other}}}
    rec, _, lab, _ = go(tmp_path, clock, over=over)
    assert rec.data["outcome"] == "refused" and "10.3.1.3" in rec.data["reason"]
    assert "One AS at a time" in rec.data["reason"] and not did(lab, "commit")


class HashIntent(Intent):
    """intended_config with one secret reference: the fake client's config is 'hostname <router>'."""
    def intended_config(self, d):
        return '{{ "lab-x" | get_secret_by_secret_group_name("key") }}\nend\n'


def test_a_rekey_records_each_routers_secret_hashes_never_a_value(tmp_path, clock):
    """docs/07 M11, I6: the hash of what each router was sent (here the whole first line)."""
    from executor import secrethash
    rec, *_ = go(tmp_path, clock, intent=HashIntent())
    assert rec.data["outcome"] == "confirmed", rec.data.get("reason")
    assert rec.data["secrets"] == {n: {"lab-x/key": secrethash.digest(f"hostname {n}")}
                                   for n in ["br1-rtr-01", "dc-core-01", "dc-core-02"]}


def test_a_rekey_without_hashes_goes_on_and_says_so(tmp_path, clock):
    rec, *_ = go(tmp_path, clock)              # this Intent has no intended_config
    assert rec.data["outcome"] == "confirmed"
    assert any(s["name"].endswith("secret hashes") and s["status"] == "grey" for s in rec.data["steps"])
