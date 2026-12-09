"""The ten-step workflow (design doc §4.7) with the executor, intent and record store simulated.

Every outcome the orchestrator can reach is driven once, and for each the test checks
what was sent to the router: nothing is committed without approval, and anything
that goes wrong after the commit ends in a rollback.
"""

import json
import time
from types import SimpleNamespace

import pytest

from executor.precheck import GREEN, GREY, RED
from orchestrator import approval, lock, runrecord, workflow

G = {"status": GREEN, "checks": []}


class FakeClient:
    def __init__(self, device, **over):
        self.device, self.status, self.calls = device, "Staged", []
        self.r = {"precheck": G, "certificate": G,
                  "load": {"status": GREEN, "session": "napalm_1", "diff": "+ip routing\n-no ip routing",
                           "summary": {"added": 1, "removed": 1, "sections": ["ip routing", "management ssh"]}},
                  "commit": {"status": GREEN, "deadline_monotonic": time.monotonic() + 300},
                  "confirm": G, "rollback": G, "abort": G, "wait_ready": G}
        self.rollback_wait = None
        self.after_sha = "same"
        self.r.update(over)

    def _do(self, name, *a):
        self.calls.append(name)
        r = self.r[name]
        if isinstance(r, Exception):
            raise r
        return r

    def precheck(self): return self._do("precheck")
    def certificate(self): return self._do("certificate")
    def postprocessed_config(self): return "hostname br1-rtr-01\nend\n"
    def load(self, config): return self._do("load", config)
    def commit(self, s, t): return self._do("commit", s, t)
    def confirm(self, s, d): return self._do("confirm", s, d)
    def rollback(self, s, wait_s=0):
        self.rollback_wait = wait_s
        return self._do("rollback", s)
    def wait_ready(self, phase, wait_s, lab_tls=False):
        self.waits = getattr(self, "waits", []) + [(phase.value, lab_tls)]
        return self._do("wait_ready")
    def abort(self, s): return self._do("abort", s)
    def refresh(self): self.calls.append("refresh"); self.status = "Active"

    def snapshot(self, phase=None):
        self.calls.append("snapshot")
        return {"config": "x", "sha256": "same" if len([c for c in self.calls if c == "snapshot"]) == 1 else self.after_sha,
                "lines": 1}


class Intent:
    def __init__(self, hashes=("h1", "h1"), golden=(True, "equals tests/expected/br1-rtr-01.cfg")):
        self.hashes, self.status, self.golden = list(hashes), None, golden
    def golden_check(self, device): return self.golden
    def intended_hash(self, device): return self.hashes.pop(0) if len(self.hashes) > 1 else self.hashes[0]
    def template_commit(self): return "abc123"
    def set_status(self, device, name): self.status = name; return name


class Store:
    def __init__(self, problem=None):
        self.problem, self.saved = problem, []
    def ready(self): return self.problem
    def save(self, rec): self.saved.append(json.loads(json.dumps(rec.data))); return {"file": "f", "pushed": True}


def ok_verify(client, rec, deadline):
    return {"ok": True, "status": GREEN, "checks": []}


def run(tmp_path, typed="RUNID", verify=ok_verify, intent=None, store=None, rehearse=False, backup=None,
        compliance=None, **over):
    client = FakeClient("br1-rtr-01", **over)
    intent, store = intent or Intent(), store or Store()
    out = []
    rec = workflow.run_change("br1-rtr-01", lambda d: client, intent, store, verify, rehearse=rehearse,
                              read=lambda prompt: typed_for(rec_box, typed),
                              write=out.append, lock_root=tmp_path, backup=backup, compliance=compliance)
    return rec, client, intent, store, out


rec_box = {}


def typed_for(box, typed):
    return box["id"] if typed == "RUNID" else typed


@pytest.fixture(autouse=True)
def capture_run_id(monkeypatch):
    real = runrecord.RunRecord.__init__

    def init(self, *a, **k):
        real(self, *a, **k)
        rec_box["id"] = self.data["run_id"]
    monkeypatch.setattr(runrecord.RunRecord, "__init__", init)


def test_approved_and_verified_change_is_confirmed_and_router_goes_active(tmp_path):
    rec, client, intent, store, out = run(tmp_path)
    assert rec.data["outcome"] == "confirmed", rec.data.get("reason")
    assert client.calls == ["precheck", "certificate", "snapshot", "load", "commit", "wait_ready", "confirm",
                            "refresh", "snapshot"]
    assert intent.status == "Active" and rec.data["approval"]["approved"]
    assert store.saved and store.saved[0]["run_id"] == rec.run_id
    assert not list(tmp_path.glob("*.lock"))   # lock released


def test_wrong_run_id_cancels_and_aborts_the_open_session(tmp_path):
    rec, client, *_ = run(tmp_path, typed="yes")
    assert rec.data["outcome"] == "cancelled"
    assert "commit" not in client.calls and client.calls[-1] == "abort"


def test_intent_changed_after_approval_commits_nothing(tmp_path):
    rec, client, *_ = run(tmp_path, intent=Intent(hashes=("h1", "h2")))
    assert rec.data["outcome"] == "refused" and "intent changed" in rec.data["reason"]
    assert "commit" not in client.calls and "abort" in client.calls


def test_failed_verification_rolls_back(tmp_path):
    rec, client, intent, *_ = run(tmp_path, verify=lambda c, r, d: {"ok": False, "status": RED, "checks": []})
    assert rec.data["outcome"] == "rolled back"
    assert "confirm" not in client.calls and "rollback" in client.calls and intent.status is None
    assert any(s["name"] == "back to previous config" and s["status"] == GREEN for s in rec.data["steps"])


def test_rehearsal_always_rolls_back_even_when_verification_passes(tmp_path):
    rec, client, intent, *_ = run(tmp_path, rehearse=True)
    assert rec.data["outcome"] == "rehearsed" and rec.data["mode"] == "rehearse"
    assert "confirm" not in client.calls and "rollback" in client.calls and intent.status is None


def test_crash_after_the_commit_still_rolls_back(tmp_path):
    def boom(c, r, d):
        raise RuntimeError("verification code bug")
    rec, client, *_ = run(tmp_path, verify=boom)
    assert rec.data["outcome"] == "failed" and "verification code bug" in rec.data["reason"]
    assert "rollback" in client.calls and "confirm" not in client.calls


def test_failed_confirm_rolls_back(tmp_path):
    rec, client, intent, *_ = run(tmp_path, confirm={"status": RED, "checks": []})
    assert rec.data["outcome"] == "failed" and "rollback" in client.calls and intent.status is None


def test_failed_commit_is_cleaned_up(tmp_path):
    rec, client, *_ = run(tmp_path, commit={"status": RED, "checks": []})
    assert rec.data["outcome"] == "failed" and client.calls[-4:] == ["rollback", "wait_ready", "abort", "snapshot"]


def test_red_precheck_touches_nothing(tmp_path):
    rec, client, *_ = run(tmp_path, precheck={"status": RED, "checks": []})
    assert rec.data["outcome"] == "refused" and client.calls == ["precheck"]


def test_missing_certificate_refuses(tmp_path):
    rec, client, *_ = run(tmp_path, certificate={"status": RED, "checks": []})
    assert rec.data["outcome"] == "refused" and "load" not in client.calls


def test_bad_load_refuses_and_leaves_no_session_to_abort(tmp_path):
    rec, client, *_ = run(tmp_path, load={"status": RED, "session": None, "checks": []})
    assert rec.data["outcome"] == "refused" and client.calls[-1] == "load"


def test_no_diff_means_no_change(tmp_path):
    rec, client, *_ = run(tmp_path, load={"status": GREEN, "session": "napalm_1", "diff": "",
                                          "summary": {"added": 0, "removed": 0, "sections": []}})
    assert rec.data["outcome"] == "no change" and "commit" not in client.calls and client.calls[-1] == "abort"


def test_no_run_without_a_place_for_the_record(tmp_path):
    rec, client, *_ = run(tmp_path, store=Store(problem="not a clone"))
    assert rec.data["outcome"] == "refused" and client.calls == []


def test_locked_router_is_refused(tmp_path):
    (tmp_path / "br1-rtr-01.lock").write_text("R-other pid 1\n")
    rec, client, *_ = run(tmp_path)
    assert rec.data["outcome"] == "refused" and "locked" in rec.data["reason"] and client.calls == []
    assert (tmp_path / "br1-rtr-01.lock").exists()   # someone else's lock is never removed


def test_risky_sections_are_flagged_by_kind():
    f = approval.flag(["management api http-commands", "aaa authorization exec default local",
                       "router bgp 65001", "vlan 10", "ip access-list CP-ACL", "username breakglass x"])
    assert f == {"management": ["management api http-commands"],
                 "aaa and accounts": ["aaa authorization exec default local", "username breakglass x"],
                 "routing policy": ["router bgp 65001"], "access lists": ["ip access-list CP-ACL"]}


def test_run_ids_are_unique_and_name_the_router():
    a, b = runrecord.new_run_id("br1-rtr-01"), runrecord.new_run_id("br1-rtr-01")
    assert a != b and "-br1-rtr-01-" in a and a.startswith("R")


def test_lock_is_exclusive(tmp_path):
    with lock.device_lock("br1-rtr-01", "R1", root=tmp_path):
        with pytest.raises(lock.Locked):
            with lock.device_lock("br1-rtr-01", "R2", root=tmp_path):
                pass
    assert not (tmp_path / "br1-rtr-01.lock").exists()


def test_stale_intended_config_is_refused_before_anything_touches_the_router(tmp_path):
    rec, client, *_ = run(tmp_path, intent=Intent(golden=(False, "differs in 52 line(s)")))
    assert rec.data["outcome"] == "refused" and client.calls == []


def test_eapi_not_back_after_the_commit_rolls_back(tmp_path):
    rec, client, *_ = run(tmp_path, wait_ready={"status": GREY, "checks": []})
    assert rec.data["outcome"] == "rolled back" and "confirm" not in client.calls and "rollback" in client.calls


def test_rollback_is_given_time_past_eos_deadline(tmp_path):
    rec, client, *_ = run(tmp_path, rehearse=True)   # deadline is 300 s away in the fake commit
    assert client.rollback_wait > 300


def test_unproven_rollback_is_reported_as_unconfirmed_never_as_rehearsed(tmp_path):
    rec, client, *_ = run(tmp_path, rehearse=True, rollback={"status": GREY, "checks": []})
    assert rec.data["outcome"] == "rollback unconfirmed" and rec.data["outcome_intended"] == "rehearsed"
    assert "EOS rolls a pending commit back by itself" in rec.data["reason"]


def test_rollback_with_a_different_running_config_is_unconfirmed(tmp_path):
    client = FakeClient("br1-rtr-01")
    client.after_sha = "different"
    rec = workflow.run_change("br1-rtr-01", lambda d: client, Intent(), Store(), ok_verify, rehearse=True,
                              read=lambda p: typed_for(rec_box, "RUNID"), write=lambda *a: None, lock_root=tmp_path)
    assert rec.data["outcome"] == "rollback unconfirmed"


def test_a_failed_step_does_not_make_nornir_skip_the_next_one():
    # Rehearsal R20261204T161817Z: after a grey rollback, Nornir skipped the cleanup ("0 hosts selected")
    from nornir.core.task import Result
    from executor.inventory import Router, nornir_for
    from orchestrator.executor_client import ExecutorClient

    client = ExecutorClient.__new__(ExecutorClient)   # no Vault or Nautobot needed
    client.device, client.accounts = "br1-rtr-01", {}
    client.nr = nornir_for([Router("br1-rtr-01", "10.255.1.1", "Staged", {})])

    def bad(task, accounts):
        return Result(host=task.host, result={"status": GREY, "checks": []}, failed=True)

    def good(task, accounts):
        return Result(host=task.host, result={"status": GREEN, "checks": []})

    assert client._run(bad)["status"] == GREY
    assert client._run(good)["status"] == GREEN


def test_after_the_commit_wait_for_the_lab_certificate_and_after_a_rollback_wait_again(tmp_path):
    rec, client, *_ = run(tmp_path, rehearse=True)
    assert client.waits == [("pending", True), ("rolled-back", False)]
    names = [s["name"] for s in rec.data["steps"]]
    assert names.index("eAPI ready after rollback") < names.index("abort open session")


# Backup after a confirmed push (docs/06 B7)

def test_a_confirmed_push_asks_nautobot_for_a_backup_and_records_it(tmp_path):
    asked = []
    rec, client, intent, store, out = run(
        tmp_path, backup=lambda d: asked.append(d) or {"status": "green", "detail": "commit abc1234"})
    assert rec.data["outcome"] == "confirmed"
    assert asked == ["br1-rtr-01"]
    assert store.saved[0]["backup"] == {"status": "green", "detail": "commit abc1234"}
    assert any(line.startswith("Backup: green") for line in out)


def test_a_failed_backup_never_changes_a_confirmed_push(tmp_path):
    rec, *_ = run(tmp_path, backup=lambda d: {"status": "red", "detail": "job FAILURE"})
    assert rec.data["outcome"] == "confirmed" and rec.data["backup"]["status"] == "red"


@pytest.mark.parametrize("kw", [
    {"verify": lambda c, r, d: {"ok": False, "status": RED, "checks": []}},   # rolled back
    {"rehearse": True},                                                       # rehearsed
    {"typed": "no"},                                                          # cancelled
])
def test_no_backup_is_asked_for_unless_the_push_is_confirmed(tmp_path, kw):
    asked = []
    rec, *_ = run(tmp_path, backup=lambda d: asked.append(d) or {"status": "green"}, **kw)
    assert rec.data["outcome"] != "confirmed" and asked == [] and "backup" not in rec.data


# Compliance after the backup (docs/07 M7, step g, G3)

def test_compliance_follows_the_backup_and_is_recorded(tmp_path):
    calls = []
    rec, client, intent, store, out = run(
        tmp_path,
        backup=lambda d: calls.append(("backup", d)) or {"status": "green", "detail": "commit abc1234"},
        compliance=lambda d, backup: calls.append(("compliance", d, backup["status"]))
        or {"status": "red", "red_features": ["interfaces"], "detail": "non-compliant: interfaces"})
    assert calls == [("backup", "br1-rtr-01"), ("compliance", "br1-rtr-01", "green")]
    assert rec.data["outcome"] == "confirmed"
    assert store.saved[0]["compliance"]["red_features"] == ["interfaces"]
    assert any(line.startswith("Compliance: red") for line in out)


@pytest.mark.parametrize("kw", [
    {"verify": lambda c, r, d: {"ok": False, "status": RED, "checks": []}},   # rolled back
    {"rehearse": True},                                                       # rehearsed
])
def test_no_compliance_unless_the_push_is_confirmed(tmp_path, kw):
    asked = []
    rec, *_ = run(tmp_path, backup=lambda d: {"status": "green"},
                  compliance=lambda d, backup: asked.append(d) or {"status": "green"}, **kw)
    assert asked == [] and "compliance" not in rec.data


# ---- docs/07 M11, I1-I5: per-secret hashes and the re-encoded-keys case ----

from pathlib import Path   # noqa: E402

from executor import secrethash   # noqa: E402

INTENDED = (Path(__file__).resolve().parents[2] / "tests" / "expected" / "br1-rtr-01.cfg").read_text()
VALUES = {"lab-tacacs/key": "t" * 30, "lab-ntp/key": "n" * 20,
          "lab-bgp-as65001/password": "b" * 32,
          "lab-local-account/secret": "$6$s$" + "h" * 20}
KEYS_ONLY = ("-tacacs-server key 7 <redacted>\n+tacacs-server key 7 <redacted>\n"
             "-ntp authentication-key 2 sha1 7 <redacted>\n+ntp authentication-key 2 sha1 7 <redacted>\n")
LOAD_KEYS = {"status": GREEN, "session": "napalm_1", "diff": KEYS_ONLY,
             "summary": {"added": 2, "removed": 2, "sections": ["tacacs-server key 7 <redacted>",
                                                              "ntp authentication-key 2 sha1 7 <redacted>"]}}


def post(values=VALUES):
    return secrethash.REF.sub(lambda m: values[f"{m['group']}/{m['field']}"], INTENDED)


class KeyClient(FakeClient):
    def __init__(self, device, values=VALUES, **over):
        super().__init__(device, **over)
        self.values = values
    def postprocessed_config(self): return post(self.values)


class KeyIntent(Intent):
    def __init__(self, fail=False, **kw):
        super().__init__(**kw)
        self.fail = fail
    def intended_config(self, device):
        if self.fail:
            raise ValueError("Nautobot unreachable")
        return INTENDED


class KeyStore(Store):
    def __init__(self, last=None):
        super().__init__()
        self.last = last
    def last_confirmed(self, device): return self.last


def baseline(values=VALUES, after="same"):
    return {"run_id": "R20261208T100000Z-br1-rtr-01-aaaa", "mode": "push", "outcome": "confirmed",
            "secrets": {k: secrethash.digest(v) for k, v in values.items()}, "snapshot_after": {"sha256": after}}


def run_keys(tmp_path, client_values=VALUES, last=None, load=LOAD_KEYS, intent=None):
    client = KeyClient("br1-rtr-01", values=client_values, load=load)
    store, out = KeyStore(last), []
    rec = workflow.run_change("br1-rtr-01", lambda d: client, intent or KeyIntent(), store, ok_verify,
                              read=lambda prompt: rec_box["id"], write=out.append, lock_root=tmp_path)
    return rec, client, store, out


def test_reencoded_keys_with_the_same_secret_on_an_unchanged_router_end_no_change(tmp_path):
    rec, client, store, out = run_keys(tmp_path, last=baseline())
    assert rec.data["outcome"] == "no change"
    assert rec.data["reason"].startswith("re-encoded, same secret")
    assert "commit" not in client.calls and client.calls[-1] == "abort"
    assert sorted(rec.data["secrets"]) == sorted(VALUES)
    assert {e["verdict"] for e in rec.data["secret_lines"]} == {secrethash.SAME}
    assert rec.data["secrets_compared_with"] == "R20261208T100000Z-br1-rtr-01-aaaa"
    assert any(o.startswith("Key line: tacacs-server key") for o in out)
    saved = json.dumps(store.saved)
    assert not any(v in saved for v in VALUES.values())     # never a value in the record


def test_same_secrets_but_the_router_changed_since_that_push_still_pushes(tmp_path):
    rec, client, *_ = run_keys(tmp_path, last=baseline(after="different"))
    assert rec.data["outcome"] == "confirmed" and "commit" in client.calls
    assert any(s["name"] == "re-encoded keys only" and "goes ahead" in s["detail"] for s in rec.data["steps"])


def test_no_earlier_hash_pushes_and_labels_the_lines(tmp_path):
    rec, client, store, out = run_keys(tmp_path, last={"run_id": "R0", "secrets": None})
    assert rec.data["outcome"] == "confirmed"
    assert {e["verdict"] for e in rec.data["secret_lines"]} == {secrethash.NO_EARLIER}
    assert rec.data["secrets_compared_with"] is None
    assert "Key line: ntp authentication-key 2 sha1 <secret> [lab-ntp/key]: no earlier hash" in out


def test_a_changed_secret_is_pushed(tmp_path):
    rec, client, *_ = run_keys(tmp_path, client_values={**VALUES, "lab-tacacs/key": "u" * 30},
                               last=baseline())
    assert rec.data["outcome"] == "confirmed"
    assert {e["secret"]: e["verdict"] for e in rec.data["secret_lines"]}["lab-tacacs/key"] == secrethash.CHANGED


def test_other_lines_in_the_diff_are_pushed_with_the_keys_labelled(tmp_path):
    load = {**LOAD_KEYS, "diff": KEYS_ONLY + " interface Management0\n+   no lldp transmit\n+   no lldp receive\n"}
    rec, client, *_ = run_keys(tmp_path, last=baseline(), load=load)
    assert rec.data["outcome"] == "confirmed"
    assert {e["verdict"] for e in rec.data["secret_lines"]} == {secrethash.SAME}


def test_hashes_not_available_never_stop_a_push(tmp_path):
    rec, client, *_ = run_keys(tmp_path, last=baseline(), intent=KeyIntent(fail=True))
    assert rec.data["outcome"] == "confirmed"
    assert any(s["name"] == "secret hashes" and s["status"] == GREY for s in rec.data["steps"])
    assert "secrets" not in rec.data


def test_an_empty_diff_still_records_the_hashes(tmp_path):
    rec, client, *_ = run_keys(tmp_path, last=baseline(), load={**LOAD_KEYS, "diff": "", "summary": None})
    assert rec.data["outcome"] == "no change" and "already matches" in rec.data["reason"]
    assert sorted(rec.data["secrets"]) == sorted(VALUES)
