"""Load and diff (design doc §4.7 step 4) with NAPALM and eAPI replaced by simulations.

The simulated driver behaves like NAPALM 5.2.0's EOS driver where it matters:
close() aborts a session that is still recorded on the driver.
"""

import json

import pytest

from executor import candidate as cand
from executor import eapi
from executor.accounts import EXECUTOR, LOCAL, Account
from executor.inventory import Router, nornir_for

ACCOUNTS = {LOCAL: Account("breakglass", "x"), EXECUTOR: Account("svc-executor", "y")}
SECRET = "Sup3rS3cretKeyValue0123456789abc"
INTENDED = f"""hostname br1-rtr-01
username breakglass privilege 15 role network-admin secret sha512 $6$abc$def
!
tacacs-server key 0 {SECRET}
!
router bgp 65001
   neighbor 10.1.1.0 password 0 {SECRET}
!
end
"""
# What EOS shows for the same config: keys as type 7
EOS_VERSION = INTENDED.replace(f"key 0 {SECRET}", "key 7 0A1B2C3D").replace(f"password 0 {SECRET}", "password 7 0E0F1011")
DIFF = """--- system:/running-config
+++ session:/napalm_1-session-config
@@ -1,3 +1,8 @@
 hostname br1-rtr-01
+!
+tacacs-server key 7 0A1B2C3D
-aaa authorization exec default local
+aaa authorization exec default group LAB-TACACS local
 router bgp 65001
+   neighbor 10.1.1.0 password 7 0E0F1011
"""


class FakeDriver:
    def __init__(self, loaded=EOS_VERSION, diff=DIFF, load_error=None):
        self.loaded, self.diff, self.load_error = loaded, diff, load_error
        self.config_session = None
        self.aborted, self.closed = [], False

    def load_replace_candidate(self, config):
        if self.load_error:
            raise self.load_error
        self.config_session = "napalm_1"
        self.got = config

    def compare_config(self):
        return self.diff

    def discard_config(self):
        if self.config_session:
            self.aborted.append(self.config_session)
            self.config_session = None

    def close(self):
        self.discard_config()   # NAPALM's EOS close() runs discard_config()
        self.closed = True


class Box:
    """Holds the simulated router state for one test."""

    def __init__(self, driver):
        self.driver = driver

    def eapi(self, ip, account, commands, status, fmt="json"):
        cmd = commands[0]
        if cmd.startswith("show session-config named "):
            return [{"output": "! Command: show session-config named napalm_1\n"
                               "! device: br1-rtr-01 (cEOSLab, EOS-4.34.0F-41661064.4340F (engineering build))\n"
                               + self.driver.loaded}]
        if cmd == "show configuration sessions detail":
            state = "pending" if self.driver.config_session or not self.driver.aborted else "aborted"
            return [{"sessions": {"napalm_1": {"state": state}}}]
        raise AssertionError(cmd)


def run(monkeypatch, driver, keep=False, status="Staged"):
    box = Box(driver)
    monkeypatch.setattr(cand, "open_driver", lambda ip, account, st: driver)
    monkeypatch.setattr(eapi, "run", box.eapi)
    nr = nornir_for([Router("br1-rtr-01", "10.255.1.1", status, {})])
    res = nr.run(task=cand.load_and_diff, accounts=ACCOUNTS, config=INTENDED, keep=keep)["br1-rtr-01"]
    assert res.exception is None, res.exception
    return res[0].result


def states(ev):
    return {c["check"]: c["status"] for c in ev["checks"]}


def test_dry_run_loads_reads_back_diffs_and_aborts(monkeypatch):
    d = FakeDriver()
    ev = run(monkeypatch, d)
    assert states(ev) == {"loaded": "green", "diff": "green", "aborted": "green"}, ev["checks"]
    assert d.aborted == ["napalm_1"] and d.closed and ev["session"] is None
    assert ev["summary"] == {"added": 3, "removed": 1,   # the "+!" separator is not counted
                             "sections": ["tacacs-server key 7 <redacted>", "aaa authorization exec default local",
                                          "aaa authorization exec default group LAB-TACACS local", "router bgp 65001"]}


def test_no_secret_reaches_the_evidence(monkeypatch):
    ev = run(monkeypatch, FakeDriver())
    text = json.dumps(ev)
    assert SECRET not in text and "0A1B2C3D" not in text and "0E0F1011" not in text
    assert "tacacs-server key 7 <redacted>" in ev["diff"]


def test_session_that_differs_from_intent_is_red_and_aborted(monkeypatch):
    d = FakeDriver(loaded=EOS_VERSION.replace("router bgp 65001", "router bgp 65999"))
    ev = run(monkeypatch, d)
    assert states(ev)["loaded"] == "red" and ev["status"] == "red"
    assert d.aborted == ["napalm_1"]


def test_keep_leaves_the_session_open_for_approval(monkeypatch):
    d = FakeDriver()
    ev = run(monkeypatch, d, keep=True)
    assert ev["status"] == "green" and ev["session"] == "napalm_1"
    assert d.aborted == [] and d.closed          # closed without aborting
    assert "aborted" not in states(ev)


def test_keep_with_a_bad_load_aborts_and_offers_nothing_to_approve(monkeypatch):
    d = FakeDriver(loaded=EOS_VERSION.replace("hostname br1-rtr-01", "hostname other"))
    ev = run(monkeypatch, d, keep=True)
    assert ev["status"] == "red" and ev["session"] is None and d.aborted == ["napalm_1"]
    assert states(ev)["aborted"] == "green"


def test_rejected_line_is_red_and_redacted(monkeypatch):
    err = RuntimeError(f"CLI command 4 of 9 'tacacs-server key 0 {SECRET}' failed: invalid command")
    ev = run(monkeypatch, FakeDriver(load_error=err))
    assert states(ev)["load"] == "red" and SECRET not in json.dumps(ev)


def test_empty_diff_is_green_with_a_note(monkeypatch):
    ev = run(monkeypatch, FakeDriver(diff=""))
    assert ev["status"] == "green" and "already matches" in ev["checks"][1]["detail"]


@pytest.mark.parametrize("line", [
    f"tacacs-server key 0 {SECRET}", "tacacs-server key 7 0A1B2C3D",
    f"ntp authentication-key 1 sha1 0 {SECRET}", "ntp authentication-key 1 sha1 7 0A1B2C3D",
    f"   neighbor 10.1.1.0 password 0 {SECRET}", "   neighbor 10.1.1.0 password 7 0E0F1011",
    "username breakglass privilege 15 role network-admin secret sha512 $6$salt$hashvalue",
])
def test_every_secret_kind_is_redacted(line):
    out = cand.redact(line)
    assert out.endswith("<redacted>") and SECRET not in out and "0A1B2C3D" not in out and "$6$" not in out


def test_redaction_matches_every_secret_line_the_templates_render():
    # One line per secret reference in tests/expected/*.cfg (as of 2026-12-04)
    import re
    from pathlib import Path
    ref = re.compile(r'\{\{ "[^"]+" \| get_secret_by_secret_group_name\("[^"]+"\) \}\}')
    lines = {l for f in Path("tests/expected").glob("*.cfg") for l in f.read_text().splitlines() if ref.search(l)}
    assert lines
    for l in lines:
        assert cand.redact(ref.sub("VALUE", l)).endswith("<redacted>"), l


def test_comparison_ignores_the_key_type_but_not_the_line():
    assert cand.mask(f"tacacs-server key 0 {SECRET}") == cand.mask("tacacs-server key 7 0A1B2C3D")
    assert cand.mask("   neighbor 10.1.1.0 password 7 X") != cand.mask("   neighbor 10.1.1.1 password 7 X")
    assert cand.mask("username breakglass secret sha512 $6$a$b") == "username breakglass secret sha512 <secret>"


def test_banner_text_belongs_to_the_banner_section():
    # As br1's first-push diff showed it (2026-12-04): the banner text is not indented
    diff = """+banner login
+AUTHORIZED USE ONLY
+This device is part of the NetOps Reference Lab.
+EOF
+!
+management console
+   idle-timeout 5"""
    s = cand.summarize(diff)
    assert s["sections"] == ["banner login", "management console"]
    assert s["added"] == 6


# ---- plan mode (docs/07 M12, J4-J5): merge, then scope and result ----

from pathlib import Path   # noqa: E402

BR4 = (Path(__file__).resolve().parents[2] / "tests" / "expected" / "br4-rtr-01.cfg").read_text()
BR4_DRIFT = BR4.replace("   no lldp transmit\n   no lldp receive\n", "", 1)
PLAN = {"text": "interface Management0\n  no lldp transmit\n  no lldp receive", "feature": "interfaces"}


class MergeDriver(FakeDriver):
    def load_replace_candidate(self, config):
        raise AssertionError("a plan is merged, never a full replace")

    def load_merge_candidate(self, config):
        self.config_session = "napalm_1"
        self.got = config


class MergeBox(Box):
    def eapi(self, ip, account, commands, status, fmt="json"):
        if commands[0] == "show running-config":
            return [{"output": "! Command: show running-config\n" + BR4_DRIFT}]
        return super().eapi(ip, account, commands, status, fmt)


def run_plan(monkeypatch, session_text, keep=True):
    d = MergeDriver(loaded=session_text, diff=" interface Management0\n+   no lldp transmit\n+   no lldp receive\n")
    monkeypatch.setattr(cand, "open_driver", lambda ip, account, st: d)
    monkeypatch.setattr(eapi, "run", MergeBox(d).eapi)
    nr = nornir_for([Router("br4-rtr-01", "10.255.4.1", "Active", {})])
    res = nr.run(task=cand.load_and_diff, accounts=ACCOUNTS, config=BR4, keep=keep, plan=PLAN)["br4-rtr-01"]
    assert res.exception is None, res.exception
    return res[0].result, d


def test_a_plan_is_merged_and_kept_when_scope_and_result_are_green(monkeypatch):
    ev, d = run_plan(monkeypatch, BR4)
    assert d.got == PLAN["text"] and ev["mode"] == "keep merge"
    assert {c["check"]: c["status"] for c in ev["checks"]} == {"scope": "green", "result": "green", "diff": "green"}
    assert ev["session"] == "napalm_1" and d.aborted == []


def test_a_plan_that_spills_into_another_feature_is_aborted(monkeypatch):
    spill = BR4.replace("ntp server", "ntp server vrf MGMT 10.255.100.99 iburst\nntp server", 1)
    ev, d = run_plan(monkeypatch, spill)
    states_ = {c["check"]: c["status"] for c in ev["checks"]}
    assert states_["scope"] == "red" and ev["status"] == "red"
    assert ev["session"] is None and d.aborted == ["napalm_1"]


def test_a_plan_that_leaves_the_feature_short_is_aborted(monkeypatch):
    ev, d = run_plan(monkeypatch, BR4_DRIFT)
    assert {c["check"]: c["status"] for c in ev["checks"]}["result"] == "red"
    assert d.aborted == ["napalm_1"]
