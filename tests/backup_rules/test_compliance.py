"""Offline tests for step g's compliance pieces (docs/07 M7, G1-G2).

  - nautobot/setup/compliance_rules.py maps compliance/arista_eos.yml onto Golden Config's API
    bodies (features, rules, the remediation setting), and its plan/apply logic against a fake API;
  - tests/check_compliance_local.py compares as Golden Config 3.1.0 does: a backup made by the
    Config Replace rules from a simulated running config (test_backup_rules.py's simulation) is
    compliant in every feature, a boot drift on br4's Management0 is red in `interfaces` only, and
    a line EOS might add by itself shows as a blind spot.
"""

import importlib.util
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
EXPECTED = ROOT / "tests" / "expected"
ROUTERS = sorted(p.stem for p in EXPECTED.glob("*.cfg"))


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


compliance_rules = _load("compliance_rules", ROOT / "nautobot" / "setup" / "compliance_rules.py")
local = _load("check_compliance_local", ROOT / "tests" / "check_compliance_local.py")
backup_sim = _load("test_backup_rules_sim", ROOT / "tests" / "backup_rules" / "test_backup_rules.py")

RULES = yaml.safe_load((ROOT / "compliance" / "arista_eos.yml").read_text())
FEATURES = local.features_of(RULES)
OS = RULES["platform"]


# ---- G1: the mapping onto Golden Config ----

def test_one_feature_and_one_rule_per_yaml_feature():
    features, rules, remediation = compliance_rules.wanted(RULES)
    names = [f["name"] for f in RULES["features"]]
    assert [f["name"] for f in features] == names
    assert [f["slug"] for f in features] == names
    assert [r["feature_name"] for r in rules] == names
    assert len(names) == 9
    assert remediation == {"platform_name": "arista_eos", "remediation_type": "hierconfig", "remediation_options": {}}


def test_rule_fields_follow_the_file():
    _, rules, _ = compliance_rules.wanted(RULES)
    by_name = {r["feature_name"]: r for r in rules}
    for f in RULES["features"]:
        r = by_name[f["name"]]
        assert r["match_config"].splitlines() == f["match"]
        assert r["config_ordered"] is f["ordered"] and r["config_remediation"] is f["remediation"]
        assert r["config_type"] == "cli" and r["custom_compliance"] is False
        assert r["platform_name"] == "arista_eos"
        assert len(r["description"]) <= 200


class FakeAPI:
    """Just enough of Nautobot's REST API for sync(): lists, create, update. Records writes."""

    def __init__(self, features=(), rules=(), remediation=()):
        self.data = {"compliance-feature": list(features), "compliance-rule": list(rules),
                     "remediation-setting": list(remediation)}
        self.writes = []
        self._n = 0

    class R:
        def __init__(self, body, status=200):
            self._b, self.status_code, self.text = body, status, ""

        def json(self):
            return self._b

        def raise_for_status(self):
            pass

    def get(self, url, params=None, timeout=None):
        if url.rstrip("/").endswith("remediation-setting"):
            # as Golden Config 3.1.0: `platform` filters by name; an id is HTTP 400
            assert (params or {}).get("platform") == "arista_eos", "remediation-setting: platform by name"
        if url.endswith("/api/dcim/platforms/"):
            return self.R({"results": [{"id": "plat-1", "name": "arista_eos"}]})
        kind = url.rstrip("/").split("/")[-1]
        rows = self.data[kind]
        if kind == "compliance-rule":
            names = {f["id"]: f["name"] for f in self.data["compliance-feature"]}
            rows = [{**r, "feature": {"id": r["feature"], "name": names.get(r["feature"])}} for r in rows]
        return self.R({"results": rows})

    def post(self, url, json=None, timeout=None):
        kind = url.rstrip("/").split("/")[-1]
        self._n += 1
        row = {**json, "id": f"{kind}-{self._n}"}
        self.data[kind].append(row)
        self.writes.append(("create", kind, json.get("name") or json.get("match_config", "")[:10]))
        return self.R(row, 201)

    def patch(self, url, json=None, timeout=None):
        parts = url.rstrip("/").split("/")
        kind, oid = parts[-2], parts[-1]
        row = next(r for r in self.data[kind] if r["id"] == oid)
        row.update(json)
        self.writes.append(("update", kind, oid))
        return self.R(row)


def test_plan_writes_nothing_and_apply_creates_everything_once():
    api = FakeAPI()
    counts = compliance_rules.sync(api, RULES, write=False, out=lambda *_: None)
    assert counts["created"] == 9 + 9 + 1 and not api.writes
    counts = compliance_rules.sync(api, RULES, write=True, out=lambda *_: None)
    assert counts["created"] == 19 and len(api.writes) == 19
    api.writes.clear()
    counts = compliance_rules.sync(api, RULES, write=True, out=lambda *_: None)
    assert counts == {"created": 0, "updated": 0, "unchanged": 19, "not in file": 0}
    assert not api.writes


def test_a_changed_rule_is_corrected_and_an_unknown_one_is_left_alone():
    api = FakeAPI()
    compliance_rules.sync(api, RULES, write=True, out=lambda *_: None)
    rule = next(r for r in api.data["compliance-rule"] if r["match_config"].startswith("ntp"))
    rule["config_ordered"] = False
    api.data["compliance-feature"].append({"id": "f-x", "name": "snmp", "slug": "snmp", "description": ""})
    api.writes.clear()
    said = []
    counts = compliance_rules.sync(api, RULES, write=True, out=said.append)
    assert counts["updated"] == 1 and counts["not in file"] == 1
    assert api.writes == [("update", "compliance-rule", rule["id"])]
    assert rule["config_ordered"] is True
    assert any("not in file" in s and "snmp" in s for s in said)


def test_text_is_compared_trimmed_as_nautobot_stores_it():
    assert compliance_rules.differs({"description": "ntp  "}, {"description": "ntp"}) == []
    assert compliance_rules.differs({"feature": {"id": "a"}}, {"feature": "a"}) == []
    assert compliance_rules.differs({"feature": {"id": "a"}}, {"feature": "b"}) == ["feature"]


# ---- G2: the comparison, as Golden Config does it ----

def backup_for(router: str, intended: str, extra: str = "") -> str:
    """What Golden Config stores: the router's running config (`show running-config`, with EOS's
    header comments, every secret as EOS writes it, and `extra` lines just before `end`) through
    the Config Replace rules."""
    running = backup_sim.as_router_shows_it(intended).rstrip("\n")
    assert running.endswith("\nend")
    running = running[: -len("end")] + extra + "end\n"
    head = "! Command: show running-config\n! device: " + router + " (cEOS-lab, EOS-4.34.0F)\n!\n"
    return backup_sim.backup_of(head + running)


@pytest.mark.parametrize("router", ROUTERS)
def test_a_backup_of_the_intended_config_is_compliant_in_every_feature(router):
    intended = (EXPECTED / f"{router}.cfg").read_text()
    result = local.compare(FEATURES, backup_for(router, intended), intended, OS)
    assert set(result) == {f["name"] for f in FEATURES}
    assert [n for n, r in result.items() if not r["compliant"]] == []


@pytest.mark.parametrize("router", ROUTERS)
def test_no_backup_line_outside_a_feature(router):
    intended = (EXPECTED / f"{router}.cfg").read_text()
    assert local.blind_spots(FEATURES, backup_for(router, intended), OS) == []


def test_a_line_eos_adds_by_itself_is_a_blind_spot():
    intended = (EXPECTED / "br1-rtr-01.cfg").read_text()
    backup = backup_for("br1-rtr-01", intended, extra="snmp-server engineID local 0000\n")
    found = local.blind_spots(FEATURES, backup, OS)
    assert len(found) == 1 and "snmp-server" in found[0]


def test_boot_drift_on_br4_is_red_in_interfaces_only():
    ok, detail = local.drift_self_test(FEATURES, (EXPECTED / "br4-rtr-01.cfg").read_text(), OS)
    assert ok, detail


def test_a_reordered_feature_is_red_because_order_counts():
    intended = (EXPECTED / "br1-rtr-01.cfg").read_text()
    lines = intended.splitlines()
    ntp = [i for i, ln in enumerate(lines) if ln.startswith("ntp server")]
    assert len(ntp) == 2
    lines[ntp[0]], lines[ntp[1]] = lines[ntp[1]], lines[ntp[0]]
    result = local.compare(FEATURES, backup_for("br1-rtr-01", "\n".join(lines) + "\n"), intended, OS)
    assert [n for n, r in result.items() if not r["compliant"]] == ["ntp"]


def test_a_removed_secret_value_makes_its_feature_red_without_showing_a_value():
    intended = (EXPECTED / "br1-rtr-01.cfg").read_text()
    backup = backup_for("br1-rtr-01", intended, extra="ntp authentication-key 9 sha1 7 0A1B2C3D\n")
    result = local.compare(FEATURES, backup, intended, OS)
    assert [n for n, r in result.items() if not r["compliant"]] == ["ntp"]
    assert "0A1B2C3D" not in result["ntp"]["extra"] and "<removed>" in result["ntp"]["extra"]
