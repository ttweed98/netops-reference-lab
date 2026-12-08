"""The evidence rules, their tests and dashboards hang together (docs/07 step f, F1-F7). promtool itself
runs in CI (.github/workflows/ci.yml) and on the NUC (observability/tests/check_rules.sh)."""

import importlib.util
import json
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
RULES = ROOT / "observability" / "prometheus" / "rules" / "evidence.yml"
TESTS = ROOT / "observability" / "prometheus" / "tests" / "evidence_test.yml"
DASH = ROOT / "observability" / "grafana" / "dashboards"
CHECKS = {"bgp_session", "bfd", "port", "cable", "mgmt_lldp", "dot1x_port", "supplicant", "ddi", "backups",
          "compliance", "source"}


def rules():
    return [r for g in yaml.safe_load(RULES.read_text())["groups"] for r in g["rules"]]


def test_every_evidence_rule_names_its_check_and_every_check_has_one():
    ev = [r for r in rules() if r["record"] == "netops_evidence"]
    assert {r["labels"]["check"] for r in ev} == CHECKS
    reads = {r["labels"]["check"] for r in rules() if r["record"] == "netops_evidence_read_time_seconds"}
    assert reads == CHECKS - {"source"}


def test_no_two_rules_record_the_same_name_with_the_same_static_labels():
    """promtool refuses them (lint: duplicate rule): their series would overwrite each other."""
    seen = [(r["record"], tuple(sorted((r.get("labels") or {}).items()))) for r in rules()]
    assert len(seen) == len(set(seen))


def test_states_are_numbers_never_a_label():
    for r in rules():
        assert "state" not in (r.get("labels") or {}), r["record"]
        assert not re.search(r'state\s*=\s*"(green|red|grey)"', r["expr"]), r["record"]


def test_no_metric_name_matched_by_regex():
    """Exact names only: a regex on __name__ would pick up any series that happens to match."""
    for r in rules():
        assert "__name__" not in r["expr"], r["record"]
    for d in DASH.glob("*.json"):
        exprs = [t["expr"] for p in json.loads(d.read_text())["panels"] for t in p.get("targets", [])]
        assert exprs and not [e for e in exprs if "__name__" in e], d.name


def test_unit_tests_cover_the_rules_file_and_each_kind_of_case():
    t = yaml.safe_load(TESTS.read_text())
    assert t["rule_files"] == ["../rules/evidence.yml"]
    assert all("promql_expr_test" in c for c in t["tests"])   # promtool's field name (singular)
    names = " ".join(c["name"] for c in t["tests"])
    for word in ("all green", "faults", "grey", "exporter stopped"):
        assert word in names


def test_ci_and_the_nuc_run_promtool_from_the_pinned_image():
    compose = (ROOT / "observability" / "compose.yaml").read_text()
    image = re.search(r"image: (prom/prometheus:v[\d.]+@sha256:[0-9a-f]{64})", compose).group(1)
    assert image in (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    assert image in (ROOT / "observability" / "tests" / "check_rules.sh").read_text()


def test_dashboards_use_the_provisioned_data_source_and_unique_uids():
    uids = []
    for d in DASH.glob("*.json"):
        dash = json.loads(d.read_text())
        uids.append(dash["uid"])
        for p in dash["panels"]:
            assert p["datasource"] == {"type": "prometheus", "uid": "prometheus"}, (d.name, p["title"])
    assert sorted(uids) == ["netops-evidence", "netops-router"]


def test_expected_rows_from_the_fixtures():
    spec = importlib.util.spec_from_file_location("check_evidence", ROOT / "observability" / "tests" / "check_evidence.py")
    ce = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ce)
    assert ce.expected_counts() == {"bgp_session": 18, "bfd": 16, "port": 50, "cable": 18, "mgmt_lldp": 6,
                                    "dot1x_port": 4, "supplicant": 4, "compliance": 54}
    assert len(ce.expectation("brlink:4")["must_red"]) == 8
    assert ce.expectation("bfd:4")["must_red"] == {("bfd", "br4-rtr-01", "10.4.1.2"), ("bfd", "dc-core-02", "10.4.1.3")}
    assert ce.expectation("pause:4")["grey_of"] == "br4-rtr-01"


def test_restart_proof_expects_only_interfaces_red_among_compliance_rows():
    """docs/07 M7, G7: a restarted br4 turns its compliance `interfaces` row red and its Management0
    LLDP row red; no other compliance row may turn red, and only br4's may turn grey."""
    spec = importlib.util.spec_from_file_location("check_evidence", ROOT / "observability" / "tests" / "check_evidence.py")
    ce = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ce)
    exp = ce.expectation("restart:4")
    assert exp["must_red"] == {("compliance", "br4-rtr-01", "interfaces"), ("mgmt_lldp", "br4-rtr-01", "Management0")}
    assert not [k for k in exp["may_red"] if k[0] == "compliance"]
    assert {k[1] for k in exp["may_grey"]} == {"br4-rtr-01"} and {k[0] for k in exp["may_grey"]} == {"compliance"}
    assert len(exp["may_grey"]) == 9
    assert exp["grey_of"] == "br4-rtr-01" and exp["restart"] is True
    for other in ("brlink:4", "bfd:4", "pause:4"):
        assert ce.expectation(other)["may_grey"] == set()
