"""The feature cut for single-feature pushes (docs/07 M12, J5, J7), on the real golden files."""

from pathlib import Path

import pytest

from executor import candidate, features as F

ROOT = Path(__file__).resolve().parents[2]
GOLDEN = {p.stem: p.read_text() for p in (ROOT / "tests" / "expected").glob("*.cfg")}
BR4 = GOLDEN["br4-rtr-01"]
DRIFT = BR4.replace("   no lldp transmit\n   no lldp receive\n", "", 1)


def test_the_features_are_the_compliance_files():
    assert F.names() == ["platform", "logging", "dns", "aaa", "mgmt", "login", "ntp", "interfaces", "routing"]


@pytest.mark.parametrize("router", sorted(GOLDEN))
def test_every_rendered_line_is_in_a_feature(router):
    assert F.outside(GOLDEN[router]) == []


def test_the_boot_drift_is_in_interfaces_only():
    assert F.scope(DRIFT, BR4, "interfaces") == []
    assert F.reaches(DRIFT, BR4, "interfaces") == ["-   no lldp transmit", "-   no lldp receive"]
    assert F.scope(DRIFT, BR4, "aaa") == ["feature interfaces changed"]


def test_a_line_in_no_feature_is_outside_every_plan():
    extra = BR4 + "ip host printer 10.4.20.10\n"
    assert F.outside(extra) == ["ip host printer 10.4.20.10"]
    assert F.scope(extra, BR4, "interfaces") == ["lines in no feature changed"]


def test_secrets_are_masked_type_0_and_type_7_compare_equal():
    intended = BR4.replace('{{ "lab-tacacs" | get_secret_by_secret_group_name("key") }}', "plainkey")
    on_router = intended.replace("tacacs-server key 0 plainkey", "tacacs-server key 7 070C285F4D06")
    assert F.reaches(on_router, intended, "aaa") == []
    assert F.scope(on_router, intended, "interfaces") == []


def test_another_feature_changed_is_named():
    ntp = BR4.replace("ntp server", "ntp server 10.255.100.99 iburst\nntp server", 1)
    assert F.scope(ntp, BR4, "interfaces") == ["feature ntp changed"]


def test_unknown_feature_is_refused():
    with pytest.raises(ValueError, match="no compliance feature"):
        F.cut(BR4, "bgp")


def test_plan_checks_green_red():
    green = candidate.plan_checks("interfaces", BR4, BR4, DRIFT)
    assert [(c["check"], c["status"]) for c in green] == [("scope", "green"), ("result", "green")]
    spill = BR4.replace("ntp server", "ntp server 10.255.100.99 iburst\nntp server", 1)
    red = {c["check"]: c for c in candidate.plan_checks("interfaces", spill, BR4, DRIFT)}
    assert red["scope"]["status"] == "red" and "feature ntp changed" in red["scope"]["detail"]
    short = {c["check"]: c for c in candidate.plan_checks("interfaces", DRIFT, BR4, DRIFT)}
    assert short["scope"]["status"] == "green" and short["result"]["status"] == "red"
    assert "no lldp transmit" in short["result"]["detail"]
