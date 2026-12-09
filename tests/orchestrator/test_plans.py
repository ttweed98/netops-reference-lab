"""Golden Config plans, Nautobot's side (docs/07 M12, J1-J3, J8)."""

import datetime as dt

import pytest

from orchestrator import plans as P

T0 = dt.datetime(2026, 12, 9, 20, 0, tzinfo=dt.timezone.utc)
MGMT0 = "interface Management0\n  no lldp transmit\n  no lldp receive"


def plan(**over):
    base = dict(id="p1", device="br4-rtr-01", plan_type="remediation", features=["interfaces"], status="Approved",
                created=T0, text=MGMT0, approver={"user": "tony", "time": "2026-12-09T20:01:00Z"})
    base.update(over)
    return P.Plan(**base)


RED = {"compliance": False, "last_updated": "2026-12-09T19:59:00Z"}


def reasons(p, feature_arg=None, comp=RED, device="br4-rtr-01"):
    feature, out = P.refusals(p, device, feature_arg, comp)
    return feature, [(r.reason, r.mark_failed) for r in out]


def test_an_approved_remediation_plan_for_a_red_feature_passes():
    assert reasons(plan()) == ("interfaces", [])


def test_a_manual_plan_takes_its_feature_from_the_command():
    assert reasons(plan(plan_type="manual", features=[]), "interfaces") == ("interfaces", [])
    _, out = reasons(plan(plan_type="manual", features=[]))
    assert any("needs --feature" in r for r, _ in out)


@pytest.mark.parametrize("over, words, failed", [
    ({"device": "br3-rtr-01"}, "for br3-rtr-01", False),
    ({"status": "Not Approved"}, "Approved in Nautobot first", False),
    ({"approver": None}, "change log", False),
    ({"plan_type": "intended"}, "can't remove lines", False),
    ({"plan_type": "missing"}, "can't remove lines", False),
    ({"features": ["interfaces", "ntp"]}, "exactly one feature", False),
    ({"text": "tacacs-server key 0 abc"}, "secrets change only", True),
    ({"text": "interface Ethernet1\n   ip ospf authentication-key 0 x"}, "secrets change only", True),
    ({"text": '{{ "lab-ntp" | get_secret_by_secret_group_name("key") }}'}, "secrets change only", True),
    ({"text": "  "}, "no configuration", True),
])
def test_refusals(over, words, failed):
    _, out = reasons(plan(**over))
    assert any(words in r and f == failed for r, f in out), out


def test_feature_named_on_the_command_must_match_a_remediation_plan():
    _, out = reasons(plan(), "ntp")
    assert any("--feature ntp" in r for r, _ in out)


def test_a_feature_not_in_the_rules_is_refused():
    _, out = reasons(plan(plan_type="manual", features=[]), "bgp")
    assert any("not a feature" in r for r, _ in out)


def test_already_compliant_and_stale_plans_are_marked_failed():
    _, out = reasons(plan(), comp={"compliance": True, "last_updated": "2026-12-09T19:00:00Z"})
    assert ("br4-rtr-01 interfaces is already compliant: nothing for the plan to do", True) in out
    _, out = reasons(plan(), comp={"compliance": False, "last_updated": "2026-12-09T20:05:00Z"})
    assert any("after the plan was made" in r and f for r, f in out)


def test_no_compliance_result():
    _, out = reasons(plan(), comp=None)
    assert any("no compliance result" in r for r, _ in out)


# ---- the API calls, with a fake session ----

class Resp:
    def __init__(self, body=None, code=200):
        self.body, self.status_code = body or {}, code
    def json(self): return self.body
    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


class Session:
    def __init__(self):
        self.calls = []
        self.changes = [
            {"time": "2026-12-09T20:00:05Z", "user_name": "admin", "object_data": {"status": "st-not"}},
            {"time": "2026-12-09T20:01:00Z", "user_name": "tony", "object_data": {"status": "st-app"}},
            {"time": "2026-12-09T20:00:30Z", "user_name": "other", "object_data": {"status": {"id": "st-app"}}},
        ]
    def get(self, url, params=None, timeout=None):
        self.calls.append(("GET", url, params))
        if url.endswith("/api/extras/statuses/"):
            return Resp({"results": [{"id": {"Approved": "st-app", "In Progress": "st-ip"}.get(params["name"], "st-x"),
                                      "name": params["name"]}]})
        if url.endswith("/api/extras/object-changes/"):
            return Resp({"results": self.changes})
        if "/config-plan/" in url:
            body = {"id": "p1", "device": {"name": "br4-rtr-01"}, "plan_type": "remediation",
                    "status": {"name": "Approved"},
                    "created": "2026-12-09T20:00:00.123456Z", "config_set": MGMT0, "change_control_id": ""}
            if (params or {}).get("exclude_m2m") == "false":     # as Nautobot 3.2: M2M only when asked
                body["feature"] = [{"name": "interfaces"}]
            return Resp(body)
        if url.endswith("/compliance-rule/"):
            return Resp({"results": [{"id": "r1", "feature": {"name": "interfaces"}},
                                     {"id": "r2", "feature": {"name": "ntp"}}]})
        if url.endswith("/config-compliance/"):
            return Resp({"results": [{"rule": {"id": "r2"}, "compliance": True},
                                     {"rule": "r1", "compliance": False, "last_updated": "x"}]})
        raise AssertionError(url)
    def patch(self, url, json=None, timeout=None):
        self.calls.append(("PATCH", url, json)); return Resp()
    def post(self, url, json=None, timeout=None):
        self.calls.append(("POST", url, json)); return Resp()


def nb():
    s = Session()
    return P.Nautobot(lambda: s, "http://nb"), s


def test_plan_is_read_with_its_newest_approver():
    n, _ = nb()
    p = n.plan("p1")
    assert (p.device, p.plan_type, p.features, p.status, p.text) == ("br4-rtr-01", "remediation", ["interfaces"],
                                                                      "Approved", MGMT0)
    assert p.approver == {"user": "tony", "time": "2026-12-09T20:01:00Z"}
    assert p.created.tzinfo is not None


def test_compliance_row_for_the_feature():
    n, _ = nb()
    assert n.compliance("br4-rtr-01", "interfaces")["compliance"] is False
    assert n.compliance("br4-rtr-01", "aaa") is None


def test_status_and_change_control_id_and_note():
    n, s = nb()
    n.set_status("p1", "In Progress", change_control_id="R1")
    n.note("p1", "Refused by R1: x")
    assert ("PATCH", "http://nb/api/plugins/golden-config/config-plan/p1/",
            {"status": "st-ip", "change_control_id": "R1"}) in s.calls
    assert ("POST", "http://nb/api/plugins/golden-config/config-plan/p1/notes/", {"note": "Refused by R1: x"}) in s.calls


def test_a_plan_answer_without_its_features_is_an_error_not_an_empty_plan():
    """The first live push (R20261209T211705Z) read no features: Nautobot left the M2M field out."""
    class NoM2M(Session):
        def get(self, url, params=None, timeout=None):
            if "/config-plan/" in url:
                params = {k: v for k, v in (params or {}).items() if k != "exclude_m2m"}
            return super().get(url, params, timeout)
    s = NoM2M()
    with pytest.raises(ValueError, match="no feature field"):
        P.Nautobot(lambda: s, "http://nb").plan("p1")
