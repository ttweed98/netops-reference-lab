"""collector/compliance.py with Golden Config simulated (docs/07 M7, step g, G4-G5).

What must hold: one check per Active router and feature of compliance/arista_eos.yml; compliant
green, non-compliant red (with counts in the detail and the lines in the report, never a value);
grey whenever the comparison isn't current or can't be read: not Active, no record, no result for
a feature, the last run failed, no or an old backup, compliance older than the backup or the intended
config, the intended config older than the last template commit, an unreadable source. Unknown is
never green. The exporter names each check's router from its group.
"""

import datetime as dt

from collector import compliance, evidence, exporter

AT = dt.datetime(2026, 12, 8, 12, 0, tzinfo=dt.timezone.utc)
FEATURES = compliance.features()


def t(hours_ago: float) -> str:
    return (AT - dt.timedelta(hours=hours_ago)).strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")


class Src:
    """Two Active routers; br1 all compliant, dc-core-01 red in ntp; everything current."""

    def __init__(self, **over):
        self.routers_ = over.get("routers", [{"name": "br1-rtr-01", "status": "Active"},
                                             {"name": "dc-core-01", "status": "Active"}])
        rec = {"backup_last_success_date": t(5), "intended_last_success_date": t(20),
               "compliance_last_attempt_date": t(4.9), "compliance_last_success_date": t(4.9)}
        rec.update(over.get("rec", {}))
        self.rec = rec
        self.rows = over.get("rows", {
            "br1-rtr-01": {f: {"compliance": True, "missing": "", "extra": ""} for f in FEATURES},
            "dc-core-01": {**{f: {"compliance": True, "missing": "", "extra": ""} for f in FEATURES},
                           "ntp": {"compliance": False, "missing": "ntp server vrf MGMT 10.255.100.32 iburst",
                                   "extra": "ntp server vrf MGMT 10.255.100.99 iburst\nntp trusted-key 9"}}})
        self.changed = over.get("changed", AT - dt.timedelta(hours=30))
        self.fail = over.get("fail")

    def routers(self):
        if self.fail == "routers":
            raise ConnectionError("Nautobot down")
        return self.routers_

    def golden(self, name):
        if self.fail == "golden":
            raise ConnectionError("HTTP 503")
        return self.rec

    def compliance(self, name):
        return self.rows.get(name, {})

    def intent_changed(self):
        if self.fail == "git":
            raise RuntimeError("git log failed")
        return self.changed


def statuses(result, router=None):
    return {(ch["group"].split()[-1], ch["check"]): ch["status"] for ch in result["checks"]
            if router is None or ch["group"] == f"compliance {router}"}


def test_one_check_per_router_and_feature_green_and_red():
    r = compliance.run(Src(), at=AT)
    s = statuses(r)
    assert len(s) == 2 * len(FEATURES) == 18
    assert s[("dc-core-01", "ntp")] == "red"
    assert [k for k, v in s.items() if v != "green"] == [("dc-core-01", "ntp")]
    assert r["status"] == "red"
    red = next(ch for ch in r["checks"] if ch["status"] == "red")
    assert "1 missing, 2 extra" in red["detail"]
    assert red["lines"] == ["missing  ntp server vrf MGMT 10.255.100.32 iburst",
                            "extra    ntp server vrf MGMT 10.255.100.99 iburst", "extra    ntp trusted-key 9"]
    report = "\n".join(compliance.report(r))
    assert "extra    ntp trusted-key 9" in report and "18 checks: 17 green, 1 red, 0 grey" in report


def test_all_compliant_is_green():
    src = Src(rows={n: {f: {"compliance": True} for f in FEATURES} for n in ("br1-rtr-01", "dc-core-01")})
    assert compliance.run(src, at=AT)["status"] == "green"


def grey_reason(**over):
    r = compliance.run(Src(**over), at=AT)
    s = statuses(r, "br1-rtr-01")
    assert set(s.values()) == {"grey"}, s
    return next(ch["detail"] for ch in r["checks"] if ch["group"] == "compliance br1-rtr-01")


def test_grey_when_the_last_compliance_run_failed():
    assert "last compliance run failed" in grey_reason(rec={"compliance_last_attempt_date": t(1)})


def test_grey_when_no_compliance_ever_succeeded():
    assert "no compliance run has succeeded" in grey_reason(
        rec={"compliance_last_attempt_date": t(1), "compliance_last_success_date": None})


def test_grey_when_the_backup_is_old_or_missing():
    assert "h old (limit 26 h)" in grey_reason(rec={"backup_last_success_date": t(27),
                                                     "compliance_last_attempt_date": t(26.9),
                                                     "compliance_last_success_date": t(26.9)})
    assert "no successful backup" in grey_reason(rec={"backup_last_success_date": None})


def test_grey_when_compliance_ran_before_the_latest_backup():
    """After a push the new backup lands first; until compliance runs on it, unknown, not green."""
    assert "ran before the latest backup" in grey_reason(rec={"backup_last_success_date": t(1)})


def test_grey_when_compliance_ran_before_the_latest_intended_config():
    assert "ran before the latest intended config" in grey_reason(rec={"intended_last_success_date": t(2)})


def test_grey_when_templates_changed_after_the_intended_config():
    assert "may be stale" in grey_reason(changed=AT - dt.timedelta(hours=10))


def test_grey_when_template_history_is_unreadable():
    assert "unknown" in grey_reason(fail="git")


def test_grey_when_golden_config_is_unreadable_or_holds_nothing():
    assert "HTTP 503" in grey_reason(fail="golden")
    src = Src()
    src.rec = None
    r = compliance.run(src, at=AT)
    assert set(statuses(r).values()) == {"grey"}
    assert "no record" in r["checks"][0]["detail"]


def test_a_feature_without_a_result_is_grey_alone():
    rows = {"br1-rtr-01": {f: {"compliance": True} for f in FEATURES if f != "dns"},
            "dc-core-01": {f: {"compliance": True} for f in FEATURES}}
    s = statuses(compliance.run(Src(rows=rows), at=AT))
    assert s[("br1-rtr-01", "dns")] == "grey"
    assert [k for k, v in s.items() if v != "green"] == [("br1-rtr-01", "dns")]


def test_a_router_not_active_is_grey():
    src = Src(routers=[{"name": "br5-rtr-01", "status": "Staged"}])
    r = compliance.run(src, at=AT)
    assert len(r["checks"]) == len(FEATURES) and set(statuses(r).values()) == {"grey"}


def test_nautobot_unreachable_is_one_grey_check_never_green():
    r = compliance.run(Src(fail="routers"), at=AT)
    assert r["status"] == "grey" and len(r["checks"]) == 1


def test_the_exporter_names_the_router_and_the_tool_is_stored():
    assert exporter.check_device("compliance", "compliance br4-rtr-01") == "br4-rtr-01"
    assert exporter.check_device("backups", "backup br4-rtr-01") == "br4-rtr-01"
    assert exporter.check_device("ddi", "compliance br4-rtr-01") == ""
    assert "compliance" in evidence.TOOLS


def test_exporter_serves_the_compliance_checks(tmp_path):
    result = compliance.run(Src(), at=AT)
    text = exporter.render({"started": 1, "loops": {}}, {"compliance": result})
    line = next(ln for ln in text.splitlines()
                if ln.startswith("netops_check_status{") and 'tool="compliance"' in ln and 'check="ntp"' in ln
                and 'device="dc-core-01"' in ln)
    assert line.endswith(" 1")   # red
