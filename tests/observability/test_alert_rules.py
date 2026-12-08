"""The alerts hang together (docs/07 M9, §5, step h, H1-H8): every alert has a severity, a summary and
a runbook line that exists, waits as decided, reads only checks the evidence has, and has promtool
tests that see it fire and see it stay quiet; Alertmanager sends every alert to the receiver on the
lab host; CI and the NUC's check run the alert tests too. promtool itself runs in CI."""

import datetime as dt
import importlib.util
import re
from pathlib import Path

import yaml

from collector import alertfiles

ROOT = Path(__file__).resolve().parents[2]
PROMDIR = ROOT / "observability" / "prometheus"
ALERTS = PROMDIR / "rules" / "alerts.yml"
TESTS = PROMDIR / "tests" / "alerts_test.yml"
AM = yaml.safe_load((ROOT / "observability" / "alertmanager" / "alertmanager.yml").read_text())
LAB_HOST = yaml.safe_load((ROOT / "topology" / "lab.clab.yml").read_text())["mgmt"]["ipv4-gw"]
# for: per alert, as decided (H2); SnoopingDrops, BgpMaxRoutesLimit and LoginFailures fire at once
# (a window is their wait: 10 min of counters, 24 h of syslog, 10 min of logins)
FOR = {"BgpSessionDown": "2m", "BgpUpBfdDown": "1m", "BootDriftManagement0": "2m", "ComplianceDrift": "5m",
       "EvidenceStale": "10m", "BackupNotGreen": "5m", "KeaHaNotHotStandby": "5m", "DdnsNameMissing": "5m",
       "DdiCheckRed": "5m", "Dot1xPortUnauthorized": "2m", "SupplicantNotAuthenticated": "2m",
       "SnoopingDrops": None, "BgpMaxRoutesLimit": None, "LoginFailures": None}
CHECKS = {"bgp_session", "bfd", "port", "cable", "mgmt_lldp", "dot1x_port", "supplicant", "ddi", "backups",
          "compliance", "source"}


def alerts():
    return [r for g in yaml.safe_load(ALERTS.read_text())["groups"] for r in g["rules"]]


def test_the_alerts_and_how_long_each_waits():
    assert {r["alert"]: r.get("for") for r in alerts()} == FOR
    assert all("record" not in r for r in alerts())


def test_every_alert_has_a_severity_summary_and_a_runbook_line_that_exists():
    runbook = (ROOT / "docs" / "runbook.md").read_text()
    for r in alerts():
        assert r["labels"]["severity"] in ("critical", "warning"), r["alert"]
        assert set(r["annotations"]) == {"summary", "runbook"}, r["alert"]
        page, _, anchor = r["annotations"]["runbook"].partition("#")
        assert page == "docs/runbook.md" and anchor == "9-alerts", r["alert"]
        assert "## 9. Alerts" in runbook
        assert f"`{r['alert']}`" in runbook.split("## 9. Alerts", 1)[1], r["alert"]


def test_alerts_read_only_checks_the_evidence_has():
    for r in alerts():
        for check in re.findall(r'check="([^"]+)"', r["expr"]):
            assert check in CHECKS, (r["alert"], check)


def test_a_grey_row_raises_only_evidence_stale():
    """Every alert on the evidence asks for red (== 1) or, for BFD's partner, green (== 0); only
    EvidenceStale asks for grey (== 2)."""
    for r in alerts():
        if "netops_evidence" not in r["expr"]:
            continue
        states = set(re.findall(r"==\s*(\d)", r["expr"]))
        assert states == ({"2"} if r["alert"] == "EvidenceStale" else {"1"} if r["alert"] != "BgpUpBfdDown"
                          else {"0", "1"}), r["alert"]


def test_every_alert_is_seen_firing_and_quiet_in_the_promtool_tests():
    doc = yaml.safe_load(TESTS.read_text())
    assert doc["rule_files"] == ["../rules/alerts.yml"]
    cases = [c for t in doc["tests"] for c in t["alert_rule_test"]]
    for r in alerts():
        mine = [c for c in cases if c["alertname"] == r["alert"]]
        assert any(c["exp_alerts"] for c in mine), f"{r['alert']} never seen firing"
        assert any(not c["exp_alerts"] for c in mine), f"{r['alert']} never seen quiet"


def test_alertmanager_sends_everything_to_the_receiver_on_the_lab_host():
    route = AM["route"]
    assert route["receiver"] == "lab-files" and "routes" not in route
    assert route["group_by"] == ["alertname", "device"]
    assert route["repeat_interval"] == "24h"
    (rcv,) = AM["receivers"]
    (hook,) = rcv["webhook_configs"]
    host, port = alertfiles.LISTEN
    assert host == LAB_HOST
    assert hook["url"] == f"http://{host}:{port}{alertfiles.PATH}"
    assert hook["send_resolved"] is True
    assert set(rcv) == {"name", "webhook_configs"}      # no outside notification service (M9)


def test_ci_and_the_nucs_check_run_both_rule_files_and_both_test_files():
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    sh = (ROOT / "observability" / "tests" / "check_rules.sh").read_text()
    for text in (ci, sh):
        assert "/etc/prometheus/rules/alerts.yml" in text and "/etc/prometheus/tests/alerts_test.yml" in text
        assert "/etc/prometheus/rules/evidence.yml" in text and "/etc/prometheus/tests/evidence_test.yml" in text


def load_check_alerts():
    spec = importlib.util.spec_from_file_location("check_alerts", ROOT / "observability" / "tests" / "check_alerts.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_check_alerts_reads_the_receivers_file_names():
    ca = load_check_alerts()
    group = {"alertname": "BgpSessionDown", "device": "dc-core-02"}
    name = alertfiles.file_name({"status": "firing", "groupLabels": group}, dt.datetime(2026, 12, 9, 1, 2, 3))
    assert ca.parse_file(name) == ("20261209T010203Z", "BgpSessionDown", "dc-core-02", "FIRING")
    assert ca.parse_file("alert-20261209T010203Z-EvidenceStale-lab-RESOLVED-2.txt") == \
        ("20261209T010203Z", "EvidenceStale", "lab", "RESOLVED")
    assert ca.parse_file("alert-check-20261209T010203Z.txt") is None


def test_check_alerts_judges():
    ca = load_check_alerts()
    bfd = ("BgpUpBfdDown", "br4-rtr-01")
    expect = ca.parse_spec("BgpUpBfdDown@br4-rtr-01")
    files = [("t1", *bfd, "FIRING"), ("t2", *bfd, "RESOLVED")]
    samples = [{}, {bfd: "pending"}, {bfd: "firing"}, {}]
    assert ca.judge(expect, [], samples, files)["pass"] is True
    assert ca.done(expect, samples, files) is True
    # the FIRING file missing; the RESOLVED file not there yet; still firing at the end
    assert ca.judge(expect, [], samples, files[1:])["pass"] is False
    assert ca.judge(expect, [], samples, files[:1])["pass"] is False
    assert ca.judge(expect, [], samples[:3], files)["pass"] is False
    assert ca.done(expect, samples[:3], files) is False
    # something else fired: fails, unless allowed with --may (any device)
    other = ("BgpSessionDown", "dc-core-02")
    more = [{}, {bfd: "firing", other: "firing"}, {}]
    files2 = files + [("t1", *other, "FIRING"), ("t2", *other, "RESOLVED")]
    assert ca.judge(expect, [], more, files2)["pass"] is False
    assert ca.judge(expect, ca.parse_spec("BgpSessionDown"), more, files2)["pass"] is True
    # pending that never fired is listed, not a failure; nothing expected and nothing fired passes
    v = ca.judge(expect, [], [{}, {other: "pending"}, {bfd: "firing"}, {}], files)
    assert v["pass"] is True and v["pending_only"] == ["BgpSessionDown@dc-core-02"]
    assert ca.judge([], [], [{}, {}], [])["pass"] is True
    # the expected alert never fired
    assert ca.judge(expect, [], [{}, {}], [])["problems"] == ["expected BgpUpBfdDown@br4-rtr-01 never fired"]
