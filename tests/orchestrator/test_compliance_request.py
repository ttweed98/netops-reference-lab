"""orchestrator/compliance.py with Nautobot simulated (docs/07 M7, step g, G3).

What must hold: compliance after a push is green only when Golden Config's job succeeded, the
router's last compliance success is this run and every feature is compliant; a non-compliant
feature or a failed job is red; no green backup (nothing current to compare), an unreachable
Nautobot, a disabled job, a job that never finishes or a feature with no result is grey; nothing
raises (the push is already confirmed); the daily schedule is created once, 10 minutes after the
backup's. The push workflow records it after the backup, never changing the outcome.
"""

import datetime as dt

import pytest

from orchestrator import compliance

FEATURES = compliance.features()


class Resp:
    def __init__(self, data=None, status=200):
        self.status_code, self._data = status, data if data is not None else {}

    def json(self):
        return self._data

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


class FakeApi:
    def __init__(self, job_enabled=True, job_status="SUCCESS", attempt="FUTURE", success="FUTURE",
                 red=(), missing=(), schedules=None, run_status=200, polls_before_done=0):
        self.job_enabled, self.job_status = job_enabled, job_status
        self.attempt, self.success = attempt, success
        self.red, self.missing = set(red), set(missing)
        self.schedules = schedules or []
        self.run_status, self.polls = run_status, polls_before_done
        self.posts, self.patches = [], []
        self._future = None

    def _time(self, v):
        if v != "FUTURE":
            return v
        if self._future is None:
            self._future = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=5)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        return self._future

    def get(self, url, params=None, timeout=None):
        if url.endswith("/api/extras/jobs/"):
            assert params["job_class_name"] == "ComplianceJob"
            return Resp({"results": [{"id": "job1", "enabled": self.job_enabled}]})
        if url.endswith("/api/dcim/devices/"):
            return Resp({"results": [{"id": "dev1", "name": params["name"]}]})
        if url.endswith("/api/dcim/platforms/"):
            return Resp({"results": [{"id": "plat1"}]})
        if "/api/extras/job-results/" in url:
            if self.polls:
                self.polls -= 1
                return Resp({"status": {"value": "RUNNING"}})
            return Resp({"status": {"value": self.job_status}})
        if url.endswith("/api/plugins/golden-config/golden-config/"):
            return Resp({"results": [{"compliance_last_attempt_date": self._time(self.attempt),
                                      "compliance_last_success_date": self._time(self.success)}]})
        if url.endswith("/api/plugins/golden-config/compliance-rule/"):
            return Resp({"results": [{"id": f"rule-{f}", "feature": {"name": f}} for f in FEATURES]})
        if url.endswith("/api/plugins/golden-config/config-compliance/"):
            return Resp({"results": [{"rule": {"id": f"rule-{f}"}, "compliance": f not in self.red}
                                     for f in FEATURES if f not in self.missing]})
        if url.endswith("/api/extras/scheduled-jobs/"):
            return Resp({"results": self.schedules})
        raise AssertionError(f"unexpected GET {url}")

    def post(self, url, json=None, timeout=None):
        self.posts.append((url, json))
        return Resp({"job_result": {"id": "res1"}} if self.run_status < 400 else {}, self.run_status)

    def patch(self, url, json=None, timeout=None):
        self.patches.append((url, json))
        return Resp()


GREEN_BACKUP = {"status": "green"}


def ask(api, backup=GREEN_BACKUP, **kw):
    return compliance.request_compliance("br4-rtr-01", backup=backup, api=api, sleep=lambda s: None, **kw)


def test_every_feature_compliant_is_green_and_the_job_is_asked_for_that_router():
    api = FakeApi()
    out = ask(api)
    assert out["status"] == "green" and out["red_features"] == []
    assert out["features"] == {f: True for f in FEATURES}
    (url, body), = api.posts
    assert url.endswith("/api/extras/jobs/job1/run/")
    assert body["data"] == {"device": ["dev1"], "fail_job_on_task_failure": False}


def test_a_non_compliant_feature_is_red_and_named():
    out = ask(FakeApi(red={"interfaces"}))
    assert out["status"] == "red" and out["red_features"] == ["interfaces"]
    assert "interfaces" in out["detail"] and out["features"]["interfaces"] is False


@pytest.mark.parametrize("kw", [{"job_status": "FAILURE"},
                                {"attempt": "FUTURE", "success": "2026-12-06T10:00:00Z"},
                                {"attempt": "2026-12-06T10:00:00Z", "success": "2026-12-06T10:00:00Z"}])
def test_a_failed_job_or_an_old_result_is_red(kw):
    assert ask(FakeApi(**kw))["status"] == "red"


def test_a_feature_without_a_result_is_grey():
    out = ask(FakeApi(missing={"dns"}))
    assert out["status"] == "grey" and out["features"]["dns"] is None


@pytest.mark.parametrize("b", [{"status": "red"}, {"status": "grey"}])
def test_no_green_backup_means_compliance_is_not_run(b):
    api = FakeApi()
    out = ask(api, backup=b)
    assert out["status"] == "grey" and not api.posts and "backup" in out["detail"]


@pytest.mark.parametrize("api", [FakeApi(job_enabled=False), FakeApi(run_status=403)])
def test_a_disabled_or_refused_job_is_grey(api):
    assert ask(api)["status"] == "grey"


def test_a_job_that_never_finishes_is_grey():
    ticks = iter(range(0, 10_000, 60))
    out = ask(FakeApi(polls_before_done=10_000), clock=lambda: next(ticks))
    assert out["status"] == "grey" and "not finished" in out["detail"]


def test_an_unreachable_nautobot_is_grey_and_does_not_raise():
    class Down:
        def get(self, *a, **k):
            raise ConnectionError("refused")
    out = ask(Down())
    assert out["status"] == "grey" and "ConnectionError" in out["detail"]


def test_the_daily_schedule_is_created_once_ten_minutes_after_the_backup():
    from orchestrator import backup
    api, said = FakeApi(job_enabled=False), []
    assert compliance.ensure_schedule(api=api, write=said.append) == 0
    assert api.patches and api.patches[0][1] == {"enabled": True}
    (url, body), = api.posts
    assert body["schedule"] == {"name": compliance.SCHEDULE_NAME, "interval": "custom", "crontab": "23 7 * * *"}
    assert body["data"]["platform"] == ["plat1"] and "device" not in body["data"]
    b_min, b_hour = backup.SCHEDULE_CRONTAB.split()[:2]
    c_min, c_hour = compliance.SCHEDULE_CRONTAB.split()[:2]
    assert b_hour == c_hour and int(c_min) - int(b_min) == 10


def test_an_existing_schedule_is_left_alone():
    api, said = FakeApi(schedules=[{"name": compliance.SCHEDULE_NAME, "interval": "custom", "crontab": "23 7 * * *"}]), []
    assert compliance.ensure_schedule(api=api, write=said.append) == 0
    assert not api.posts and said[0].startswith("unchanged")
