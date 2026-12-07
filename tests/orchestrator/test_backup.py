"""orchestrator/backup.py with Nautobot simulated (docs/06 B7).

What must hold: a backup is green only when Golden Config's job succeeded and the router's
last success is this run; a failed job or a failed router is red; an unreachable Nautobot, a
disabled job or a job that never finishes is grey; nothing raises (the push is already
confirmed); the daily schedule is created once, as a UTC crontab for every router.
Every green record names the commit that holds the router's backup file (docs/06 section 7,
criterion 4), also when the job had nothing to commit; if that commit can't be read, grey.
Git is simulated here too (holding_commit is replaced; no test touches a real clone).
"""

import pytest

from orchestrator import backup

START = "2026-12-07T15:00:00Z"
HELD = "dc7fb7f0123456789abcdef0123456789abcdef0"
REAL_HOLDING_COMMIT = backup.holding_commit   # kept before the fixture replaces it


@pytest.fixture(autouse=True)
def no_real_git(monkeypatch):
    """Every test sees one commit holding the file, unless it passes its own file_commit."""
    seen = []

    def fake(path):
        seen.append(path)
        return HELD
    monkeypatch.setattr(backup, "holding_commit", fake)
    return seen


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
                 logs=None, schedules=None, run_status=200, polls_before_done=0):
        self.job_enabled, self.job_status = job_enabled, job_status
        self.attempt, self.success = attempt, success
        self.logs = logs if logs is not None else [
            {"message": 'netops-lab-backups: the new Git repository hash is "48db57dee1a5ab92"'}]
        self.schedules = schedules or []
        self.run_status, self.polls = run_status, polls_before_done
        self.posts, self.patches = [], []

    _future = None

    def _time(self, v):
        """FUTURE: one time just after the job started, the same for attempt and success."""
        if v != "FUTURE":
            return v
        import datetime as dt
        if self._future is None:
            self._future = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=5)).strftime(
                "%Y-%m-%dT%H:%M:%S.%fZ")
        return self._future

    def get(self, url, params=None, timeout=None):
        if url.endswith("/api/extras/jobs/"):
            return Resp({"results": [{"id": "job1", "enabled": self.job_enabled}]})
        if url.endswith("/api/dcim/devices/"):
            return Resp({"results": [{"id": "dev1", "name": params["name"], "location": {"name": "BR1"}}]})
        if url.endswith("/api/dcim/platforms/"):
            return Resp({"results": [{"id": "plat1"}]})
        if "/api/extras/job-results/" in url:
            if self.polls:
                self.polls -= 1
                return Resp({"status": {"value": "RUNNING"}})
            return Resp({"status": {"value": self.job_status}})
        if url.endswith("/api/extras/job-logs/"):
            return Resp({"results": self.logs})
        if url.endswith("/api/plugins/golden-config/golden-config/"):
            return Resp({"results": [{"backup_last_attempt_date": self._time(self.attempt),
                                      "backup_last_success_date": self._time(self.success)}]})
        if url.endswith("/api/extras/scheduled-jobs/"):
            return Resp({"results": self.schedules})
        raise AssertionError(f"unexpected GET {url}")

    def post(self, url, json=None, timeout=None):
        self.posts.append((url, json))
        return Resp({"job_result": {"id": "res1"}} if self.run_status < 400 else {}, self.run_status)

    def patch(self, url, json=None, timeout=None):
        self.patches.append((url, json))
        return Resp()


def test_a_successful_backup_is_green_and_names_the_commit():
    out = backup.request_backup("br1-rtr-01", api=FakeApi(), sleep=lambda s: None)
    assert out["status"] == "green" and out["commit"] == "48db57dee1a5ab92"
    assert "commit 48db57d" in out["detail"]


def test_the_job_is_asked_for_that_one_router_and_never_fails_the_run():
    api = FakeApi()
    backup.request_backup("br1-rtr-01", api=api, sleep=lambda s: None)
    (url, body), = api.posts
    assert url.endswith("/api/extras/jobs/job1/run/")
    assert body["data"]["device"] == ["dev1"] and body["data"]["fail_job_on_task_failure"] is False


def test_no_change_to_commit_is_still_green():
    out = backup.request_backup("br1-rtr-01", api=FakeApi(logs=[{"message": "no configuration changes to commit."}]),
                                sleep=lambda s: None)
    assert out["status"] == "green" and out["commit"] is None and "no change" in out["detail"]


@pytest.mark.parametrize("kw", [
    {"job_status": "FAILURE"},
    {"attempt": "FUTURE", "success": "2026-12-06T10:00:00Z"},   # this attempt failed
])
def test_a_failed_job_or_router_is_red(kw):
    assert backup.request_backup("br1-rtr-01", api=FakeApi(**kw), sleep=lambda s: None)["status"] == "red"


def test_an_old_success_from_an_earlier_run_is_not_this_backup():
    old = "2026-12-06T10:00:00Z"
    out = backup.request_backup("br1-rtr-01", api=FakeApi(attempt=old, success=old), sleep=lambda s: None)
    assert out["status"] == "red"


@pytest.mark.parametrize("api", [FakeApi(job_enabled=False), FakeApi(run_status=403)])
def test_a_disabled_or_refused_job_is_grey(api):
    assert backup.request_backup("br1-rtr-01", api=api, sleep=lambda s: None)["status"] == "grey"


def test_a_job_that_never_finishes_is_grey():
    ticks = iter(range(0, 10_000, 60))
    out = backup.request_backup("br1-rtr-01", api=FakeApi(polls_before_done=10_000), sleep=lambda s: None,
                                clock=lambda: next(ticks))
    assert out["status"] == "grey" and "not finished" in out["detail"]


def test_an_unreachable_nautobot_is_grey_and_does_not_raise():
    class Down:
        def get(self, *a, **k):
            raise ConnectionError("refused")
    out = backup.request_backup("br1-rtr-01", api=Down())
    assert out["status"] == "grey" and "ConnectionError" in out["detail"]


def test_the_daily_schedule_is_created_once_as_a_utc_crontab_for_every_router():
    api, said = FakeApi(job_enabled=False), []
    assert backup.ensure_schedule(api=api, write=said.append) == 0
    assert api.patches and api.patches[0][1] == {"enabled": True}
    (url, body), = api.posts
    assert body["schedule"] == {"name": backup.SCHEDULE_NAME, "interval": "custom", "crontab": "13 7 * * *"}
    assert body["data"]["platform"] == ["plat1"] and "device" not in body["data"]


def test_an_existing_schedule_is_left_alone():
    api, said = FakeApi(schedules=[{"name": backup.SCHEDULE_NAME, "interval": {"value": "custom"},
                                    "crontab": "13 7 * * *", "time_zone": "UTC"}]), []
    assert backup.ensure_schedule(api=api, write=said.append) == 0
    assert api.posts == [] and said[-1].startswith("unchanged")


def test_a_green_record_names_the_commit_holding_the_file(no_real_git):
    out = backup.request_backup("br1-rtr-01", api=FakeApi(), sleep=lambda s: None)
    assert out["status"] == "green" and out["path"] == "br1/br1-rtr-01.cfg"
    assert out["file_commit"] == HELD and no_real_git == ["br1/br1-rtr-01.cfg"]
    assert "br1/br1-rtr-01.cfg at dc7fb7f" in out["detail"]


def test_no_change_still_names_the_commit_that_holds_the_backup():
    out = backup.request_backup("br1-rtr-01", api=FakeApi(logs=[{"message": "no configuration changes to commit."}]),
                                sleep=lambda s: None)
    assert out["status"] == "green" and out["commit"] is None and out["file_commit"] == HELD


def test_a_holding_commit_that_cant_be_read_is_grey_not_green():
    def broken(path):
        raise RuntimeError("git fetch: could not resolve host")
    out = backup.request_backup("br1-rtr-01", api=FakeApi(), sleep=lambda s: None, file_commit=broken)
    assert out["status"] == "grey" and out["file_commit"] is None
    assert "unknown" in out["detail"] and "could not resolve host" in out["detail"]


def test_a_failed_backup_never_looks_for_a_commit(no_real_git):
    out = backup.request_backup("br1-rtr-01", api=FakeApi(job_status="FAILURE"), sleep=lambda s: None)
    assert out["status"] == "red" and out["file_commit"] is None and no_real_git == []


def test_the_device_is_read_with_its_location():
    api = FakeApi()
    calls = []
    real_get = api.get

    def get(url, params=None, timeout=None):
        calls.append((url, params))
        return real_get(url, params=params, timeout=timeout)
    api.get = get
    backup.request_backup("br1-rtr-01", api=api, sleep=lambda s: None)
    (url, params), = [c for c in calls if c[0].endswith("/api/dcim/devices/")]
    assert params == {"name": "br1-rtr-01", "depth": 1}


@pytest.mark.parametrize("location, path", [
    ("BR1", "br1/br1-rtr-01.cfg"),
    ("DC", "dc/br1-rtr-01.cfg"),
    ("Branch One", "branch-one/br1-rtr-01.cfg"),
])
def test_the_path_follows_golden_configs_template(location, path):
    assert backup.backup_path(location, "br1-rtr-01") == path


def test_holding_commit_reads_origin_main_for_that_file(tmp_path):
    """A real Git run in a throwaway repo: a clone of a bare origin with two commits."""
    import subprocess

    def g(*args, cwd):
        subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)
    origin, work, clone = tmp_path / "origin.git", tmp_path / "work", tmp_path / "clone"
    g("init", "-q", "--bare", "-b", "main", str(origin), cwd=tmp_path)
    g("clone", "-q", str(origin), str(work), cwd=tmp_path)
    for k, v in {"user.email": "t@example.invalid", "user.name": "t"}.items():
        g("config", k, v, cwd=work)
    (work / "br1").mkdir()
    (work / "br1" / "br1-rtr-01.cfg").write_text("one\n")
    g("add", ".", cwd=work)
    g("commit", "-q", "-m", "br1", cwd=work)
    g("push", "-q", "origin", "main", cwd=work)
    g("clone", "-q", str(origin), str(clone), cwd=tmp_path)
    (work / "other.txt").write_text("x\n")
    g("add", ".", cwd=work)
    g("commit", "-q", "-m", "other file", cwd=work)
    g("push", "-q", "origin", "main", cwd=work)
    first = subprocess.run(["git", "-C", str(work), "log", "-1", "--format=%H", "--", "br1/br1-rtr-01.cfg"],
                           capture_output=True, text=True).stdout.strip()
    assert REAL_HOLDING_COMMIT("br1/br1-rtr-01.cfg", repo=clone) == first   # fetched: the clone was behind
    with pytest.raises(RuntimeError, match="no commit"):
        REAL_HOLDING_COMMIT("br9/br9-rtr-01.cfg", repo=clone)
