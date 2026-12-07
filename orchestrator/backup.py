"""Backups through Nautobot (docs/06-backups-design.md B7).

After a confirmed push, the orchestrator asks Nautobot to back up that router, so the change is
in the backup history at once, not at the next daily run (DISA ARST-ND-000820: back up the
configuration when it changes). The orchestrator never opens a device session: Golden Config's
backup job does the read, in the Nautobot worker, as the read-only svc-backup.

The result never changes the push's outcome: the change is already confirmed. A backup that
fails is red in the run record (and red in `collector backups`); the daily job tries again.

    status  green  the job succeeded, Golden Config's last success for the router is this run,
                   and the commit holding the router's backup file is known
            red    the job or the router's backup failed
            grey   Nautobot couldn't be asked, the job didn't finish within TIMEOUT_S, or the
                   backup succeeded but the commit holding its file couldn't be read

The record names the backup commit either way (docs/06 section 7, criterion 4): `commit` is the
commit this job made (None when the router's text was unchanged), and `file_commit` is the commit
on origin/main of netops-lab-backups that holds the router's file after the job, read with
`git log -1 -- <site>/<router>.cfg` after a fetch (the fetch moves remote refs only, never the
working tree, which the run-record code pulls and pushes).

Also: `python -m orchestrator backup-schedule` creates the daily scheduled job (B7) once.
"""

import datetime as dt
import re
import subprocess
import time

from orchestrator.runrecord import BACKUPS

NAUTOBOT = "http://localhost:8080"
TIMEOUT_S = 180
POLL_S = 2
COMMIT_MESSAGE = "Router configuration backups (Golden Config, read-only svc-backup)"
# Daily schedule (docs/06 B7): a crontab in Nautobot's time zone, UTC (TIME_ZONE is not set in
# nautobot_config.py). 07:13 UTC = 02:13 New York in winter, 03:13 in summer; both well before
# the 05:47 certificate renewal.
SCHEDULE_NAME = "Daily router backups (docs/06 B7)"
SCHEDULE_CRONTAB = "13 7 * * *"
PLATFORM = "arista_eos"
NEW_HASH = re.compile(r'new Git repository hash is "([0-9a-f]{7,40})"')


def slug(name: str) -> str:
    """Django's slugify, as Golden Config's backup path template uses it on the location name
    (the same rule as collector/backups.py; kept here so the write path never imports the read path)."""
    return re.sub(r"[-\s]+", "-", re.sub(r"[^\w\s-]", "", name.lower())).strip("-_")


def backup_path(location: str, device: str) -> str:
    """Golden Config's backup path: {{obj.location.name|slugify}}/{{obj.name}}.cfg (docs/06 section 2)."""
    return f"{slug(location)}/{device}.cfg"


def holding_commit(path: str, repo=BACKUPS) -> str:
    """The commit on origin/main that last changed `path` in netops-lab-backups. Raises if unknown."""
    f = subprocess.run(["git", "-C", str(repo), "fetch", "-q", "origin"], capture_output=True, text=True, timeout=60)
    if f.returncode:
        raise RuntimeError(f"git fetch: {f.stderr.strip()[:200]}")
    r = subprocess.run(["git", "-C", str(repo), "log", "-1", "--format=%H", "origin/main", "--", path],
                       capture_output=True, text=True, timeout=30)
    sha = r.stdout.strip()
    if r.returncode or not sha:
        raise RuntimeError(f"no commit on origin/main holds {path}" + (f": {r.stderr.strip()[:200]}" if r.stderr else ""))
    return sha


def session():
    import requests
    from executor.inventory import nautobot_token
    s = requests.Session()
    s.headers.update({"Authorization": f"Token {nautobot_token()}", "Accept": "application/json"})
    return s


def _value(v):
    return v["value"] if isinstance(v, dict) else v


def _backup_job(api) -> dict:
    r = api.get(f"{NAUTOBOT}/api/extras/jobs/", timeout=30,
                params={"module_name": "nautobot_golden_config.jobs", "job_class_name": "BackupJob"})
    r.raise_for_status()
    found = r.json().get("results", [])
    if not found:
        raise RuntimeError("Golden Config's BackupJob was not found")
    return found[0]


def _when(value):
    return dt.datetime.fromisoformat(value.replace("Z", "+00:00")) if value else None


def request_backup(device: str, api=None, sleep=time.sleep, clock=time.monotonic,
                   file_commit=None) -> dict:
    """Run Golden Config's backup job for one router and judge the result. Never raises."""
    out = {"status": "grey", "device": device, "job_result": None, "job_status": None, "commit": None,
           "path": None, "file_commit": None, "detail": ""}
    try:
        api = api or session()
        job = _backup_job(api)
        if not job.get("enabled"):
            out["detail"] = "Golden Config's backup job is disabled (golden_config.py --backup enables it)"
            return out
        dev = api.get(f"{NAUTOBOT}/api/dcim/devices/", params={"name": device, "depth": 1},
                      timeout=30).json()["results"]
        if not dev:
            out["detail"] = f"no device {device} in Nautobot"
            return out
        out["path"] = backup_path((dev[0].get("location") or {}).get("name", ""), device)
        started = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
        r = api.post(f"{NAUTOBOT}/api/extras/jobs/{job['id']}/run/", timeout=30, json={"data": {
            "device": [dev[0]["id"]], "fail_job_on_task_failure": False, "commit_message": COMMIT_MESSAGE}})
        if r.status_code >= 400:
            out["detail"] = f"job refused: HTTP {r.status_code}"
            return out
        body = r.json()
        result = body.get("job_result") or body
        out["job_result"] = result["id"] if isinstance(result, dict) else result
        t0 = clock()
        while clock() - t0 < TIMEOUT_S:
            st = _value(api.get(f"{NAUTOBOT}/api/extras/job-results/{out['job_result']}/", timeout=10).json()["status"])
            out["job_status"] = st
            if st in ("SUCCESS", "FAILURE", "REVOKED"):
                break
            sleep(POLL_S)
        else:
            out["detail"] = f"job not finished after {TIMEOUT_S} s"
            return out
        logs = api.get(f"{NAUTOBOT}/api/extras/job-logs/", params={"job_result": out["job_result"], "limit": 500},
                       timeout=10).json().get("results", [])
        for entry in logs:
            m = NEW_HASH.search(entry.get("message", ""))
            if m:
                out["commit"] = m.group(1)
        rows = api.get(f"{NAUTOBOT}/api/plugins/golden-config/golden-config/", params={"device": device},
                       timeout=30).json().get("results", [])
        attempt = _when(rows[0].get("backup_last_attempt_date")) if rows else None
        success = _when(rows[0].get("backup_last_success_date")) if rows else None
        if out["job_status"] == "SUCCESS" and attempt and attempt == success and success >= started:
            done = (f"backed up at {success:%Y-%m-%dT%H:%M:%SZ}; "
                    + (f"commit {out['commit'][:7]}" if out["commit"] else "no change to commit"))
            try:
                out["file_commit"] = (file_commit or holding_commit)(out["path"])
            except Exception as err:  # noqa: BLE001 - the backup is taken, but where it is is unknown: grey
                out["detail"] = f"{done}; commit holding {out['path']} unknown: {type(err).__name__}: {err}"
                return out
            out["status"] = "green"
            out["detail"] = f"{done}; {out['path']} at {out['file_commit'][:7]}"
        else:
            out["status"] = "red"
            out["detail"] = (f"job {out['job_status']}; last attempt {attempt}, last success {success}")
    except Exception as err:  # noqa: BLE001 - the push is already confirmed; report, never raise
        out["detail"] = f"{type(err).__name__}: {err}"
    return out


def ensure_schedule(api=None, write=print) -> int:
    """Create the daily scheduled backup once (B7). Changes nothing if it exists."""
    api = api or session()
    job = _backup_job(api)
    if not job.get("enabled"):
        api.patch(f"{NAUTOBOT}/api/extras/jobs/{job['id']}/", json={"enabled": True}, timeout=30).raise_for_status()
        write("enabled    job Backup Configurations")
    existing = api.get(f"{NAUTOBOT}/api/extras/scheduled-jobs/", params={"name": SCHEDULE_NAME}, timeout=30).json()
    for s in existing.get("results", []):
        if s.get("name") == SCHEDULE_NAME:
            write(f"unchanged  scheduled job '{SCHEDULE_NAME}': {_value(s.get('interval'))} "
                  f"{s.get('crontab', '')} ({s.get('time_zone', '')})")
            return 0
    platform = api.get(f"{NAUTOBOT}/api/dcim/platforms/", params={"name": PLATFORM}, timeout=30).json()["results"][0]
    r = api.post(f"{NAUTOBOT}/api/extras/jobs/{job['id']}/run/", timeout=30, json={
        "data": {"platform": [platform["id"]], "fail_job_on_task_failure": False, "commit_message": COMMIT_MESSAGE},
        "schedule": {"name": SCHEDULE_NAME, "interval": "custom", "crontab": SCHEDULE_CRONTAB}})
    if r.status_code >= 400:
        write(f"REFUSED    scheduled job: HTTP {r.status_code}: {r.text[:300]}")
        return 1
    write(f"created    scheduled job '{SCHEDULE_NAME}': crontab {SCHEDULE_CRONTAB} (UTC), every router")
    return 0
