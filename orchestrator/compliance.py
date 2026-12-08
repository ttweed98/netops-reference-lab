"""Golden Config compliance through Nautobot (docs/07 M7, step g, G3).

After a confirmed push and its backup (docs/06 B7, orchestrator/backup.py), the orchestrator asks
Nautobot to run Golden Config's compliance job for that router, so the change shows in compliance
at once, not at the next daily run. The orchestrator never opens a device session: the job compares
the router's backup file with its intended file, both in Git, inside the Nautobot worker.

The result never changes the push's outcome: the change is already confirmed. It goes in the run
record:

    status  green  the job succeeded, the router's last compliance success is this run, and every
                   feature of compliance/arista_eos.yml is compliant
            red    the job or the router's comparison failed, or a feature is non-compliant
            grey   Nautobot couldn't be asked, the job didn't finish within TIMEOUT_S, the backup
                   wasn't green (nothing current to compare), or a feature has no result

    features      {feature: true | false | null} (null = no result for that feature)
    red_features  the non-compliant ones

Also: `python -m orchestrator compliance-schedule` creates the daily scheduled job once:
"Daily compliance (docs/07 M7)", 07:23 UTC, ten minutes after the daily backup (07:13 UTC).
"""

import datetime as dt
import time
from pathlib import Path

import yaml

from orchestrator.backup import NAUTOBOT, PLATFORM, _value, _when, session

TIMEOUT_S = 180
POLL_S = 2
RULES = Path(__file__).resolve().parent.parent / "compliance" / "arista_eos.yml"
SCHEDULE_NAME = "Daily compliance (docs/07 M7)"
SCHEDULE_CRONTAB = "23 7 * * *"   # UTC, as the backup schedule: 10 minutes after it (07:13)


def features(path: Path = RULES) -> list[str]:
    return [f["name"] for f in yaml.safe_load(path.read_text())["features"]]


def _compliance_job(api) -> dict:
    r = api.get(f"{NAUTOBOT}/api/extras/jobs/", timeout=30,
                params={"module_name": "nautobot_golden_config.jobs", "job_class_name": "ComplianceJob"})
    r.raise_for_status()
    found = r.json().get("results", [])
    if not found:
        raise RuntimeError("Golden Config's ComplianceJob was not found")
    return found[0]


def results(api, device: str) -> dict:
    """{feature: compliant (bool)} as Golden Config stored them for one router."""
    rules = api.get(f"{NAUTOBOT}/api/plugins/golden-config/compliance-rule/", timeout=30,
                    params={"platform": PLATFORM, "depth": 1, "limit": 1000}).json().get("results", [])
    feature_of = {r["id"]: (r.get("feature") or {}).get("name") for r in rules}
    rows = api.get(f"{NAUTOBOT}/api/plugins/golden-config/config-compliance/", timeout=30,
                   params={"device": device, "limit": 1000}).json().get("results", [])
    out = {}
    for row in rows:
        rule = row.get("rule")
        name = feature_of.get(rule.get("id") if isinstance(rule, dict) else rule)
        if name:
            out[name] = row.get("compliance")
    return out


def request_compliance(device: str, backup: dict | None = None, api=None, sleep=time.sleep,
                       clock=time.monotonic, names: list[str] | None = None) -> dict:
    """Run Golden Config's compliance job for one router and judge the result. Never raises."""
    out = {"status": "grey", "device": device, "job_result": None, "job_status": None,
           "features": {}, "red_features": [], "detail": ""}
    if backup is not None and backup.get("status") != "green":
        out["detail"] = f"not run: the backup is {backup.get('status')} (nothing current to compare)"
        return out
    try:
        names = names or features()
        api = api or session()
        job = _compliance_job(api)
        if not job.get("enabled"):
            out["detail"] = ("Golden Config's compliance job is disabled "
                             "(golden_config.py --compliance or orchestrator compliance-schedule enables it)")
            return out
        dev = api.get(f"{NAUTOBOT}/api/dcim/devices/", params={"name": device}, timeout=30).json()["results"]
        if not dev:
            out["detail"] = f"no device {device} in Nautobot"
            return out
        started = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
        r = api.post(f"{NAUTOBOT}/api/extras/jobs/{job['id']}/run/", timeout=30,
                     json={"data": {"device": [dev[0]["id"]], "fail_job_on_task_failure": False}})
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
        rows = api.get(f"{NAUTOBOT}/api/plugins/golden-config/golden-config/", params={"device": device},
                       timeout=30).json().get("results", [])
        attempt = _when(rows[0].get("compliance_last_attempt_date")) if rows else None
        success = _when(rows[0].get("compliance_last_success_date")) if rows else None
        if not (out["job_status"] == "SUCCESS" and attempt and attempt == success and success >= started):
            out["status"] = "red"
            out["detail"] = f"job {out['job_status']}; last attempt {attempt}, last success {success}"
            return out
        found = results(api, device)
        out["features"] = {n: found.get(n) for n in names}
        out["red_features"] = [n for n in names if found.get(n) is False]
        unknown = [n for n in names if found.get(n) is None]
        if out["red_features"]:
            out["status"] = "red"
            out["detail"] = f"non-compliant: {', '.join(out['red_features'])} (compared {success:%Y-%m-%dT%H:%M:%SZ})"
        elif unknown:
            out["detail"] = f"no result for: {', '.join(unknown)}"
        else:
            out["status"] = "green"
            out["detail"] = f"{len(names)} of {len(names)} features compliant (compared {success:%Y-%m-%dT%H:%M:%SZ})"
    except Exception as err:  # noqa: BLE001 - the push is already confirmed; report, never raise
        out["detail"] = f"{type(err).__name__}: {err}"
    return out


def ensure_schedule(api=None, write=print) -> int:
    """Create the daily scheduled compliance run once (G3). Changes nothing if it exists."""
    api = api or session()
    job = _compliance_job(api)
    if not job.get("enabled"):
        api.patch(f"{NAUTOBOT}/api/extras/jobs/{job['id']}/", json={"enabled": True}, timeout=30).raise_for_status()
        write("enabled    job Perform Configuration Compliance")
    existing = api.get(f"{NAUTOBOT}/api/extras/scheduled-jobs/", params={"name": SCHEDULE_NAME}, timeout=30).json()
    for s in existing.get("results", []):
        if s.get("name") == SCHEDULE_NAME:
            write(f"unchanged  scheduled job '{SCHEDULE_NAME}': {_value(s.get('interval'))} "
                  f"{s.get('crontab', '')} ({s.get('time_zone', '')})")
            return 0
    platform = api.get(f"{NAUTOBOT}/api/dcim/platforms/", params={"name": PLATFORM}, timeout=30).json()["results"][0]
    r = api.post(f"{NAUTOBOT}/api/extras/jobs/{job['id']}/run/", timeout=30, json={
        "data": {"platform": [platform["id"]], "fail_job_on_task_failure": False},
        "schedule": {"name": SCHEDULE_NAME, "interval": "custom", "crontab": SCHEDULE_CRONTAB}})
    if r.status_code >= 400:
        write(f"REFUSED    scheduled job: HTTP {r.status_code}: {r.text[:300]}")
        return 1
    write(f"created    scheduled job '{SCHEDULE_NAME}': crontab {SCHEDULE_CRONTAB} (UTC), every router")
    return 0
