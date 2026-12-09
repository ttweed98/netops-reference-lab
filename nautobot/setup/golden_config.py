"""Golden Config settings for the lab, and the intended-config proof (design doc §4.1, §4.5).

Applies the one Golden Config Setting. Changes only what differs and never deletes,
the same rule as the seed and git_repos.py:

  Scope      the setting's dynamic group: devices on platform arista_eos (the routers)
  Query      SoTAgg = "sotagg.graphql", synced from the lab repo's graphql_queries/
  Templates  lab repo, templates/{{obj.platform.network_driver}}.j2
  Intended   netops-lab-intended, {{obj.location.name|slugify}}/{{obj.name}}.cfg
  Backups    netops-lab-backups, same path form (used from Phase 6)

A fresh Golden Config install creates one setting ("Default Settings") whose dynamic
group has an empty filter, which matches EVERY device. This script adopts that
setting and narrows its scope; it stops if it finds more than one setting.
Deploy stays off in nautobot_config.py; Nautobot never changes the network. Plans are on
(docs/07 M12, J2): a person generates and approves a plan in Nautobot, and only the
orchestrator pushes it.

With --backup [router ...] it runs Golden Config's "Backup Configurations" job (Phase 6,
docs/06) for the named routers, or every router in scope, and reports each router's last
attempt and last success. The job logs in with each router's Secrets Group (lab-backup,
the read-only svc-backup) over eAPI with the router's certificate verified (config context
lab-nornir), applies the Config Replace rules (backup_rules.py --apply first), and commits
to netops-lab-backups. A router that fails is reported; the others are still committed.

With --compliance [router ...] it runs Golden Config's "Perform Configuration Compliance" job
(docs/07 M7, step g) for the named routers, or every router in scope: the job compares each
router's backup with its intended config, feature by feature (compliance/arista_eos.yml, loaded by
compliance_rules.py --apply). It reports each router's last compliance attempt and success and
its non-compliant features. It changes nothing on a router.

With --plans it enables Golden Config's "Generate Config Plans" job (Nautobot installs jobs
disabled) so a person can make a plan in Nautobot (docs/07 M12, J2), makes sure the two deploy jobs
stay disabled (Golden Config's own deploy is never used: the orchestrator pushes plans), and checks
the five plan statuses exist. It changes nothing on a router.

With --run it also runs Golden Config's "Generate Intended Configurations" job for
the in-scope routers, then compares each stored intended config with the CI golden
file tests/expected/<router>.cfg. Both hold secret REFERENCES, never values.
Golden Config writes the rendered text without Jinja's final newline, so a file that
differs only by that last newline is reported as such, not as a failure. Then it runs
compliance for every router, so compliance always compares against the new intended configs
(a compliance result older than the intended config is grey in the evidence, G5).

Usage (from the repo's top folder):
    uv run python nautobot/setup/golden_config.py          # apply the settings
    uv run python nautobot/setup/golden_config.py --run    # apply, generate, compare
    uv run python nautobot/setup/golden_config.py --backup br1-rtr-01   # apply, back up one router
    uv run python nautobot/setup/golden_config.py --backup               # apply, back up every router
    uv run python nautobot/setup/golden_config.py --compliance br4-rtr-01   # apply, compliance for one router
    uv run python nautobot/setup/golden_config.py --compliance           # apply, compliance for every router
    uv run python nautobot/setup/golden_config.py --plans                # apply, plan job on, deploy jobs off
"""

import difflib
import sys
import time
from pathlib import Path

import pynautobot
import requests

ROOT = Path(__file__).resolve().parent.parent.parent
URL = "http://localhost:8080"
EXPECTED = ROOT / "tests" / "expected"
DOWNLOADS = Path("/mnt/c/Users/tonyt/Downloads")

PLATFORM = "arista_eos"
QUERY_NAME = "sotagg.graphql"              # Nautobot names a Git-synced query after its file
QUERY_START = "query ($device_id: ID!)"    # Golden Config refuses a query that starts otherwise
PATH_TEMPLATE = "{{obj.location.name|slugify}}/{{obj.name}}.cfg"
SETTINGS = {
    "jinja_repository": "netops-reference-lab",
    "jinja_path_template": "templates/{{obj.platform.network_driver}}.j2",
    "intended_repository": "netops-lab-intended",
    "intended_path_template": PATH_TEMPLATE,
    "backup_repository": "netops-lab-backups",
    "backup_path_template": PATH_TEMPLATE,
}
SCOPE_FILTER = {"platform": [PLATFORM]}

counts = {"updated": 0, "unchanged": 0, "created": 0}


def token():
    for line in (ROOT / "nautobot" / ".env").read_text().splitlines():
        if line.startswith("NAUTOBOT_SUPERUSER_API_TOKEN="):
            return line.split("=", 1)[1].strip()
    sys.exit("golden_config: NAUTOBOT_SUPERUSER_API_TOKEN not found in nautobot/.env")


def ref_id(value):
    if value is None:
        return None
    return value["id"] if isinstance(value, dict) else getattr(value, "id", value)


def apply_changes(obj, wanted, label, compare):
    current = {k: compare.get(k, lambda v: v)(getattr(obj, k, None)) for k in wanted}
    diff = {k: v for k, v in wanted.items() if current[k] != v}
    if diff:
        obj.update(diff)
        counts["updated"] += 1
        print(f"  updated    {label}: {', '.join(sorted(diff))}")
    else:
        counts["unchanged"] += 1
        print(f"  unchanged  {label}")


def apply_settings(nb, session):
    print("SoTAgg query")
    query = nb.extras.graphql_queries.get(name=QUERY_NAME)
    if query is None:
        sys.exit(f"  No GraphQL query named {QUERY_NAME}. Run nautobot/setup/git_repos.py to sync the lab repo.")
    if not query.query.lstrip().startswith(QUERY_START):
        sys.exit(f"  {QUERY_NAME} does not start with `{QUERY_START}`; Golden Config would refuse it.\n"
                 "  Commit the corrected graphql_queries/sotagg.graphql, push, and rerun git_repos.py.")
    print(f"  ok         {QUERY_NAME} starts with `{QUERY_START}`")

    repos = {}
    for name in {v for k, v in SETTINGS.items() if k.endswith("_repository")}:
        repo = nb.extras.git_repositories.get(name=name)
        if repo is None:
            sys.exit(f"  Git repository {name} not found. Run nautobot/setup/git_repos.py first.")
        repos[name] = repo.id

    print("Golden Config Setting")
    settings = list(nb.plugins.golden_config.golden_config_settings.all())
    if len(settings) > 1:
        sys.exit("  More than one Golden Config Setting exists: " + ", ".join(s.name for s in settings)
                 + "\n  Stopping; decide which one stays before changing anything.")
    if not settings:
        group = nb.extras.dynamic_groups.create(name="golden-config-arista-eos", content_type="dcim.device",
                                                group_type="dynamic-filter", filter=SCOPE_FILTER)
        counts["created"] += 1
        print(f"  created    dynamic group {group.name}")
        setting = nb.plugins.golden_config.golden_config_settings.create(
            name="Default Settings", slug="default", dynamic_group=group.id)
        counts["created"] += 1
        print(f"  created    setting {setting.name}")
    setting = settings[0] if settings else setting

    # Read and patch the group as plain JSON: pynautobot turns a nested dict such as
    # `filter` into a Record, which never compares equal to a dict.
    group_url = f"{URL}/api/extras/dynamic-groups/{ref_id(setting.dynamic_group)}/"
    group = session.get(group_url, timeout=30).json()
    scope = {"filter": SCOPE_FILTER, "description": "Golden Config scope: every router (platform arista_eos)"}
    diff = {k: v for k, v in scope.items() if group.get(k) != v}
    if diff:
        r = session.patch(group_url, json=diff, timeout=30)
        if r.status_code >= 400:
            sys.exit(f"  Scope refused: HTTP {r.status_code}: {r.text[:500]}")
        counts["updated"] += 1
        print(f"  updated    scope (dynamic group {group['name']}): {', '.join(sorted(diff))}"
              f" (was filter {group.get('filter')})")
    else:
        counts["unchanged"] += 1
        print(f"  unchanged  scope (dynamic group {group['name']})")

    wanted = {k: (repos[v] if k.endswith("_repository") else v) for k, v in SETTINGS.items()}
    wanted["sot_agg_query"] = query.id
    compare = {k: ref_id for k in wanted if k.endswith("_repository")}
    compare["sot_agg_query"] = ref_id
    apply_changes(setting, wanted, f"setting {setting.name}", compare)

    members = session.get(f"{group_url}members/", params={"limit": 100},
                          timeout=30).json().get("results", [])
    names = sorted((m.get("display") or m.get("name") or "?") for m in members)
    print(f"\n  In scope: {len(names)} device(s): {', '.join(names)}")
    print(f"\nDone: {counts['created']} created, {counts['updated']} updated, {counts['unchanged']} unchanged.")
    return names


def run_intended(nb, session):
    print("\nGenerate Intended Configurations")
    jobs = session.get(f"{URL}/api/extras/jobs/", timeout=30,
                       params={"module_name": "nautobot_golden_config.jobs", "job_class_name": "IntendedJob"}).json()
    if not jobs.get("results"):
        sys.exit("  Golden Config's IntendedJob was not found.")
    job = jobs["results"][0]
    if not job.get("enabled"):
        session.patch(f"{URL}/api/extras/jobs/{job['id']}/", json={"enabled": True}, timeout=30).raise_for_status()
        print("  enabled    job Generate Intended Configurations (Nautobot installs jobs disabled)")
    platform = nb.dcim.platforms.get(name=PLATFORM)
    r = session.post(f"{URL}/api/extras/jobs/{job['id']}/run/", timeout=30, json={"data": {
        "platform": [str(platform.id)],
        "fail_job_on_task_failure": True,
        "commit_message": "Intended configs from templates and Nautobot intent",
    }})
    if r.status_code >= 400:
        sys.exit(f"  Job refused: HTTP {r.status_code}: {r.text[:500]}")
    body = r.json()
    result = body.get("job_result") or body
    result_id = result["id"] if isinstance(result, dict) else result
    status = "PENDING"
    for _ in range(150):  # up to 5 minutes
        status = session.get(f"{URL}/api/extras/job-results/{result_id}/", timeout=10).json()["status"]
        status = status["value"] if isinstance(status, dict) else status
        if status in ("SUCCESS", "FAILURE", "REVOKED"):
            break
        time.sleep(2)
    print(f"  job        {status}")
    logs = session.get(f"{URL}/api/extras/job-logs/", params={"job_result": result_id, "limit": 500},
                       timeout=10).json().get("results", [])
    for entry in logs:
        level = entry.get("log_level")
        level = level["value"] if isinstance(level, dict) else level
        if level in ("warning", "error", "critical", "failure"):
            print(f"             {level}: {entry.get('message', '')[:300]}")
    return status == "SUCCESS"


def run_backup(nb, session, names):
    """Run Golden Config's backup job for these routers; report each one's attempt and success."""
    print(f"\nBackup Configurations: {', '.join(names)}")
    rules = session.get(f"{URL}/api/plugins/golden-config/config-replace/", params={"limit": 1000},
                        timeout=30).json().get("results", [])
    if not any(r["name"].startswith("10-intent-") for r in rules):
        sys.exit("  No secret-replacement rules in Golden Config: run nautobot/setup/backup_rules.py --apply first.")
    jobs = session.get(f"{URL}/api/extras/jobs/", timeout=30,
                       params={"module_name": "nautobot_golden_config.jobs", "job_class_name": "BackupJob"}).json()
    if not jobs.get("results"):
        sys.exit("  Golden Config's BackupJob was not found.")
    job = jobs["results"][0]
    if not job.get("enabled"):
        session.patch(f"{URL}/api/extras/jobs/{job['id']}/", json={"enabled": True}, timeout=30).raise_for_status()
        print("  enabled    job Backup Configurations (Nautobot installs jobs disabled)")
    ids = []
    for name in names:
        dev = nb.dcim.devices.get(name=name)
        if dev is None:
            sys.exit(f"  No device {name} in Nautobot.")
        ids.append(str(dev.id))
    started = time.time()
    r = session.post(f"{URL}/api/extras/jobs/{job['id']}/run/", timeout=30, json={"data": {
        "device": ids,
        "fail_job_on_task_failure": False,   # one router's failure must not stop the others' backups
        "commit_message": "Router configuration backups (Golden Config, read-only svc-backup)",
    }})
    if r.status_code >= 400:
        sys.exit(f"  Job refused: HTTP {r.status_code}: {r.text[:500]}")
    body = r.json()
    result = body.get("job_result") or body
    result_id = result["id"] if isinstance(result, dict) else result
    status = "PENDING"
    for _ in range(150):  # up to 5 minutes
        status = session.get(f"{URL}/api/extras/job-results/{result_id}/", timeout=10).json()["status"]
        status = status["value"] if isinstance(status, dict) else status
        if status in ("SUCCESS", "FAILURE", "REVOKED"):
            break
        time.sleep(2)
    print(f"  job        {status} ({time.time() - started:.0f} s)")
    logs = session.get(f"{URL}/api/extras/job-logs/", params={"job_result": result_id, "limit": 500},
                       timeout=10).json().get("results", [])
    for entry in logs:
        level = entry.get("log_level")
        level = level["value"] if isinstance(level, dict) else level
        message = entry.get("message", "")
        if level in ("warning", "error", "critical", "failure") or "hash is" in message:
            print(f"             {level}: {message[:300]}")
    failed = 0
    for name in names:
        rows = session.get(f"{URL}/api/plugins/golden-config/golden-config/", params={"device": name},
                           timeout=30).json().get("results", [])
        attempt = rows[0].get("backup_last_attempt_date") if rows else None
        success = rows[0].get("backup_last_success_date") if rows else None
        ok = bool(attempt) and attempt == success
        failed += not ok
        print(f"  {'green' if ok else 'RED  '}      {name}: last attempt {attempt}, last success {success}")
    print(f"\n{len(names) - failed} of {len(names)} backed up.")
    return status == "SUCCESS" and failed == 0


def run_compliance(nb, session, names):
    """Run Golden Config's compliance job for these routers; report each one's result per feature."""
    print(f"\nPerform Configuration Compliance: {', '.join(names)}")
    rules = session.get(f"{URL}/api/plugins/golden-config/compliance-rule/", timeout=30,
                        params={"platform": PLATFORM, "depth": 1, "limit": 1000}).json().get("results", [])
    if not rules:
        sys.exit("  No compliance rules in Golden Config: run nautobot/setup/compliance_rules.py --apply first.")
    feature_of = {r["id"]: (r.get("feature") or {}).get("name") for r in rules}
    jobs = session.get(f"{URL}/api/extras/jobs/", timeout=30,
                       params={"module_name": "nautobot_golden_config.jobs", "job_class_name": "ComplianceJob"}).json()
    if not jobs.get("results"):
        sys.exit("  Golden Config's ComplianceJob was not found.")
    job = jobs["results"][0]
    if not job.get("enabled"):
        session.patch(f"{URL}/api/extras/jobs/{job['id']}/", json={"enabled": True}, timeout=30).raise_for_status()
        print("  enabled    job Perform Configuration Compliance (Nautobot installs jobs disabled)")
    ids = []
    for name in names:
        dev = nb.dcim.devices.get(name=name)
        if dev is None:
            sys.exit(f"  No device {name} in Nautobot.")
        ids.append(str(dev.id))
    started = time.time()
    r = session.post(f"{URL}/api/extras/jobs/{job['id']}/run/", timeout=30, json={"data": {
        "device": ids, "fail_job_on_task_failure": False}})
    if r.status_code >= 400:
        sys.exit(f"  Job refused: HTTP {r.status_code}: {r.text[:500]}")
    body = r.json()
    result = body.get("job_result") or body
    result_id = result["id"] if isinstance(result, dict) else result
    status = "PENDING"
    for _ in range(150):  # up to 5 minutes
        status = session.get(f"{URL}/api/extras/job-results/{result_id}/", timeout=10).json()["status"]
        status = status["value"] if isinstance(status, dict) else status
        if status in ("SUCCESS", "FAILURE", "REVOKED"):
            break
        time.sleep(2)
    print(f"  job        {status} ({time.time() - started:.0f} s)")
    logs = session.get(f"{URL}/api/extras/job-logs/", params={"job_result": result_id, "limit": 500},
                       timeout=10).json().get("results", [])
    for entry in logs:
        level = entry.get("log_level")
        level = level["value"] if isinstance(level, dict) else level
        if level in ("warning", "error", "critical", "failure"):
            print(f"             {level}: {entry.get('message', '')[:300]}")
    bad, total, compliant = 0, 0, 0
    for name in names:
        rows = session.get(f"{URL}/api/plugins/golden-config/golden-config/", params={"device": name},
                           timeout=30).json().get("results", [])
        attempt = rows[0].get("compliance_last_attempt_date") if rows else None
        success = rows[0].get("compliance_last_success_date") if rows else None
        results = session.get(f"{URL}/api/plugins/golden-config/config-compliance/", timeout=30,
                              params={"device": name, "limit": 1000}).json().get("results", [])
        by_feature = {}
        for row in results:
            rule = row.get("rule")
            by_feature[feature_of.get(rule.get("id") if isinstance(rule, dict) else rule)] = row.get("compliance")
        red = sorted(f for f, ok in by_feature.items() if ok is False)
        ran = bool(attempt) and attempt == success
        total += len(by_feature)
        compliant += sum(1 for ok in by_feature.values() if ok is True)
        good = ran and not red and len(by_feature) == len(rules)
        bad += not good
        print(f"  {'green' if good else 'RED  '}      {name}: {sum(1 for ok in by_feature.values() if ok is True)} of "
              f"{len(rules)} features compliant" + (f"; non-compliant: {', '.join(red)}" if red else "")
              + ("" if ran else f"; last attempt {attempt}, last success {success}"))
    print(f"\n{compliant} of {len(names) * len(rules)} router-features compliant.")
    return status == "SUCCESS" and bad == 0


def compare(session, names):
    print("\nStored intended config vs tests/expected/ (both hold secret references)")
    report, failed = [], 0
    for name in names:
        expected_file = EXPECTED / f"{name}.cfg"
        rows = session.get(f"{URL}/api/plugins/golden-config/golden-config/", params={"device": name},
                           timeout=30).json().get("results", [])
        stored = rows[0].get("intended_config") if rows else None
        if stored is None or not expected_file.exists():
            failed += 1
            print(f"  MISSING    {name}: {'no intended config stored' if stored is None else 'no golden file'}")
            continue
        expected = expected_file.read_text()
        if stored == expected:
            print(f"  identical  {name}")
        elif stored + "\n" == expected:
            print(f"  identical  {name} (without the final newline, as Golden Config writes it)")
        else:
            failed += 1
            diff = list(difflib.unified_diff(expected.splitlines(), stored.splitlines(),
                                             f"tests/expected/{name}.cfg", f"Golden Config {name}", lineterm=""))
            changed = sum(1 for l in diff if l[:1] in "+-" and l[:3] not in ("+++", "---"))
            print(f"  DIFFERS    {name}: {changed} line(s)")
            report += diff + [""]
    if report:
        out = DOWNLOADS / "golden-config-intended-diff.txt"
        out.write_text("\n".join(report) + "\n")
        print(f"\n  Differences written to {out}")
    print(f"\n{len(names) - failed} of {len(names)} identical.")
    return failed == 0


PLAN_JOB = "GenerateConfigPlans"
DEPLOY_JOBS = ("DeployConfigPlans", "DeployConfigPlanJobButtonReceiver")
PLAN_STATUSES = ("Not Approved", "Approved", "In Progress", "Completed", "Failed")


def enable_plans(session) -> bool:
    """docs/07 M12, J2: the plan job on, Golden Config's deploy jobs off, the plan statuses there."""
    print("\nConfig plans (docs/07 M12)")
    ok = True
    for cls in (PLAN_JOB, *DEPLOY_JOBS):
        jobs = session.get(f"{URL}/api/extras/jobs/", timeout=30, params={
            "module_name": "nautobot_golden_config.jobs", "job_class_name": cls}).json().get("results", [])
        if not jobs:
            print(f"  red        job {cls} not found")
            ok = False
            continue
        job, want = jobs[0], cls == PLAN_JOB
        if bool(job.get("enabled")) != want:
            session.patch(f"{URL}/api/extras/jobs/{job['id']}/", json={"enabled": want},
                          timeout=30).raise_for_status()
            print(f"  {'enabled ' if want else 'disabled'}   job {job.get('name', cls)}")
        else:
            print(f"  unchanged  job {job.get('name', cls)} {'enabled' if want else 'disabled'}")
    have = {r["name"] for r in session.get(f"{URL}/api/extras/statuses/", timeout=30, params={
        "content_types": "nautobot_golden_config.configplan", "limit": 100}).json().get("results", [])}
    missing = [n for n in PLAN_STATUSES if n not in have]
    print(f"  {'red       ' if missing else 'green     '} plan statuses: "
          + (f"missing {', '.join(missing)}" if missing else ", ".join(PLAN_STATUSES)))
    return ok and not missing


def main():
    tok = token()
    nb = pynautobot.api(URL, token=tok)
    session = requests.Session()
    session.headers.update({"Authorization": f"Token {tok}", "Accept": "application/json"})
    names = apply_settings(nb, session)
    if "--backup" in sys.argv:
        wanted = sys.argv[sys.argv.index("--backup") + 1:]
        unknown = sorted(set(wanted) - set(names))
        if unknown:
            sys.exit(f"Not in Golden Config's scope: {', '.join(unknown)}")
        return 0 if run_backup(nb, session, wanted or names) else 1
    if "--plans" in sys.argv:
        return 0 if enable_plans(session) else 1
    if "--compliance" in sys.argv:
        wanted = sys.argv[sys.argv.index("--compliance") + 1:]
        unknown = sorted(set(wanted) - set(names))
        if unknown:
            sys.exit(f"Not in Golden Config's scope: {', '.join(unknown)}")
        return 0 if run_compliance(nb, session, wanted or names) else 1
    if "--run" not in sys.argv:
        return 0
    if not run_intended(nb, session):
        return 1
    same = compare(session, names)
    complied = run_compliance(nb, session, names)
    return 0 if same and complied else 1


if __name__ == "__main__":
    sys.exit(main())
