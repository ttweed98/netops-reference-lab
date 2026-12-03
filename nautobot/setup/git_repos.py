"""Connect Nautobot to the lab's Git repositories (design doc §4.3).

Creates what's missing, corrects what differs, never deletes (same rule as
the seed), then syncs each repository and reports the sync job's result.

  Secrets (values stay in Vault, provider hashicorp-vault):
    github-username  -> secret/lab/git/github, key "username"
    github-token     -> secret/lab/git/github, key "token"
  Secrets Group "github-golden-config": HTTP(S) username + token
  Git repositories:
    netops-reference-lab  public, read-only to Nautobot: config contexts,
                          their schemas, GraphQL queries, Jinja templates
    netops-lab-intended   Golden Config intended configs (Golden Config pushes)
    netops-lab-backups    Golden Config backups (private; Golden Config pushes)

Usage (from the repo's top folder):
    uv run python nautobot/setup/git_repos.py            # apply + sync
    uv run python nautobot/setup/git_repos.py --no-sync  # apply only
"""

import sys
import time
from pathlib import Path

import pynautobot
import requests

ROOT = Path(__file__).resolve().parent.parent.parent
URL = "http://localhost:8080"
GITHUB = "https://github.com/ttweed98"

SECRETS = {
    "github-username": {"path": "lab/git/github", "key": "username"},
    "github-token": {"path": "lab/git/github", "key": "token"},
}
GROUP = "github-golden-config"
ASSOCIATIONS = [("HTTP(S)", "username", "github-username"), ("HTTP(S)", "token", "github-token")]

REPOS = {
    "netops-reference-lab": {
        "contents": [
            "extras.configcontext",
            "extras.configcontextschema",
            "extras.graphqlquery",
            "nautobot_golden_config.jinjatemplate",
        ],
        "group": None,
    },
    "netops-lab-intended": {"contents": ["nautobot_golden_config.intendedconfigs"], "group": GROUP},
    "netops-lab-backups": {"contents": ["nautobot_golden_config.backupconfigs"], "group": GROUP},
}

counts = {"created": 0, "updated": 0, "unchanged": 0}


def token():
    for line in (ROOT / "nautobot" / ".env").read_text().splitlines():
        if line.startswith("NAUTOBOT_SUPERUSER_API_TOKEN="):
            return line.split("=", 1)[1].strip()
    sys.exit("git_repos: NAUTOBOT_SUPERUSER_API_TOKEN not found in nautobot/.env")


def ref_id(value):
    """An object reference from the API is a dict, a Record, or None; return its id."""
    if value is None:
        return None
    return value["id"] if isinstance(value, dict) else getattr(value, "id", value)


def ensure(endpoint, lookup, wanted, label, compare=None):
    """Create the object if missing; update the fields in `wanted` that differ."""
    obj = endpoint.get(**lookup)
    if obj is None:
        obj = endpoint.create(**lookup, **wanted)
        counts["created"] += 1
        print(f"  created    {label}")
        return obj
    current = {k: (compare or {}).get(k, lambda v: v)(getattr(obj, k, None)) for k in wanted}
    diff = {k: v for k, v in wanted.items() if current[k] != v}
    if diff:
        obj.update(diff)
        counts["updated"] += 1
        print(f"  updated    {label}: {', '.join(diff)}")
    else:
        counts["unchanged"] += 1
    return obj


def sync(session, repo_id, name):
    r = session.post(f"{URL}/api/extras/git-repositories/{repo_id}/sync/", timeout=30)
    r.raise_for_status()
    job = r.json().get("job_result")
    job_id = job["id"] if isinstance(job, dict) else job
    for _ in range(60):
        status = session.get(f"{URL}/api/extras/job-results/{job_id}/", timeout=10).json()["status"]
        status = status["value"] if isinstance(status, dict) else status
        if status in ("SUCCESS", "FAILURE", "REVOKED"):
            break
        time.sleep(2)
    print(f"  sync       {name}: {status}")
    if status != "SUCCESS":
        logs = session.get(f"{URL}/api/extras/job-logs/", params={"job_result": job_id, "limit": 200}, timeout=10).json()
        for entry in logs.get("results", []):
            level = entry.get("log_level")
            level = level["value"] if isinstance(level, dict) else level
            if level in ("warning", "error", "critical", "failure"):
                print(f"             {level}: {entry.get('message', '')[:200]}")
    return status == "SUCCESS"


def main():
    tok = token()
    nb = pynautobot.api(URL, token=tok)
    session = requests.Session()
    session.headers.update({"Authorization": f"Token {tok}", "Accept": "application/json"})

    print("Secrets (values in Vault)")
    secret_ids = {}
    for name, params in SECRETS.items():
        s = ensure(nb.extras.secrets, {"name": name}, {"provider": "hashicorp-vault", "parameters": params}, name)
        secret_ids[name] = s.id

    print("Secrets Group")
    group = ensure(nb.extras.secrets_groups, {"name": GROUP}, {}, GROUP)
    for access, stype, secret in ASSOCIATIONS:
        ensure(
            nb.extras.secrets_groups_associations,
            {"secrets_group": group.id, "access_type": access, "secret_type": stype},
            {"secret": secret_ids[secret]},
            f"{GROUP}: {access} {stype} -> {secret}",
            compare={"secret": ref_id},
        )

    print("Git repositories")
    repo_ids = {}
    for name, spec in REPOS.items():
        wanted = {
            "remote_url": f"{GITHUB}/{name}.git",
            "branch": "main",
            "provided_contents": spec["contents"],
            "secrets_group": group.id if spec["group"] else None,
        }
        r = ensure(
            nb.extras.git_repositories,
            {"name": name},
            wanted,
            name,
            compare={"secrets_group": ref_id, "provided_contents": lambda v: list(v or [])},
        )
        repo_ids[name] = r.id

    print(f"\nDone: {counts['created']} created, {counts['updated']} updated, {counts['unchanged']} unchanged.")

    if "--no-sync" in sys.argv:
        return 0
    print("\nSync")
    ok = all([sync(session, rid, name) for name, rid in repo_ids.items()])
    print(f"\n{'All repositories synced.' if ok else 'Sync FAILED for at least one repository.'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
