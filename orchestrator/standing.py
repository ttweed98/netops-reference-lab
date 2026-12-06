"""Standing approvals (design doc §4.13): approved once, in writing, for one repeatable change.

A standing approval is a committed YAML file under approvals/. It replaces the typed
run ID (§4.7 step 5) only for the change it covers. It is refused when the file is
missing, differs from its last commit, is past its review date, or covers something
else; then nothing runs and the scheduled run ends red.

The run record names the approval, the person who gave it and the commit of the file,
so every unattended change traces back to a written decision.
"""

import datetime
import subprocess
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
RENEWAL = ROOT / "approvals" / "certificate-renewal.yml"

# What SA-001 must say. A file that covers more (or less) is not the approval that was given.
RENEWAL_SCOPE = {
    "routers": {"action": "renew", "nautobot_status": "Active", "key": "kept", "when": "due"},
    "receivers": {"action": "restart", "when": "due", "one_at_a_time": True, "vault": "unsealed"},
    "kea_servers": {"action": "restart", "when": "due", "order": "standby-first", "ha": "hot-standby",
                    "vault": "unsealed"},
    "radius_servers": {"action": "restart", "when": "due", "one_at_a_time": True, "order": "radius-02-first",
                       "other": "healthy", "vault": "unsealed", "proof": "new-serial-and-eap-tls-login"},
    "hosts_8021x": {"action": "renew", "key": "kept", "when": "due", "one_at_a_time": True,
                    "radius": "both-green", "before": "authenticated",
                    "proof": "new-serial-authenticated-port-authorized-radius-login"},
}


class NotApproved(Exception):
    pass


def _git(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, text=True)


def committed(path: Path) -> str:
    """The commit that last changed this file; refuses a file with uncommitted changes."""
    rel = str(path.relative_to(ROOT))
    if _git("status", "--porcelain", "--", rel).stdout.strip():
        raise NotApproved(f"{rel} has uncommitted changes: an approval must be committed to count")
    commit = _git("log", "-1", "--format=%H", "--", rel).stdout.strip()
    if not commit:
        raise NotApproved(f"{rel} is not committed")
    return commit


def check(data: dict, scope: dict, today: datetime.date) -> list[str]:
    """Problems with an approval's content (empty when it is valid for this scope today)."""
    problems = []
    for field in ("id", "approved_by", "approved_on", "review_by", "covers"):
        if not data.get(field):
            problems.append(f"missing {field}")
    if problems:
        return problems
    review = data["review_by"]
    if not isinstance(review, datetime.date):
        problems.append(f"review_by is not a date: {review!r}")
    elif today > review:
        problems.append(f"past its review date ({review}): a person must review and recommit it")
    if data["covers"] != scope:
        problems.append(f"covers {data['covers']!r}, not the approved scope {scope!r}")
    return problems


def load(path: Path = RENEWAL, scope: dict = RENEWAL_SCOPE, today: datetime.date | None = None,
         commit_of=committed) -> dict:
    """The approval, checked. Raises NotApproved with every reason it can't be used."""
    if not path.is_file():
        raise NotApproved(f"{path} not found")
    data = yaml.safe_load(path.read_text()) or {}
    problems = check(data, scope, today or datetime.date.today())
    if problems:
        raise NotApproved(f"{path.name}: " + "; ".join(problems))
    data["file"] = str(path.relative_to(ROOT)) if path.is_relative_to(ROOT) else str(path)
    data["commit"] = commit_of(path)
    return data


def decision(approval: dict) -> dict:
    """What goes in the run record in place of a typed run ID (same keys as approval.ask)."""
    return {
        "approved": True,
        "approver": f"standing approval {approval['id']} ({approval['approved_by']}, {approval['approved_on']})",
        "standing_approval": {"id": approval["id"], "file": approval["file"], "commit": approval["commit"]},
        "at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
