"""The run record (design doc §4.10): one JSON file per change, tied to one run ID.

Fields: run ID, requester, approver, device, intent hash, template commit, the
redacted diff, pre and post snapshots, every step's evidence, timings and the
outcome. Snapshots hold the router's type 7 keys, so records go only to the
private netops-lab-backups repo, under runs/<year>/<month>/<run ID>.json, apart
from Golden Config's backup paths (<site>/<device>.cfg).

Each record is committed with the operator's own Git identity (decided 2026-12-04)
and pushed with the orchestrator's write deploy key once it exists
(orchestrator/gitwrite.py, docs/07 W1-W5), so a timer's record reaches GitHub too.
A failed push keeps the local commit and is reported (a scheduled run shows it
grey); it never changes what happened on the router. The next save that pushes
carries every commit left behind.
"""

import getpass
import json
import secrets
import subprocess
import time
from pathlib import Path

from orchestrator import gitwrite

BACKUPS = Path.home() / "projects" / "netops-lab-backups"


def new_run_id(device: str, now: float | None = None) -> str:
    """R<UTC time>-<device>-<4 hex>, e.g. R20261204T161205Z-br1-rtr-01-a3f9."""
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(time.time() if now is None else now))
    return f"R{stamp}-{device}-{secrets.token_hex(2)}"


class RunRecord:
    def __init__(self, device: str, mode: str, run_id: str | None = None):
        self.data = {
            "run_id": run_id or new_run_id(device),
            "device": device,
            "mode": mode,                       # "push", "rehearse" (always rolled back) or "renew"
            "requester": getpass.getuser(),
            "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "steps": [],
            "outcome": None,
        }
        self._t0 = time.monotonic()

    @property
    def run_id(self) -> str:
        return self.data["run_id"]

    def step(self, n: int, name: str, status: str, detail: str = "", evidence: dict | None = None) -> None:
        entry = {"step": n, "name": name, "status": status, "detail": detail,
                 "at_s": round(time.monotonic() - self._t0, 2)}
        if evidence is not None:
            entry["evidence"] = evidence
        self.data["steps"].append(entry)

    def set(self, **fields) -> None:
        self.data.update(fields)

    def finish(self, outcome: str, reason: str) -> None:
        self.data["outcome"], self.data["reason"] = outcome, reason
        self.data["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        self.data["duration_s"] = round(time.monotonic() - self._t0, 2)

    def relpath(self) -> Path:
        y, m = self.data["started_at"][:4], self.data["started_at"][5:7]
        return Path("runs") / y / m / f"{self.run_id}.json"


def git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True)


def ready(repo: Path = BACKUPS) -> str | None:
    """None if the backups clone can take records; otherwise why not (checked before any change)."""
    if not (repo / ".git").is_dir():
        return f"{repo} is not a Git clone of netops-lab-backups"
    if git(repo, "config", "user.email").stdout.strip() == "":
        return f"{repo} has no Git identity set (user.email)"
    if git(repo, "status", "--porcelain").stdout.strip():
        return f"{repo} has uncommitted changes"
    return None


def save(record: RunRecord, repo: Path = BACKUPS) -> dict:
    """Write, commit and push the record. Returns what happened, for the operator."""
    path = repo / record.relpath()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(record.data, indent=2) + "\n")
    rel = str(record.relpath())
    result = {"file": str(path)}
    for args in (("add", rel), ("commit", "-q", "-m", f"Run record {record.run_id}: {record.data['outcome']}")):
        r = git(repo, *args)
        if r.returncode:
            result["error"] = f"git {args[0]}: {r.stderr.strip()}"
            return result
    # Golden Config commits here too (Phase 6), so the new commit is rebased onto main first.
    if gitwrite.KEY.is_file():                       # the write deploy key (docs/07 W1-W2): works under systemd
        result.update(gitwrite.sync(repo), via="deploy key")
        return result
    r = git(repo, "pull", "-q", "--rebase")          # before the key exists: VS Code's login only
    if r.returncode == 0:
        r = git(repo, "push", "-q")
    else:
        git(repo, "rebase", "--abort")               # never leave a rebase half done (nothing to undo is fine)
    result.update(pushed=r.returncode == 0, via="origin")
    if r.returncode:
        result["error"] = f"git: {r.stderr.strip()} (the record is committed locally)"
    return result
