"""The orchestrator's push of run records to netops-lab-backups (docs/07 section 14, W1-W5, Tony, session 26).

Every run record is committed in the local clone (~/projects/netops-lab-backups) and pushed to
GitHub. Until now the push used the person's own GitHub login, which Git on the NUC gets only from
VS Code's terminal (GIT_ASKPASS): under systemd (the scheduled renewal) there is none, so a
record that fell due would stay as a local commit, unseen.

The orchestrator now pushes with its own **write deploy key**: an SSH key GitHub accepts for this
one repository only, with write access on. It lives at
    ~/.config/netops-lab/backups-write     (folder 700, key 600; made by ops/backups-write-key.sh)
and is a different key from the collector's read-only one (collector/gitread.py), which the
collector keeps using alone: the read path never loads this key. GitHub's host key is pinned
(ops/ssh/github_known_hosts): only that key is accepted. The clone's own remote (HTTPS) is left
alone; this module names the repository by its SSH URL on each command.

Every save, by hand or on a timer, goes this way once the key exists (W2): fetch main, rebase the
new commit(s) onto it, push, then move the clone's origin/main to what was pushed. Without the
key (before it is made) the old way is kept: pull and push through the clone's origin, which works
from VS Code's terminal only.
"""

import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KEY = Path.home() / ".config" / "netops-lab" / "backups-write"
KNOWN_HOSTS = ROOT / "ops" / "ssh" / "github_known_hosts"
SSH_URL = "git@github.com:ttweed98/netops-lab-backups.git"
REFSPEC = "+refs/heads/main:refs/remotes/origin/main"
TIMEOUT_S = 120


def ssh_command(key: Path = KEY, known_hosts: Path = KNOWN_HOSTS) -> str:
    return (f"ssh -i {key} -o IdentitiesOnly=yes -o IdentityAgent=none -o BatchMode=yes"
            f" -o StrictHostKeyChecking=yes -o UserKnownHostsFile={known_hosts}"
            f" -o GlobalKnownHostsFile=/dev/null -o HostKeyAlgorithms=ssh-ed25519 -o ConnectTimeout=15")


def environment(key: Path = KEY) -> dict:
    """The process environment without VS Code's Git login, with this key as the only SSH identity."""
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_ASKPASS", "VSCODE_GIT", "SSH_ASKPASS"))}
    env["GIT_SSH_COMMAND"] = ssh_command(key)
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def steps(url: str | None = None) -> list[tuple[str, list[str]]]:
    """(name, git arguments) in order. The last one runs only after a successful push."""
    url = url or SSH_URL
    return [("fetch", ["fetch", "-q", url, REFSPEC]),
            ("rebase", ["rebase", "-q", "refs/remotes/origin/main"]),
            ("push", ["push", "-q", url, "HEAD:refs/heads/main"]),
            ("track", ["update-ref", "refs/remotes/origin/main", "HEAD"])]


def sync(repo: Path, key: Path | None = None, url: str | None = None, run=subprocess.run) -> dict:
    """Push the clone's new commits with the write key. Returns {"pushed": bool, "error"?: str}."""
    env = environment(key or KEY)

    def git(args):
        return run(["git", "-C", str(repo), *args], capture_output=True, text=True, timeout=TIMEOUT_S, env=env)

    for name, args in steps(url):
        try:
            r = git(args)
        except subprocess.TimeoutExpired:
            if name == "rebase":
                git(["rebase", "--abort"])
            return {"pushed": name == "track",
                    "error": f"git {name}: no answer in {TIMEOUT_S} s (the record is committed locally)"}
        if r.returncode:
            if name == "track":          # pushed; only the clone's view of origin is behind until the next fetch
                return {"pushed": True, "error": f"pushed; git update-ref: {r.stderr.strip()[:200]}"}
            if name == "rebase":
                git(["rebase", "--abort"])
            return {"pushed": False,
                    "error": f"git {name}: {r.stderr.strip()[:300]} (the record is committed locally)"}
    return {"pushed": True}
