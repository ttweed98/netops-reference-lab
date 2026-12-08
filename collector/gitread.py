"""The collector's read-only fetch of netops-lab-backups (docs/07 E5b, Tony, session 25).

The backups repo is private. Until now every fetch used the person's own GitHub login, which
reaches Git only from VS Code's terminal (GIT_ASKPASS): a systemd service has none, so the
exporter's config_version and the backup check's "in git" were unknown (grey) under their units.

The collector now fetches with its own **read-only deploy key**: an SSH key GitHub accepts for this
one repository only, with write access off. It lives at
    ~/.config/netops-lab/backups-read      (folder 700, key 600; made by ops/backups-read-key.sh)
and is used for nothing else (IdentitiesOnly, no agent). GitHub's host key is pinned
(ops/ssh/github_known_hosts, from GitHub's published fingerprints): only that key is accepted, never
one learned on first contact. The fetch updates origin/main in the clone and nothing else; the
clone's own remote (HTTPS, the person's login) is left alone.

Without the key (before it is made) the fetch falls back to the clone's origin, as before: that
works from VS Code's terminal and fails under systemd, where the readings then stay unknown.
"""

import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KEY = Path.home() / ".config" / "netops-lab" / "backups-read"
KNOWN_HOSTS = ROOT / "ops" / "ssh" / "github_known_hosts"
SSH_URL = "git@github.com:ttweed98/netops-lab-backups.git"
REFSPEC = "+refs/heads/main:refs/remotes/origin/main"


def ssh_command(key: Path = KEY, known_hosts: Path = KNOWN_HOSTS) -> str:
    return (f"ssh -i {key} -o IdentitiesOnly=yes -o IdentityAgent=none -o BatchMode=yes"
            f" -o StrictHostKeyChecking=yes -o UserKnownHostsFile={known_hosts}"
            f" -o GlobalKnownHostsFile=/dev/null -o HostKeyAlgorithms=ssh-ed25519 -o ConnectTimeout=15")


def fetch_command(clone: Path, key: Path = KEY) -> tuple[list[str], dict]:
    """The git command and environment for one fetch of origin/main."""
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_ASKPASS", "VSCODE_GIT", "SSH_ASKPASS"))}
    if key.is_file():
        env["GIT_SSH_COMMAND"] = ssh_command(key)
        env["GIT_TERMINAL_PROMPT"] = "0"
        return ["git", "-C", str(clone), "fetch", "-q", SSH_URL, REFSPEC], env
    return ["git", "-C", str(clone), "fetch", "-q", "origin"], dict(os.environ)


def fetch(clone: Path, timeout: int = 60, run=subprocess.run) -> subprocess.CompletedProcess:
    cmd, env = fetch_command(clone)
    return run(cmd, capture_output=True, text=True, timeout=timeout, env=env)
