"""The collector's read-only fetch of netops-lab-backups (docs/07 E5b): its own deploy key, GitHub's
host key pinned, and never the person's VS Code login."""

import base64
import hashlib

from collector import gitread

PUBLISHED = "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"   # GitHub's Ed25519 host key fingerprint


def test_pinned_host_key_is_githubs_published_ed25519_key():
    lines = [l.split() for l in gitread.KNOWN_HOSTS.read_text().splitlines() if l and not l.startswith("#")]
    assert len(lines) == 1 and lines[0][:2] == ["github.com", "ssh-ed25519"]
    digest = base64.b64encode(hashlib.sha256(base64.b64decode(lines[0][2])).digest()).decode().rstrip("=")
    assert f"SHA256:{digest}" == PUBLISHED


def test_with_the_key_ssh_only_that_key_only_that_host_key(tmp_path, monkeypatch):
    key = tmp_path / "backups-read"
    key.write_text("x")
    monkeypatch.setenv("GIT_ASKPASS", "/vscode/askpass.sh")
    monkeypatch.setenv("VSCODE_GIT_IPC_HANDLE", "/tmp/vscode-git.sock")
    cmd, env = gitread.fetch_command(tmp_path / "clone", key)
    assert cmd == ["git", "-C", str(tmp_path / "clone"), "fetch", "-q",
                   "git@github.com:ttweed98/netops-lab-backups.git", "+refs/heads/main:refs/remotes/origin/main"]
    ssh = env["GIT_SSH_COMMAND"]
    for opt in (f"-i {key}", "IdentitiesOnly=yes", "IdentityAgent=none", "BatchMode=yes",
                "StrictHostKeyChecking=yes", f"UserKnownHostsFile={gitread.KNOWN_HOSTS}",
                "GlobalKnownHostsFile=/dev/null", "HostKeyAlgorithms=ssh-ed25519"):
        assert opt in ssh, opt
    assert "GIT_ASKPASS" not in env and not [k for k in env if k.startswith("VSCODE_GIT")]
    assert env["GIT_TERMINAL_PROMPT"] == "0"


def test_without_the_key_the_clone_origin_as_before(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_ASKPASS", "/vscode/askpass.sh")
    cmd, env = gitread.fetch_command(tmp_path / "clone", tmp_path / "missing")
    assert cmd[-3:] == ["fetch", "-q", "origin"]
    assert env["GIT_ASKPASS"] == "/vscode/askpass.sh"    # works from VS Code's terminal; not under systemd


def test_fetch_runs_the_command(tmp_path):
    seen = {}

    def run(cmd, **kw):
        seen.update(cmd=cmd, **kw)
        return "done"
    assert gitread.fetch(tmp_path, run=run) == "done"
    assert seen["cmd"][:4] == ["git", "-C", str(tmp_path), "fetch"] and seen["timeout"] == 60
