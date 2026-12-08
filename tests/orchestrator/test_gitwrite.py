"""Run records reach GitHub with the orchestrator's own write deploy key (docs/07 W1-W5).

What must hold: the key is the only SSH identity, GitHub's host key is pinned, VS Code's login is
never used; the new commit is rebased onto main before the push; a failed step leaves the record
committed locally, never a rebase half done; the next push carries what was left behind; without the
key the old way (the clone's origin) is kept. The real-Git tests use a local bare repository in
place of GitHub.
"""

import json
import subprocess

import pytest

from collector import gitread
from orchestrator import gitwrite, runrecord


# --- the command and its environment -------------------------------------------------------------

def test_ssh_only_the_write_key_only_the_pinned_host_key(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_ASKPASS", "/vscode/askpass.sh")
    monkeypatch.setenv("VSCODE_GIT_IPC_HANDLE", "/tmp/vscode-git.sock")
    monkeypatch.setenv("SSH_ASKPASS", "/usr/bin/ksshaskpass")
    key = tmp_path / "backups-write"
    env = gitwrite.environment(key)
    ssh = env["GIT_SSH_COMMAND"]
    for opt in (f"-i {key}", "IdentitiesOnly=yes", "IdentityAgent=none", "BatchMode=yes",
                "StrictHostKeyChecking=yes", f"UserKnownHostsFile={gitwrite.KNOWN_HOSTS}",
                "GlobalKnownHostsFile=/dev/null", "HostKeyAlgorithms=ssh-ed25519"):
        assert opt in ssh, opt
    assert not [k for k in env if k.startswith(("GIT_ASKPASS", "VSCODE_GIT", "SSH_ASKPASS"))]
    assert env["GIT_TERMINAL_PROMPT"] == "0"


def test_write_key_is_its_own_file_and_the_same_pinned_host_key_as_the_read_path():
    assert gitwrite.KEY.name == "backups-write" and gitwrite.KEY != gitread.KEY
    assert gitwrite.KEY.parent == gitread.KEY.parent
    assert gitwrite.KNOWN_HOSTS == gitread.KNOWN_HOSTS and gitwrite.SSH_URL == gitread.SSH_URL


def test_the_collector_never_loads_the_write_key():
    for path in (gitread.ROOT / "collector").glob("*.py"):
        text = path.read_text()
        assert "backups-write" not in text and "gitwrite" not in text, path.name


def test_steps_fetch_rebase_push_then_track():
    names = [n for n, _ in gitwrite.steps("URL")]
    assert names == ["fetch", "rebase", "push", "track"]
    args = dict(gitwrite.steps("URL"))
    assert args["fetch"] == ["fetch", "-q", "URL", "+refs/heads/main:refs/remotes/origin/main"]
    assert args["push"] == ["push", "-q", "URL", "HEAD:refs/heads/main"]
    assert dict(gitwrite.steps())["push"][2] == "git@github.com:ttweed98/netops-lab-backups.git"


# --- sync, simulated -----------------------------------------------------------------------------

class Git:
    """git, simulated: each named step answers as told; every call is kept."""

    def __init__(self, fail=None, stderr="boom", timeout=None):
        self.fail, self.stderr, self.timeout, self.calls = fail, stderr, timeout, []

    def __call__(self, cmd, **kw):
        assert kw["timeout"] == gitwrite.TIMEOUT_S and kw["env"]["GIT_TERMINAL_PROMPT"] == "0"
        args = cmd[3:]
        self.calls.append(args[0] if args[0] != "rebase" or args[1] != "--abort" else "rebase --abort")
        name = {"update-ref": "track"}.get(args[0], args[0])
        if name == self.timeout:
            raise subprocess.TimeoutExpired(cmd, kw["timeout"])
        rc = 1 if name == self.fail else 0
        return subprocess.CompletedProcess(cmd, rc, "", self.stderr if rc else "")


def test_sync_all_steps_green(tmp_path):
    git = Git()
    assert gitwrite.sync(tmp_path, key=tmp_path / "k", url="URL", run=git) == {"pushed": True}
    assert git.calls == ["fetch", "rebase", "push", "update-ref"]


@pytest.mark.parametrize("step", ["fetch", "push"])
def test_a_failed_fetch_or_push_keeps_the_local_commit_and_stops(tmp_path, step):
    git = Git(fail=step, stderr="ERROR: Permission to ttweed98/netops-lab-backups.git denied")
    out = gitwrite.sync(tmp_path, key=tmp_path / "k", url="URL", run=git)
    assert out["pushed"] is False and f"git {step}" in out["error"] and "committed locally" in out["error"]
    assert "update-ref" not in git.calls and "rebase --abort" not in git.calls


def test_a_failed_rebase_is_undone(tmp_path):
    git = Git(fail="rebase", stderr="CONFLICT (add/add)")
    out = gitwrite.sync(tmp_path, key=tmp_path / "k", url="URL", run=git)
    assert out["pushed"] is False and "CONFLICT" in out["error"]
    assert git.calls == ["fetch", "rebase", "rebase --abort"]


def test_no_answer_is_reported_not_waited_for(tmp_path):
    out = gitwrite.sync(tmp_path, key=tmp_path / "k", url="URL", run=Git(timeout="push"))
    assert out["pushed"] is False and "no answer in 120 s" in out["error"]


def test_pushed_but_the_tracking_ref_not_moved_still_counts_as_pushed(tmp_path):
    out = gitwrite.sync(tmp_path, key=tmp_path / "k", url="URL", run=Git(fail="track"))
    assert out["pushed"] is True and "update-ref" in out["error"]


# --- runrecord.save with real Git, a local bare repository in place of GitHub ---------------------

def sh(cwd, *args):
    r = subprocess.run(["git", "-C", str(cwd), *args], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return r.stdout.strip()


@pytest.fixture
def repos(tmp_path, monkeypatch):
    """A bare 'GitHub', the backups clone (origin = the bare repo) and a second writer (Golden Config)."""
    for k in [k for k in list(__import__("os").environ) if k.startswith(("GIT_ASKPASS", "VSCODE_GIT"))]:
        monkeypatch.delenv(k)
    bare = tmp_path / "github.git"
    subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(bare)], check=True)
    seed = tmp_path / "seed"
    subprocess.run(["git", "init", "-q", "-b", "main", str(seed)], check=True)
    for d in (seed,):
        sh(d, "config", "user.email", "t@example.org")
        sh(d, "config", "user.name", "Test")
    (seed / "README.md").write_text("backups\n")
    sh(seed, "add", "README.md")
    sh(seed, "commit", "-q", "-m", "first")
    sh(seed, "push", "-q", str(bare), "main")
    clone = tmp_path / "netops-lab-backups"
    subprocess.run(["git", "clone", "-q", str(bare), str(clone)], check=True)
    sh(clone, "config", "user.email", "t@example.org")
    sh(clone, "config", "user.name", "Test")
    return bare, clone, seed


def record(device="br1-rtr-01"):
    rec = runrecord.RunRecord(device, "renew")
    rec.finish("renewed", "26.2 -> 30.0 days left")
    return rec


def golden_config_commits(seed, bare, name="br1/br1-rtr-01.cfg"):
    (seed / name).parent.mkdir(exist_ok=True)
    (seed / name).write_text("hostname br1-rtr-01\n")
    sh(seed, "add", name)
    sh(seed, "commit", "-q", "-m", "backup")
    sh(seed, "push", "-q", str(bare), "main")


def test_save_with_the_key_rebases_onto_main_and_pushes(repos, tmp_path, monkeypatch):
    bare, clone, seed = repos
    key = tmp_path / "backups-write"
    key.write_text("x")
    monkeypatch.setattr(gitwrite, "KEY", key)
    monkeypatch.setattr(gitwrite, "SSH_URL", str(bare))
    golden_config_commits(seed, bare)                       # main moved on since the clone
    rec = record()
    out = runrecord.save(rec, clone)
    assert out["pushed"] is True and out["via"] == "deploy key" and "error" not in out
    remote = sh(bare, "log", "--format=%s", "main")
    assert remote.splitlines()[0] == f"Run record {rec.run_id}: renewed" and "backup" in remote
    assert sh(clone, "rev-parse", "HEAD") == sh(clone, "rev-parse", "refs/remotes/origin/main") == sh(bare, "rev-parse", "main")
    assert runrecord.ready(clone) is None


def test_failed_push_keeps_the_commit_and_the_next_save_carries_it(repos, tmp_path, monkeypatch):
    bare, clone, _ = repos
    key = tmp_path / "backups-write"
    key.write_text("x")
    monkeypatch.setattr(gitwrite, "KEY", key)
    monkeypatch.setattr(gitwrite, "SSH_URL", str(tmp_path / "nowhere.git"))
    first = record("syslog-02")
    out = runrecord.save(first, clone)
    assert out["pushed"] is False and "committed locally" in out["error"]
    assert sh(clone, "log", "-1", "--format=%s") == f"Run record {first.run_id}: renewed"
    assert runrecord.ready(clone) is None                   # nothing half done: the next run may save
    monkeypatch.setattr(gitwrite, "SSH_URL", str(bare))
    second = record("br1-rtr-01")
    assert runrecord.save(second, clone)["pushed"] is True
    remote = sh(bare, "log", "--format=%s", "main")
    assert first.run_id in remote and second.run_id in remote


def test_without_the_key_the_clone_origin_as_before(repos, tmp_path, monkeypatch):
    bare, clone, seed = repos
    monkeypatch.setattr(gitwrite, "KEY", tmp_path / "missing")
    golden_config_commits(seed, bare)
    rec = record()
    out = runrecord.save(rec, clone)
    assert out == {"file": str(clone / rec.relpath()), "pushed": True, "via": "origin"}
    assert json.loads((clone / rec.relpath()).read_text())["run_id"] == rec.run_id
    assert rec.run_id in sh(bare, "log", "-1", "--format=%s", "main")
