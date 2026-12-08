"""The collector reads Nautobot with its own view-only token, never the superuser's (docs/07 E5)."""

import runpy
import sys

import pytest

from executor import inventory


@pytest.fixture
def envs(tmp_path, monkeypatch):
    (tmp_path / "nautobot").mkdir()
    (tmp_path / "nautobot" / ".env").write_text("NAUTOBOT_SUPERUSER_API_TOKEN=super\n")
    monkeypatch.setattr(inventory, "ROOT", tmp_path)
    monkeypatch.setattr(inventory, "COLLECTOR_ENV", tmp_path / "collector.env")
    monkeypatch.setattr(inventory, "TOKEN_ROLE", "orchestrator")
    return tmp_path


def test_orchestrator_role_uses_the_superuser_token(envs):
    assert inventory.nautobot_token() == "super"


def test_collector_role_uses_its_own_token(envs, monkeypatch):
    (envs / "collector.env").write_text("# comment\nNAUTOBOT_COLLECTOR_TOKEN=reader\n")
    monkeypatch.setattr(inventory, "TOKEN_ROLE", "collector")
    assert inventory.nautobot_token() == "reader"


@pytest.mark.parametrize("content", [None, "", "NAUTOBOT_COLLECTOR_TOKEN=\n", "OTHER=x\n"])
def test_collector_role_never_falls_back_to_the_superuser_token(envs, monkeypatch, content):
    if content is not None:
        (envs / "collector.env").write_text(content)
    monkeypatch.setattr(inventory, "TOKEN_ROLE", "collector")
    with pytest.raises(RuntimeError, match="collector.env"):
        inventory.nautobot_token()


def test_helpers_read_the_role_at_call_time(envs, monkeypatch):
    """executor.hosts imports nautobot_token by name; the role must still apply."""
    from executor import hosts
    (envs / "collector.env").write_text("NAUTOBOT_COLLECTOR_TOKEN=reader\n")
    monkeypatch.setattr(inventory, "TOKEN_ROLE", "collector")
    assert hosts.nautobot_token() == "reader"


@pytest.mark.parametrize("check", ["ddi", "backups", "targets"])
def test_every_collector_command_runs_as_the_collector(monkeypatch, check):
    import collector.backups
    import collector.ddi
    import collector.targets
    seen = {}

    def fake(*_a, **_k):
        seen["role"] = inventory.TOKEN_ROLE
        return 0

    module = {"ddi": collector.ddi, "backups": collector.backups, "targets": collector.targets}[check]
    monkeypatch.setattr(module, "main", fake)
    monkeypatch.setattr(inventory, "TOKEN_ROLE", "orchestrator")
    monkeypatch.setattr(sys, "argv", ["collector", check])
    monkeypatch.delitem(sys.modules, "collector.__main__", raising=False)   # run it fresh, as python -m does
    with pytest.raises(SystemExit) as done:
        runpy.run_module("collector", run_name="__main__")
    assert done.value.code == 0
    assert seen["role"] == "collector"


def test_setup_grants_no_secrets_but_the_backup_group_name():
    """Golden Config's postprocessing resolves every secret for a caller who can view Secrets
    Groups: the collector's permission must never include them."""
    sys.path.insert(0, str(inventory.ROOT / "nautobot" / "setup"))
    try:
        import collector_user
    finally:
        sys.path.pop(0)
    assert "extras" not in collector_user.APPS and "users" not in collector_user.APPS
    assert not {"secret", "secretsgroup", "secretsgroupassociation"} & set(collector_user.EXTRAS)
    # The one exception (option A): the backup group's name, by a constrained permission.
    assert collector_user.BACKUP_GROUP == "lab-backup"
    assert '"constraints": {"name": __GROUP__}' in collector_user.SHELL
    assert 'model="secretsgroup"' in collector_user.SHELL
