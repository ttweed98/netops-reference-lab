"""collector/backups.py with Nautobot, Golden Config and Git simulated (docs/06 section 5).

What must hold: a router with the lab-backup login, a successful recent attempt, no secret in
its backup and the same file on origin/main is green; a failed attempt, a missing login, a
stored secret, a <removed> line, or a file missing or different in Git is red; no attempt, a
stale success, an unreadable source, or a router not yet Active is grey, never green; the run
is green only when every check is.
"""

import datetime as dt

import pytest

from collector import backups

GREEN, RED, GREY = backups.GREEN, backups.RED, backups.GREY
AT = dt.datetime(2026, 12, 7, 15, 0, tzinfo=dt.timezone.utc)
OK_TIME = "2026-12-07T14:45:27.427980Z"
CONFIG = ('hostname br1-rtr-01\n'
          'tacacs-server key 0 {{ "lab-tacacs" | get_secret_by_secret_group_name("key") }}\n'
          '   neighbor 10.1.1.0 password 0 {{ "lab-bgp-as65001" | get_secret_by_secret_group_name("password") }}\n')


class Fake:
    def __init__(self, routers=None, golden=None, git=None, golden_error=None, git_error=None):
        self._routers = routers if routers is not None else [
            {"name": "br1-rtr-01", "status": "Active", "location": "BR1", "secrets_group": "lab-backup"}]
        self._golden = golden if golden is not None else {
            "br1-rtr-01": {"backup_last_attempt_date": OK_TIME, "backup_last_success_date": OK_TIME,
                           "backup_config": CONFIG}}
        self._git = git if git is not None else {"br1/br1-rtr-01.cfg": CONFIG}
        self.golden_error, self.git_error = golden_error, git_error
        self.paths = []

    def routers(self):
        return self._routers

    def golden(self, name):
        if self.golden_error:
            raise self.golden_error
        return self._golden.get(name)

    def git_file(self, path):
        self.paths.append(path)
        if self.git_error:
            raise self.git_error
        return self._git.get(path)


def by_check(result):
    return {ch["check"]: ch for ch in result["checks"]}


def test_a_router_backed_up_safely_is_green_in_every_check():
    result = backups.run(Fake(), at=AT)
    assert result["status"] == GREEN
    assert set(by_check(result)) == {"login", "attempt", "fresh", "secrets", "in git"}


def test_the_git_path_follows_golden_configs_template():
    src = Fake()
    backups.run(src, at=AT)
    assert src.paths == ["br1/br1-rtr-01.cfg"]
    assert backups.slug("DC") == "dc" and backups.slug("Branch 1") == "branch-1"


def test_no_login_is_red():
    src = Fake(routers=[{"name": "br1-rtr-01", "status": "Active", "location": "BR1", "secrets_group": None}])
    assert by_check(backups.run(src, at=AT))["login"]["status"] == RED


def test_a_failed_last_attempt_is_red():
    src = Fake(golden={"br1-rtr-01": {"backup_last_attempt_date": "2026-12-07T14:50:00Z",
                                      "backup_last_success_date": OK_TIME, "backup_config": CONFIG}})
    result = backups.run(src, at=AT)
    assert by_check(result)["attempt"]["status"] == RED and result["status"] == RED


def test_no_attempt_is_grey_never_green():
    src = Fake(golden={"br1-rtr-01": {"backup_last_attempt_date": None, "backup_last_success_date": None,
                                      "backup_config": ""}}, git={})
    checks = by_check(backups.run(src, at=AT))
    assert checks["attempt"]["status"] == GREY and checks["fresh"]["status"] == GREY
    assert checks["secrets"]["status"] == GREY


def test_a_stale_backup_is_grey():
    old = "2026-12-05T10:00:00Z"
    src = Fake(golden={"br1-rtr-01": {"backup_last_attempt_date": old, "backup_last_success_date": old,
                                      "backup_config": CONFIG}})
    result = backups.run(src, at=AT)
    assert by_check(result)["fresh"]["status"] == GREY and result["status"] == GREY


@pytest.mark.parametrize("line", [
    "tacacs-server key 7 0A1B2C3D4E5F6071",
    "   neighbor 10.9.9.9 password 7 ABCDEF0123456789",
    "username x privilege 1 role network-operator secret sha512 $6$salt$hashvalue",
])
def test_a_stored_secret_is_red_and_its_value_is_not_reported(line):
    text = CONFIG + line + "\n"
    src = Fake(golden={"br1-rtr-01": {"backup_last_attempt_date": OK_TIME, "backup_last_success_date": OK_TIME,
                                      "backup_config": text}}, git={"br1/br1-rtr-01.cfg": text})
    result = backups.run(src, at=AT)
    check = by_check(result)["secrets"]
    assert check["status"] == RED
    assert line.split()[-1] not in str(result)


def test_a_removed_line_is_red():
    text = CONFIG + "   neighbor 10.9.9.9 password 7 <removed>\n"
    src = Fake(golden={"br1-rtr-01": {"backup_last_attempt_date": OK_TIME, "backup_last_success_date": OK_TIME,
                                      "backup_config": text}}, git={"br1/br1-rtr-01.cfg": text})
    assert by_check(backups.run(src, at=AT))["secrets"]["status"] == RED


def test_references_are_not_mistaken_for_secrets():
    assert not backups.SECRET_VALUE.findall(CONFIG)


@pytest.mark.parametrize("git, status", [({}, RED), ({"br1/br1-rtr-01.cfg": CONFIG + "hostname x\n"}, RED)])
def test_a_file_missing_or_different_in_git_is_red(git, status):
    assert by_check(backups.run(Fake(git=git), at=AT))["in git"]["status"] == status


def test_unreadable_sources_are_grey():
    checks = by_check(backups.run(Fake(git_error=RuntimeError("git fetch: denied")), at=AT))
    assert checks["in git"]["status"] == GREY
    result = backups.run(Fake(golden_error=ConnectionError("refused")), at=AT)
    assert by_check(result)["golden config"]["status"] == GREY and result["status"] == GREY


def test_a_router_not_yet_active_is_grey():
    src = Fake(routers=[{"name": "br5-rtr-01", "status": "Staged", "location": "BR5", "secrets_group": "lab-backup"}])
    result = backups.run(src, at=AT)
    assert result["status"] == GREY and by_check(result)["active"]["status"] == GREY


def test_no_routers_is_grey_not_green():
    assert backups.run(Fake(routers=[]), at=AT)["status"] == GREY
