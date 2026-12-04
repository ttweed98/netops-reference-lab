"""The account rule (design doc §4.8), as proven on br1 by tests/ceos/tacacs_switch_check.py."""

import pytest

from executor.accounts import EXECUTOR, LOCAL, Account, Phase, account_for


@pytest.mark.parametrize("status", ["Planned", "Staged"])
@pytest.mark.parametrize("phase, expected", [
    (Phase.BEFORE_COMMIT, LOCAL),     # bootstrap AAA: local only
    (Phase.PENDING, EXECUTOR),        # TACACS+ AAA committed: breakglass refused (HTTP 401)
    (Phase.ROLLED_BACK, LOCAL),       # back on local AAA: svc-executor refused
    (Phase.CONFIRMED, EXECUTOR),
])
def test_not_yet_pushed_router_follows_the_live_aaa(status, phase, expected):
    assert account_for(status, phase) == expected


@pytest.mark.parametrize("phase", list(Phase))
def test_active_router_always_uses_svc_executor(phase):
    assert account_for("Active", phase) == EXECUTOR


@pytest.mark.parametrize("status", ["Offline", "Decommissioning", "", "staged"])
def test_any_other_status_is_refused(status):
    with pytest.raises(ValueError):
        account_for(status, Phase.BEFORE_COMMIT)


def test_password_never_in_repr():
    assert "s3cret" not in repr(Account("breakglass", "s3cret"))
