"""Which account the executor logs in with, and reading it from Vault (design doc §4.8).

The account follows the AAA that is live on the router (proven on br1,
tests/ceos/tacacs_switch_check.py). A router on the bootstrap config (Planned or
Staged in Nautobot) has local AAA only, so the executor logs in as the local
account. The first push commits the TACACS+ AAA block: from that moment the
local account is refused, so verification and the confirm run as svc-executor.
If the change is rolled back, the router is on local AAA again. An Active router
has had a verified push, so it always uses svc-executor.

The orchestrator switches at these fixed steps. There is no try-then-fallback:
failed logins count toward the three-attempt lockout (standard F).
"""

from dataclasses import dataclass, field
from enum import Enum

from executor import vault

LOCAL = "local"
EXECUTOR = "svc-executor"
VAULT_PATHS = {LOCAL: "lab/aaa/local", EXECUTOR: "lab/aaa/accounts/svc-executor"}


class Phase(Enum):
    """Where a change stands on the router."""

    BEFORE_COMMIT = "before-commit"  # pre-checks, load, diff, the timed commit itself
    PENDING = "pending"              # timed commit in place: verification and the confirm
    ROLLED_BACK = "rolled-back"      # session aborted or the timer ran out
    CONFIRMED = "confirmed"          # confirm sent and startup saved


def account_for(status: str, phase: Phase) -> str:
    """The account (LOCAL or EXECUTOR) for a router with this Nautobot status at this phase."""
    if status == "Active":
        return EXECUTOR
    if status in ("Planned", "Staged"):
        return EXECUTOR if phase in (Phase.PENDING, Phase.CONFIRMED) else LOCAL
    raise ValueError(f"no executor account for Nautobot status {status!r}")


@dataclass(frozen=True)
class Account:
    """A login. The password never appears in repr(), logs or results."""

    username: str
    password: str = field(repr=False)


def read_accounts() -> dict[str, Account]:
    """Both executor accounts, read with the executor AppRole (executor/vault.py)."""
    accounts = {}
    for key, path in VAULT_PATHS.items():
        data = vault.read_secret(path)
        accounts[key] = Account(data["username"], data["password"])
    return accounts
