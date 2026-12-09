"""How the orchestrator calls the executor: each task through Nornir for one router.

The orchestrator never opens a device session itself (NAF). Each method returns the
task's evidence dict. A task that raised (a bug, not a finding) comes back grey.
"""

from executor import commit as ex_commit
from executor import inventory
from executor.accounts import Phase, read_accounts
from executor.candidate import abort_open, load_and_diff
from executor.certificate import install_certificate, renew_certificate
from executor.eapi import LAB_ROOT_CA
from executor.precheck import precheck
from executor.reads import collect, send_log
from executor.snapshot import running_config
from executor.vault import sign_router_csr


class ExecutorClient:
    def __init__(self, device: str):
        self.device = device
        self.accounts = read_accounts()
        self.refresh()

    def refresh(self):
        """Re-read the router from Nautobot (its status decides the account, §4.8)."""
        self.router = inventory.routers([self.device])[0]
        self.nr = inventory.nornir_for([self.router])

    @property
    def status(self) -> str:
        return self.router.status

    def _run(self, task, **kw) -> dict:
        # on_failed=True: a red or grey result is evidence, not a reason to skip the next step.
        # Without it Nornir silently skipped the cleanup after a grey rollback (rehearsal
        # R20261204T161817Z, 2026-12-04).
        multi = self.nr.run(task=task, accounts=self.accounts, on_failed=True, **kw)[self.device]
        if multi.exception is not None:
            return {"status": "grey", "checks": [{"check": "task", "status": "grey",
                                                  "detail": f"{type(multi.exception).__name__}: {multi.exception}"}]}
        return multi[0].result

    def precheck(self) -> dict:
        return self._run(precheck)

    def certificate(self) -> dict:
        return self._run(install_certificate, sign=sign_router_csr, trust_pem=LAB_ROOT_CA.read_text())

    def renewal(self, plan: bool, early: bool = False) -> dict:
        return self._run(renew_certificate, sign=sign_router_csr, trust_pem=LAB_ROOT_CA.read_text(),
                         plan=plan, early=early)

    def snapshot(self, phase: Phase = Phase.BEFORE_COMMIT) -> dict:
        return self._run(running_config, phase=phase)

    def postprocessed_config(self) -> str:
        return inventory.postprocessed_config(self.device)

    def load(self, config: str) -> dict:
        return self._run(load_and_diff, config=config, keep=True)

    def load_plan(self, config: str, text: str, feature: str) -> dict:
        """docs/07 M12: merge a plan's text, checked for scope and result (J4-J5); session kept open."""
        return self._run(load_and_diff, config=config, keep=True, plan={"text": text, "feature": feature})

    def abort(self, session: str) -> dict:
        return self._run(abort_open, session=session)

    def commit(self, session: str, timer: int) -> dict:
        return self._run(ex_commit.commit_timed, session=session, revert_in=timer)

    def confirm(self, session: str, deadline: float) -> dict:
        return self._run(ex_commit.confirm, session=session, deadline_monotonic=deadline)

    def rollback(self, session: str, wait_s: float = 0) -> dict:
        return self._run(ex_commit.rollback, session=session, wait_s=wait_s)

    def wait_ready(self, phase: Phase, wait_s: float, lab_tls: bool = False) -> dict:
        return self._run(ex_commit.wait_ready, phase=phase, wait_s=wait_s, lab_tls=lab_tls)

    def collect(self, phase: Phase, commands: list[str], fmt: str = "json") -> dict:
        return self._run(collect, phase=phase, commands=commands, fmt=fmt)

    def send_log(self, phase: Phase, message: str) -> dict:
        return self._run(send_log, phase=phase, message=message)
