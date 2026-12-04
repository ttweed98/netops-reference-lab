"""Read-only executor tasks for verification (design doc §4.7 step 8).

The orchestrator never opens a device session, so the reads it judges come through
these tasks, with the account for the AAA live at that phase (§4.8).

  collect    run show commands; return EOS's results, or why they could not be read
  send_log   put one syslog message on the router ("send log level informational
             message ..."), so the receivers can be checked for it (docs/05 §7 test 3)
"""

from nornir.core.task import Result, Task

from executor import eapi
from executor.accounts import Account, Phase, account_for


def collect(task: Task, accounts: dict[str, Account], phase: Phase, commands: list[str],
            fmt: str = "json") -> Result:
    status, ip = task.host.data["status"], task.host.hostname
    account = accounts[account_for(status, phase)]
    out = {"device": task.host.name, "account": account.username, "commands": commands}
    try:
        out["results"] = eapi.run(ip, account, commands, status, fmt)
        out["ok"] = True
    except eapi.EapiUnreachable as err:
        out.update(ok=False, unreachable=True, error=str(err))
    except eapi.EapiError as err:
        out.update(ok=False, unreachable=False, error=str(err))
    return Result(host=task.host, result=out)


def send_log(task: Task, accounts: dict[str, Account], phase: Phase, message: str) -> Result:
    status, ip = task.host.data["status"], task.host.hostname
    account = accounts[account_for(status, phase)]
    out = {"device": task.host.name, "account": account.username, "message": message}
    try:
        eapi.run(ip, account, [f"send log level informational message {message}"], status, "text")
        out["ok"] = True
    except eapi.EapiError as err:
        out.update(ok=False, error=str(err))
    return Result(host=task.host, result=out)
