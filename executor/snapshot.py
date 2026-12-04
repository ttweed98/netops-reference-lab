"""Running-config snapshot before a change (design doc §4.7 step 3, §4.9 layer 4).

The text EOS shows, keys in their stored type 7 form. It goes only into the run
record, which lives in the private netops-lab-backups repo (§4.10).
"""

import hashlib

from nornir.core.task import Result, Task

from executor import eapi
from executor.accounts import Account, Phase, account_for


def running_config(task: Task, accounts: dict[str, Account], phase: Phase = Phase.BEFORE_COMMIT) -> Result:
    status, ip = task.host.data["status"], task.host.hostname
    account = accounts[account_for(status, phase)]
    text = eapi.run(ip, account, ["show running-config"], status, "text")[0]["output"]
    body = "\n".join(l for l in text.splitlines() if not l.startswith("! Command:"))
    return Result(host=task.host, result={
        "device": task.host.name, "account": account.username, "config": text,
        "sha256": hashlib.sha256(body.encode()).hexdigest(), "lines": len(text.splitlines())})
