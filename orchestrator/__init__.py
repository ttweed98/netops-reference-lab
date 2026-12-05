"""Orchestrator: coordinates one change, end to end (design doc §4.7). Never opens a device session.

NAF Orchestration block: it MUST coordinate across blocks and MUST NOT touch the
network. Every device action goes through executor tasks (executor/); intent comes
from Nautobot and Golden Config; evidence goes to the run record.

Modules:
    runrecord  run ID and the JSON run record (§4.10), committed to netops-lab-backups
    lock       one run per router at a time (step 1)
    intent     intent hash and template commit (step 2), device status (after step 9)
    approval   the diff with risky sections first, approved by typing the run ID (step 5)
    executor_client  the executor tasks, each run through Nornir for one router
    verify     verification (step 8); built in part O2
    workflow   the ten steps
    renewal    certificate renewal, keeping the key (§4.13)
    standing   standing approvals (approvals/*.yml): approved once for one repeatable change
    scheduled  the daily renewal of every due certificate under standing approval SA-001
    topology   add the next node of topology/lab.clab.yml to the running lab (§4.15)

    uv run python -m orchestrator push <router> [--rehearse]
    uv run python -m orchestrator renew <router> [--early] | renew --scheduled
"""
