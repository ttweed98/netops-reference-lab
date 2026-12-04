"""Executor: the only part of the lab that writes to the network.

NAF Executor block (design doc §3, §4.7). The orchestrator calls these Nornir
tasks; it never opens a device session itself, and the executor never decides
on its own whether to confirm or roll back (§4.7 step 9).

Modules:
    inventory  routers from Nautobot (intent) as a Nornir inventory
    accounts   which account to log in with, and reading it from Vault (§4.8)
    eapi       a small eAPI client for read commands (NAPALM is used for changes)
    precheck   read-only pre-check before any change (§4.7 step 3)

Run from the repo's top folder:
    uv run python -m executor precheck [router ...]
"""
