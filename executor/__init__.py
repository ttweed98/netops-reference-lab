"""Executor: the only part of the lab that writes to the network.

NAF Executor block (design doc §3, §4.7). The orchestrator calls these Nornir
tasks; it never opens a device session itself, and the executor never decides
on its own whether to confirm or roll back (§4.7 step 9).

Modules:
    inventory  routers from Nautobot (intent) as a Nornir inventory
    accounts   which account to log in with, and reading it from Vault (§4.8)
    vault      the executor's Vault access: its accounts, and signing router CSRs
    eapi       a small eAPI client (NAPALM is used for configuration changes)
    precheck   read-only pre-check before any change (§4.7 step 3)
    certificate  router certificate install (§4.13)
    candidate  load the intended config into a config session and diff it (§4.7 step 4);
               abort a session left open when approval is refused
    snapshot   running-config snapshot before and after a change (§4.7 step 3)
    commit     timed commit, confirm, rollback (§4.7 steps 6 and 9). No command line:
               only the orchestrator calls these, after approval and verification

Run from the repo's top folder (see executor/__main__.py):
    uv run python -m executor precheck [router ...]
    uv run python -m executor certificate --check [router ...]
    uv run python -m executor certificate router [router ...]
    uv run python -m executor diff [router ...]
"""
