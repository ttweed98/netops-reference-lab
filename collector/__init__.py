"""The Collector (NAF block): reads the live network and services, compares them with intent,
and reports green (matches intent), red (drift) or grey (unknown or unreadable). It never
changes anything: no device session that writes, no DNS update, no Kea command that changes
state. Its Vault identity is the `collector` AppRole, never the executor's.

    uv run python -m collector ddi        DNS and DHCP against Nautobot (docs/02 §5.5)
    uv run python -m collector backups    every router backed up, no secret stored (docs/06 §5)
    uv run python -m collector targets    gnmic's targets from Nautobot (docs/07 step d)
"""
