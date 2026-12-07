"""The lab's own state, backed up off the NUC (docs/06 §6, B10).

    uv run python -m labstate backup         (the netops-lab-backup timer, daily)

A Vault Raft snapshot and a Nautobot PostgreSQL dump, each streamed straight into `age`
(public key only on the NUC), kept 14 days in ~/backups/lab-state/ and uploaded to the
Cloudflare R2 bucket netops-lab-state, whose 7-day lock no token on the NUC can lift.
"""
