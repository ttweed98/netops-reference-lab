# snapshot: the lab-state backup (docs/06 §6, B10, step h). Run by the netops-lab-backup timer
# on the lab host. It may take a Raft snapshot and read the R2 upload key, nothing else: no
# account, key, certificate role or policy. A snapshot is already encrypted by Vault's barrier
# and is useless without the unseal keys, which are never on the NUC's disk.
# Taking a snapshot (GET) needs read only: it is not on Vault's list of root-protected paths
# (that list names only snapshot-auto, an Enterprise feature).
path "sys/storage/raft/snapshot" { capabilities = ["read"] }

# The R2 token (Object Read & Write, bucket netops-lab-state only), loaded at step h3.
path "secret/data/lab/backup/r2" { capabilities = ["read"] }
