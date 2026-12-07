# collector: the read path. Only its own login.
path "secret/data/lab/aaa/accounts/svc-collector" { capabilities = ["read"] }

# A 1-hour client certificate from the Kea CA for the DDI check (docs/02 §5.5, I4): Kea's API
# accepts only clients of this CA. Its own role, not the executor's: the read path never holds
# the write path's credential. Kea has no read-only API role, so collector/kea_api.py sends
# only status-get and lease4-get-all.
path "pki_kea/issue/kea-collector" { capabilities = ["update"] }
