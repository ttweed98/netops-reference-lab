# executor: the write path. Logs in as svc-executor, or as the local account
# for devices that are Planned/Staged (bootstrap; design doc §4.8).
path "secret/data/lab/aaa/accounts/svc-executor" { capabilities = ["read"] }
path "secret/data/lab/aaa/local"                 { capabilities = ["read"] }

# Signs router management certificates from CSRs generated on the router
# (keys never leave the device; design doc §4.2, option A).
path "pki_int/sign/router-mgmt" { capabilities = ["update"] }

# The executor's TSIG keys for the management and data-plane DNS (docs/02 §5.10): RFC
# 2136 updates to each hidden primary and zone reads from it. Never a transfer key.
path "secret/data/lab/dns/mgmt-executor" { capabilities = ["read"] }
path "secret/data/lab/dns/data-executor" { capabilities = ["read"] }

# A short-lived client certificate from the Kea CA (docs/02 §5.11): the only kind of
# client the Kea servers' API and HA listeners accept besides each other.
path "pki_kea/issue/kea-executor" { capabilities = ["update"] }

# Signs the branch hosts' 802.1X certificates from CSRs generated on each host (keys never
# leave the host; docs/02 §5.16, R4). The 802.1X CA trusts nothing else, and the role allows
# only br<N>-host-01.netops.internal, client auth.
path "pki_8021x/sign/host-8021x" { capabilities = ["update"] }
