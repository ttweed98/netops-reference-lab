# executor: the write path. Logs in as svc-executor, or as the local account
# for devices that are Planned/Staged (bootstrap; design doc §4.8).
path "secret/data/lab/aaa/accounts/svc-executor" { capabilities = ["read"] }
path "secret/data/lab/aaa/local"                 { capabilities = ["read"] }

# Signs router management certificates from CSRs generated on the router
# (keys never leave the device; design doc §4.2, option A).
path "pki_int/sign/router-mgmt" { capabilities = ["update"] }
