# executor: the write path. Logs in as svc-executor, or as the local account
# for devices that are Planned/Staged (bootstrap; design doc §4.8).
path "secret/data/lab/aaa/accounts/svc-executor" { capabilities = ["read"] }
path "secret/data/lab/aaa/local"                 { capabilities = ["read"] }
