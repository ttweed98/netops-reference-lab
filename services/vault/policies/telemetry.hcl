# telemetry: gnmic, the streaming-telemetry collector (docs/07 M2). At start it reads its own
# gNMI login and nothing else: no other account, no key, no certificate role. What that login
# may do on the routers is decided by TACACS+ (profile telemetry: OpenConfig.Get only).
path "secret/data/lab/aaa/accounts/svc-telemetry" { capabilities = ["read"] }
