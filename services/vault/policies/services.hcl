# services: the TACACS+ and NTP containers, which need the shared keys and the
# account passwords they hash at start.
path "secret/data/lab/aaa/tacacs"     { capabilities = ["read"] }
path "secret/data/lab/aaa/accounts/*" { capabilities = ["read"] }
path "secret/data/lab/ntp"            { capabilities = ["read"] }
