# syslog: the two rsyslog receivers (docs/05-syslog-design.md §3). At start each
# one generates its own key and CSR and asks Vault to sign it. It can do nothing
# else: no secrets, no other PKI role.
path "pki_int/sign/syslog-server" { capabilities = ["update"] }
