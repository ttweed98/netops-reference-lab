# radius: the two FreeRADIUS servers, radius-01 and radius-02 (docs/02 §5.16, step h). At start
# each one generates or keeps its own key, makes a CSR and asks Vault to sign it with role
# radius-server (pki_int: the routers and the hosts verify it against the lab root). It can do
# nothing else: no secrets, no other PKI role. The CA it trusts for EAP-TLS (pki_8021x) is
# public and read without a token.
# The AppRole is bound to the two servers' addresses, 10.255.100.81 and .82.
path "pki_int/sign/radius-server" { capabilities = ["update"] }
