# kea-server: the two Kea DHCP servers, dc-srv-01 and dc-srv-02 (docs/02 §5.11). At start
# each one generates or keeps its own key, makes a CSR and asks Vault to sign it with the
# Kea CA. It can do nothing else: no secrets, no other PKI mount or role.
# The AppRole is bound to the two nodes' management addresses, 10.255.0.10 and .11.
path "pki_kea/sign/kea-server" { capabilities = ["update"] }
