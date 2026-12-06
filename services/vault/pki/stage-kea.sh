# Runs INSIDE the vault container with the temporary root token
# (passed in by services/vault/setup-kea-vault.sh). docs/02 §5.11. Idempotent:
#   1. PKI mount pki_kea with its own root CA, "NetOps Lab Kea CA", key generated inside
#      Vault (RSA 3072, 5 years). A dedicated CA because Kea accepts any client certificate
#      that chains to its trust anchor without checking whose it is, and every router
#      certificate (pki_int, router-mgmt) has client auth: the Kea CA signs only Kea's
#      servers and the executor, so only they can reach Kea's API and HA listeners.
#      An existing CA is kept, never regenerated.
#   2. Role kea-server: sign only (keys stay in each container), the two server names and
#      their IP SANs, server and client auth (each server is the other's HA client), 30 days.
#   3. Role kea-executor: Vault issues a client-only certificate for the executor, 1 hour.
#   4. Policy kea-server (sign with kea-server only) and AppRole kea-server, usable only
#      from the two nodes' management addresses; the executor policy reloaded (it may
#      issue with kea-executor).
#   5. Read back every change. Prints no secret.
set -eu

if vault secrets list -format=json | grep -q '"pki_kea/"'; then
    echo "pki_kea: mount exists"
else
    vault secrets enable -path=pki_kea -description="Kea CA (docs/02 5.11)" pki >/dev/null
    echo "pki_kea: mount enabled"
fi
vault secrets tune -max-lease-ttl=43800h pki_kea >/dev/null
if vault read -field=certificate pki_kea/cert/ca 2>/dev/null | grep -q BEGIN; then
    echo "pki_kea: CA exists (kept)"
else
    vault write -field=serial_number pki_kea/root/generate/internal \
        common_name="NetOps Lab Kea CA" issuer_name=kea-ca \
        key_type=rsa key_bits=3072 ttl=43800h >/dev/null
    echo "pki_kea: CA created inside Vault (RSA 3072, 5 years)"
fi
vault write pki_kea/config/urls \
    issuing_certificates="https://10.255.100.51:8200/v1/pki_kea/ca" \
    crl_distribution_points="https://10.255.100.51:8200/v1/pki_kea/crl" >/dev/null

vault write pki_kea/roles/kea-server \
    allowed_domains="dc-srv-01.mgmt.netops.internal,dc-srv-02.mgmt.netops.internal" \
    allow_bare_domains=true allow_subdomains=false \
    allow_glob_domains=false allow_wildcard_certificates=false allow_localhost=false \
    allow_ip_sans=true enforce_hostnames=true require_cn=true \
    use_csr_common_name=true use_csr_sans=true \
    server_flag=true client_flag=true code_signing_flag=false email_protection_flag=false \
    key_type=any ttl=720h max_ttl=720h >/dev/null
echo "pki_kea: role kea-server (sign only, dc-srv-01/02 + IP SANs, server and client auth, 30 days)"
vault write pki_kea/roles/kea-executor \
    allowed_domains="executor.kea.netops.internal" \
    allow_bare_domains=true allow_subdomains=false \
    allow_glob_domains=false allow_wildcard_certificates=false allow_localhost=false \
    allow_ip_sans=false enforce_hostnames=true require_cn=true \
    server_flag=false client_flag=true code_signing_flag=false email_protection_flag=false \
    key_type=rsa key_bits=2048 ttl=1h max_ttl=1h >/dev/null
echo "pki_kea: role kea-executor (client auth only, 1 hour)"

vault policy write kea-server /vault/policies/kea-server.hcl >/dev/null
vault policy write executor /vault/policies/executor.hcl >/dev/null
echo "policy  kea-server; executor reloaded (may issue with pki_kea/issue/kea-executor)"
vault write auth/approle/role/kea-server \
    token_policies=kea-server token_ttl=15m token_max_ttl=1h \
    token_bound_cidrs="10.255.0.10/32,10.255.0.11/32" \
    secret_id_bound_cidrs="10.255.0.10/32,10.255.0.11/32" >/dev/null
echo "approle kea-server -> 10.255.0.10/32,10.255.0.11/32"

echo "--- read-back"
fail=0
check() {
    if [ "$2" = "$3" ]; then echo "  ok    $1: $2"; else echo "  FAIL  $1: got '$2', want '$3'"; fail=1; fi
}
has() {
    if vault policy read "$1" | grep -q "$2"; then echo "  ok    policy $1 has $2"; else echo "  FAIL  policy $1 lacks $2"; fail=1; fi
}
check "pki_kea issuers" "$(vault list -format=json pki_kea/issuers | grep -c '"')" "1"
check "pki_kea default issuer" "$(vault read -field=issuer_name pki_kea/issuer/default)" "kea-ca"
check "kea-server server_flag" "$(vault read -field=server_flag pki_kea/roles/kea-server)" "true"
check "kea-server client_flag" "$(vault read -field=client_flag pki_kea/roles/kea-server)" "true"
check "kea-server ttl"         "$(vault read -field=ttl pki_kea/roles/kea-server)" "2592000"
check "kea-executor server_flag" "$(vault read -field=server_flag pki_kea/roles/kea-executor)" "false"
check "kea-executor client_flag" "$(vault read -field=client_flag pki_kea/roles/kea-executor)" "true"
check "kea-executor ttl"         "$(vault read -field=ttl pki_kea/roles/kea-executor)" "3600"
has kea-server "pki_kea/sign/kea-server"
has executor "pki_kea/issue/kea-executor"
has executor "pki_int/sign/router-mgmt"
check "approle kea-server policies" "$(vault read -field=token_policies auth/approle/role/kea-server)" "[kea-server]"
check "approle kea-server CIDRs" "$(vault read -field=secret_id_bound_cidrs auth/approle/role/kea-server)" "[10.255.0.10/32 10.255.0.11/32]"
[ "$fail" -eq 0 ] && echo "--- all read-back checks passed" || { echo "--- read-back FAILED" >&2; exit 1; }
