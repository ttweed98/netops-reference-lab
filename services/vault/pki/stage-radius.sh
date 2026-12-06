# Runs INSIDE the vault container with the temporary root token
# (passed in by services/vault/setup-radius-vault.sh). docs/02 §5.16 (step h, R2-R4). Idempotent:
#   1. PKI mount pki_8021x with its own root CA, "NetOps Lab 802.1X CA", key generated inside
#      Vault (RSA 3072, 5 years). A dedicated CA because every router certificate (pki_int,
#      router-mgmt) has client auth and chains to the lab root: if EAP-TLS trusted the lab
#      root, a router certificate would pass 802.1X. This CA signs only the branch hosts'
#      802.1X certificates, and it is the only CA FreeRADIUS's EAP module trusts (R4).
#      An existing CA is kept, never regenerated.
#   2. Role host-8021x on pki_8021x: sign only (each host makes its key and never lets it go),
#      names br<N>-host-01.netops.internal only, no IP SANs, client auth only, 30 days.
#   3. Role radius-server on pki_int: sign only, the two server names and their IP SANs,
#      server auth only, 30 days. The routers verify it against the lab root (RADIUS over TLS),
#      and so do the hosts' supplicants (EAP-TLS server certificate).
#   4. Policy radius (sign with radius-server only) and AppRole radius, usable only from the two
#      servers' addresses; the executor policy reloaded (it may sign with host-8021x).
#   5. Read back every change. Prints no secret.
set -eu

if vault secrets list -format=json | grep -q '"pki_8021x/"'; then
    echo "pki_8021x: mount exists"
else
    vault secrets enable -path=pki_8021x -description="802.1X CA (docs/02 5.16)" pki >/dev/null
    echo "pki_8021x: mount enabled"
fi
vault secrets tune -max-lease-ttl=43800h pki_8021x >/dev/null
if vault read -field=certificate pki_8021x/cert/ca 2>/dev/null | grep -q BEGIN; then
    echo "pki_8021x: CA exists (kept)"
else
    vault write -field=serial_number pki_8021x/root/generate/internal \
        common_name="NetOps Lab 802.1X CA" issuer_name=dot1x-ca \
        key_type=rsa key_bits=3072 ttl=43800h >/dev/null
    echo "pki_8021x: CA created inside Vault (RSA 3072, 5 years)"
fi
vault write pki_8021x/config/urls \
    issuing_certificates="https://10.255.100.51:8200/v1/pki_8021x/ca" \
    crl_distribution_points="https://10.255.100.51:8200/v1/pki_8021x/crl" >/dev/null

vault write pki_8021x/roles/host-8021x \
    allowed_domains="br*-host-01.netops.internal" \
    allow_glob_domains=true allow_bare_domains=false allow_subdomains=false \
    allow_wildcard_certificates=false allow_localhost=false \
    allow_ip_sans=false enforce_hostnames=true require_cn=true \
    use_csr_common_name=true use_csr_sans=false \
    server_flag=false client_flag=true code_signing_flag=false email_protection_flag=false \
    key_type=any ttl=720h max_ttl=720h >/dev/null
echo "pki_8021x: role host-8021x (sign only, br*-host-01.netops.internal, client auth only, 30 days)"

vault write pki_int/roles/radius-server \
    allowed_domains="radius-01.mgmt.netops.internal,radius-02.mgmt.netops.internal" \
    allow_bare_domains=true allow_subdomains=false \
    allow_glob_domains=false allow_wildcard_certificates=false allow_localhost=false \
    allow_ip_sans=true enforce_hostnames=true require_cn=true \
    use_csr_common_name=true use_csr_sans=true \
    server_flag=true client_flag=false code_signing_flag=false email_protection_flag=false \
    key_type=any ttl=720h max_ttl=720h >/dev/null
echo "pki_int: role radius-server (sign only, radius-01/02 names + IP SANs, server auth, 30 days)"

vault policy write radius /vault/policies/radius.hcl >/dev/null
vault policy write executor /vault/policies/executor.hcl >/dev/null
echo "policy  radius; executor reloaded (may sign with pki_8021x/sign/host-8021x)"
vault write auth/approle/role/radius \
    token_policies=radius token_ttl=15m token_max_ttl=1h \
    token_bound_cidrs="10.255.100.81/32,10.255.100.82/32" \
    secret_id_bound_cidrs="10.255.100.81/32,10.255.100.82/32" >/dev/null
echo "approle radius -> 10.255.100.81/32,10.255.100.82/32"

echo "--- read-back"
fail=0
check() {
    if [ "$2" = "$3" ]; then echo "  ok    $1: $2"; else echo "  FAIL  $1: got '$2', want '$3'"; fail=1; fi
}
has() {
    if vault policy read "$1" | grep -q "$2"; then echo "  ok    policy $1 has $2"; else echo "  FAIL  policy $1 lacks $2"; fail=1; fi
}
check "pki_8021x issuers" "$(vault list -format=json pki_8021x/issuers | grep -c '"')" "1"
check "pki_8021x default issuer" "$(vault read -field=issuer_name pki_8021x/issuer/default)" "dot1x-ca"
check "host-8021x server_flag" "$(vault read -field=server_flag pki_8021x/roles/host-8021x)" "false"
check "host-8021x client_flag" "$(vault read -field=client_flag pki_8021x/roles/host-8021x)" "true"
check "host-8021x ip sans"     "$(vault read -field=allow_ip_sans pki_8021x/roles/host-8021x)" "false"
check "host-8021x ttl"         "$(vault read -field=ttl pki_8021x/roles/host-8021x)" "2592000"
check "radius-server server_flag" "$(vault read -field=server_flag pki_int/roles/radius-server)" "true"
check "radius-server client_flag" "$(vault read -field=client_flag pki_int/roles/radius-server)" "false"
check "radius-server ttl"         "$(vault read -field=ttl pki_int/roles/radius-server)" "2592000"
has radius "pki_int/sign/radius-server"
has executor "pki_8021x/sign/host-8021x"
has executor "pki_int/sign/router-mgmt"
has executor "pki_kea/issue/kea-executor"
check "approle radius policies" "$(vault read -field=token_policies auth/approle/role/radius)" "[radius]"
check "approle radius CIDRs" "$(vault read -field=secret_id_bound_cidrs auth/approle/role/radius)" "[10.255.100.81/32 10.255.100.82/32]"
[ "$fail" -eq 0 ] && echo "--- all read-back checks passed" || { echo "--- read-back FAILED" >&2; exit 1; }
