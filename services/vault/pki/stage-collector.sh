# Runs INSIDE the vault container with the temporary root token
# (passed in by services/vault/setup-collector-vault.sh). docs/02 §5.5, I4. Idempotent:
#   1. Role kea-collector on pki_kea: Vault issues a client-only certificate for the
#      collector, 1 hour, one name (collector.kea.netops.internal). no_store: Vault doesn't
#      keep the issued certificates (docs/07 E9: the DDI check runs every 15 minutes, about
#      35,000 a year; a 1-hour client certificate is never needed again).
#   2. Policy collector reloaded (it may issue with kea-collector, nothing else on pki_kea).
#   3. Read back every change, including that the collector still can't use the executor's
#      roles. Prints no secret.
set -eu

vault read pki_kea/cert/ca >/dev/null 2>&1 || { echo "pki_kea missing: run setup-kea-vault.sh first" >&2; exit 1; }
vault write pki_kea/roles/kea-collector \
    allowed_domains="collector.kea.netops.internal" \
    allow_bare_domains=true allow_subdomains=false \
    allow_glob_domains=false allow_wildcard_certificates=false allow_localhost=false \
    allow_ip_sans=false enforce_hostnames=true require_cn=true \
    server_flag=false client_flag=true code_signing_flag=false email_protection_flag=false \
    key_type=rsa key_bits=2048 ttl=1h max_ttl=1h no_store=true >/dev/null
echo "pki_kea: role kea-collector (client auth only, 1 hour, not stored)"
vault policy write collector /vault/policies/collector.hcl >/dev/null
echo "policy  collector reloaded (may issue with pki_kea/issue/kea-collector)"

echo "--- read-back"
fail=0
check() {
    if [ "$2" = "$3" ]; then echo "  ok    $1: $2"; else echo "  FAIL  $1: got '$2', want '$3'"; fail=1; fi
}
has() {
    if vault policy read "$1" | grep -q "$2"; then echo "  ok    policy $1 has $2"; else echo "  FAIL  policy $1 lacks $2"; fail=1; fi
}
lacks() {
    if vault policy read "$1" | grep -q "$2"; then echo "  FAIL  policy $1 has $2"; fail=1; else echo "  ok    policy $1 lacks $2"; fi
}
check "kea-collector server_flag" "$(vault read -field=server_flag pki_kea/roles/kea-collector)" "false"
check "kea-collector client_flag" "$(vault read -field=client_flag pki_kea/roles/kea-collector)" "true"
check "kea-collector ttl"         "$(vault read -field=ttl pki_kea/roles/kea-collector)" "3600"
check "kea-collector no_store"    "$(vault read -field=no_store pki_kea/roles/kea-collector)" "true"
check "kea-collector domains"     "$(vault read -field=allowed_domains pki_kea/roles/kea-collector)" "[collector.kea.netops.internal]"
has collector "pki_kea/issue/kea-collector"
has collector "svc-collector"
lacks collector "kea-executor"
lacks collector "pki_int"
lacks collector "pki_8021x"
lacks executor "kea-collector"
check "approle collector CIDRs" "$(vault read -field=secret_id_bound_cidrs auth/approle/role/collector)" "[10.255.255.254/32]"
[ "$fail" -eq 0 ] && echo "--- all read-back checks passed" || { echo "--- read-back FAILED" >&2; exit 1; }
