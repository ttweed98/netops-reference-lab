# Runs INSIDE the vault container with the temporary root token
# (passed in by services/vault/setup-dns-vault.sh). docs/02 §5.10.
#   1. Policies dns-mgmt-primary (both TSIG keys) and dns-mgmt-secondary (transfer
#      key only); the executor policy gains read on its own update key.
#   2. AppRoles dns-mgmt-primary (usable only from 10.255.100.60) and
#      dns-mgmt-secondary (only from .61 and .62).
#   3. Read back every change. Prints no secret.
set -eu

vault policy write dns-mgmt-primary /vault/policies/dns-mgmt-primary.hcl >/dev/null
echo "policy  dns-mgmt-primary"
vault policy write dns-mgmt-secondary /vault/policies/dns-mgmt-secondary.hcl >/dev/null
echo "policy  dns-mgmt-secondary"
vault policy write executor /vault/policies/executor.hcl >/dev/null
echo "policy  executor (gains read on secret/lab/dns/mgmt-executor)"

vault write auth/approle/role/dns-mgmt-primary \
    token_policies=dns-mgmt-primary token_ttl=15m token_max_ttl=1h \
    token_bound_cidrs="10.255.100.60/32" secret_id_bound_cidrs="10.255.100.60/32" >/dev/null
echo "approle dns-mgmt-primary -> 10.255.100.60/32"
vault write auth/approle/role/dns-mgmt-secondary \
    token_policies=dns-mgmt-secondary token_ttl=15m token_max_ttl=1h \
    token_bound_cidrs="10.255.100.61/32,10.255.100.62/32" \
    secret_id_bound_cidrs="10.255.100.61/32,10.255.100.62/32" >/dev/null
echo "approle dns-mgmt-secondary -> 10.255.100.61/32,10.255.100.62/32"

echo "--- read-back"
fail=0
check() {
    if [ "$2" = "$3" ]; then echo "  ok    $1: $2"; else echo "  FAIL  $1: got '$2', want '$3'"; fail=1; fi
}
has() {  # policy text contains a path line
    if vault policy read "$1" | grep -q "$2"; then echo "  ok    policy $1 has $2"; else echo "  FAIL  policy $1 lacks $2"; fail=1; fi
}
lacks() {
    if vault policy read "$1" | grep -q "$2"; then echo "  FAIL  policy $1 has $2"; fail=1; else echo "  ok    policy $1 lacks $2"; fi
}
has dns-mgmt-primary "lab/dns/mgmt-xfr"
has dns-mgmt-primary "lab/dns/mgmt-executor"
has dns-mgmt-secondary "lab/dns/mgmt-xfr"
lacks dns-mgmt-secondary "lab/dns/mgmt-executor"
has executor "lab/dns/mgmt-executor"
lacks executor "lab/dns/mgmt-xfr"
has executor "pki_int/sign/router-mgmt"
check "approle dns-mgmt-primary policies"   "$(vault read -field=token_policies auth/approle/role/dns-mgmt-primary)" "[dns-mgmt-primary]"
check "approle dns-mgmt-primary CIDRs"      "$(vault read -field=secret_id_bound_cidrs auth/approle/role/dns-mgmt-primary)" "[10.255.100.60/32]"
check "approle dns-mgmt-secondary policies" "$(vault read -field=token_policies auth/approle/role/dns-mgmt-secondary)" "[dns-mgmt-secondary]"
check "approle dns-mgmt-secondary CIDRs"    "$(vault read -field=secret_id_bound_cidrs auth/approle/role/dns-mgmt-secondary)" "[10.255.100.61/32 10.255.100.62/32]"
[ "$fail" -eq 0 ] && echo "--- all read-back checks passed" || { echo "--- read-back FAILED" >&2; exit 1; }
