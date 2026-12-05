# Runs INSIDE the vault container with the temporary root token
# (passed in by services/vault/setup-dns-vault.sh). docs/02 §5.10.
# For each plane (management and data), idempotent:
#   1. Policies dns-<plane>-primary (both TSIG keys) and dns-<plane>-secondary (transfer
#      key only); the executor policy reads each plane's update key and nothing else.
#   2. AppRoles bound to the servers' addresses: management plane by the service
#      addresses (.100.60, .100.61/.62), data plane by the nodes' management addresses
#      (dc-ns-01 .0.12, dc-srv-01/02 .0.10/.0.11), which is where they reach Vault from.
#   3. Read back every change. Prints no secret.
set -eu

vault policy write executor /vault/policies/executor.hcl >/dev/null
echo "policy  executor (reads mgmt-executor and data-executor)"
for spec in "mgmt 10.255.100.60/32 10.255.100.61/32,10.255.100.62/32" \
            "data 10.255.0.12/32 10.255.0.10/32,10.255.0.11/32"; do
    set -- $spec
    plane=$1 pri=$2 sec=$3
    vault policy write "dns-$plane-primary" "/vault/policies/dns-$plane-primary.hcl" >/dev/null
    vault policy write "dns-$plane-secondary" "/vault/policies/dns-$plane-secondary.hcl" >/dev/null
    echo "policy  dns-$plane-primary, dns-$plane-secondary"
    vault write "auth/approle/role/dns-$plane-primary" \
        token_policies="dns-$plane-primary" token_ttl=15m token_max_ttl=1h \
        token_bound_cidrs="$pri" secret_id_bound_cidrs="$pri" >/dev/null
    vault write "auth/approle/role/dns-$plane-secondary" \
        token_policies="dns-$plane-secondary" token_ttl=15m token_max_ttl=1h \
        token_bound_cidrs="$sec" secret_id_bound_cidrs="$sec" >/dev/null
    echo "approle dns-$plane-primary -> $pri; dns-$plane-secondary -> $sec"
done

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
for plane in mgmt data; do
    has "dns-$plane-primary" "lab/dns/$plane-xfr"
    has "dns-$plane-primary" "lab/dns/$plane-executor"
    has "dns-$plane-secondary" "lab/dns/$plane-xfr"
    lacks "dns-$plane-secondary" "lab/dns/$plane-executor"
    has executor "lab/dns/$plane-executor"
    lacks executor "lab/dns/$plane-xfr"
    check "approle dns-$plane-primary policies" "$(vault read -field=token_policies auth/approle/role/dns-$plane-primary)" "[dns-$plane-primary]"
    check "approle dns-$plane-secondary policies" "$(vault read -field=token_policies auth/approle/role/dns-$plane-secondary)" "[dns-$plane-secondary]"
done
has executor "pki_int/sign/router-mgmt"
check "approle dns-mgmt-primary CIDRs"   "$(vault read -field=secret_id_bound_cidrs auth/approle/role/dns-mgmt-primary)" "[10.255.100.60/32]"
check "approle dns-mgmt-secondary CIDRs" "$(vault read -field=secret_id_bound_cidrs auth/approle/role/dns-mgmt-secondary)" "[10.255.100.61/32 10.255.100.62/32]"
check "approle dns-data-primary CIDRs"   "$(vault read -field=secret_id_bound_cidrs auth/approle/role/dns-data-primary)" "[10.255.0.12/32]"
check "approle dns-data-secondary CIDRs" "$(vault read -field=secret_id_bound_cidrs auth/approle/role/dns-data-secondary)" "[10.255.0.10/32 10.255.0.11/32]"
[ "$fail" -eq 0 ] && echo "--- all read-back checks passed" || { echo "--- read-back FAILED" >&2; exit 1; }
