# Runs INSIDE the vault container with the temporary root token
# (passed in by services/vault/setup-ddns-vault.sh). docs/02 §5.12. Idempotent:
#   1. Policy dns-data-primary reloaded: the hidden primary also reads both DDNS keys,
#      to verify D2's signed updates.
#   2. Policies ddns-dc-srv-01 and ddns-dc-srv-02, each reading only its own server's
#      DDNS key, and an AppRole for each, bound to that node's management address
#      (where the D2 container, in the node's namespace, reaches Vault from). One key and
#      one AppRole per server: BIND's log names which server changed a name, and either
#      can be revoked alone.
#   3. Read back every change. Prints no secret.
set -eu

vault policy write dns-data-primary /vault/policies/dns-data-primary.hcl >/dev/null
echo "policy  dns-data-primary (now also reads data-ddns-dc-srv-01/02)"
for spec in "dc-srv-01 10.255.0.10/32" "dc-srv-02 10.255.0.11/32"; do
    set -- $spec
    srv=$1 cidr=$2
    vault policy write "ddns-$srv" "/vault/policies/ddns-$srv.hcl" >/dev/null
    vault write "auth/approle/role/ddns-$srv" \
        token_policies="ddns-$srv" token_ttl=15m token_max_ttl=1h \
        token_bound_cidrs="$cidr" secret_id_bound_cidrs="$cidr" >/dev/null
    echo "policy  ddns-$srv; approle ddns-$srv -> $cidr"
done

echo "--- read-back"
fail=0
check() {
    if [ "$2" = "$3" ]; then echo "  ok    $1: $2"; else echo "  FAIL  $1: got '$2', want '$3'"; fail=1; fi
}
has() {
    if vault policy read "$1" | grep -q "$2\""; then echo "  ok    policy $1 has $2"; else echo "  FAIL  policy $1 lacks $2"; fail=1; fi
}
lacks() {
    if vault policy read "$1" | grep -q "$2\""; then echo "  FAIL  policy $1 has $2"; fail=1; else echo "  ok    policy $1 lacks $2"; fi
}
for srv in dc-srv-01 dc-srv-02; do
    has dns-data-primary "lab/dns/data-ddns-$srv"
    has "ddns-$srv" "lab/dns/data-ddns-$srv"
    lacks "ddns-$srv" "lab/dns/data-executor"
    lacks "ddns-$srv" "lab/dns/data-xfr"
    lacks dns-data-secondary "lab/dns/data-ddns-$srv"
    lacks executor "lab/dns/data-ddns-$srv"
    check "approle ddns-$srv policies" "$(vault read -field=token_policies auth/approle/role/ddns-$srv)" "[ddns-$srv]"
done
lacks ddns-dc-srv-01 "lab/dns/data-ddns-dc-srv-02"
lacks ddns-dc-srv-02 "lab/dns/data-ddns-dc-srv-01"
check "approle ddns-dc-srv-01 CIDRs" "$(vault read -field=secret_id_bound_cidrs auth/approle/role/ddns-dc-srv-01)" "[10.255.0.10/32]"
check "approle ddns-dc-srv-02 CIDRs" "$(vault read -field=secret_id_bound_cidrs auth/approle/role/ddns-dc-srv-02)" "[10.255.0.11/32]"
[ "$fail" -eq 0 ] && echo "--- all read-back checks passed" || { echo "--- read-back FAILED" >&2; exit 1; }
