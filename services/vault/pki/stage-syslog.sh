# Runs INSIDE the vault container with the temporary root token
# (passed in by services/vault/setup-syslog-pki.sh). docs/05-syslog-design.md §3.
#   1. pki_int role syslog-server: sign-only, server auth only, the two receiver
#      names plus their IPs, 30 days.
#   2. pki_int role router-mgmt gains client auth, so the router's one
#      certificate also authenticates it to the receivers (mutual TLS). PATCH
#      changes that field only; every other setting stays as stage2.sh set it.
#   3. Policy syslog (sign with syslog-server only) and AppRole syslog, usable
#      only from the two receivers' addresses.
#   4. Read back every change. Prints no secret.
set -eu

vault write pki_int/roles/syslog-server \
    allowed_domains="syslog-01.mgmt.netops.internal,syslog-02.mgmt.netops.internal" \
    allow_bare_domains=true allow_subdomains=false \
    allow_glob_domains=false allow_wildcard_certificates=false allow_localhost=false \
    allow_ip_sans=true enforce_hostnames=true require_cn=true \
    use_csr_common_name=true use_csr_sans=true \
    server_flag=true client_flag=false code_signing_flag=false email_protection_flag=false \
    key_type=any ttl=720h max_ttl=720h >/dev/null
echo "pki_int: role syslog-server (sign only, server auth, syslog-01/02 names + IP SANs, 30 days)"

vault patch pki_int/roles/router-mgmt client_flag=true >/dev/null
echo "pki_int: role router-mgmt now allows client auth (mutual TLS to the syslog receivers)"

vault policy write syslog /vault/policies/syslog.hcl >/dev/null
echo "policy  syslog"
vault write auth/approle/role/syslog \
    token_policies=syslog token_ttl=15m token_max_ttl=1h \
    token_bound_cidrs="10.255.100.71/32,10.255.100.72/32" \
    secret_id_bound_cidrs="10.255.100.71/32,10.255.100.72/32" >/dev/null
echo "approle syslog -> 10.255.100.71/32,10.255.100.72/32"

echo "--- read-back"
fail=0
check() {
    if [ "$2" = "$3" ]; then echo "  ok    $1: $2"; else echo "  FAIL  $1: got '$2', want '$3'"; fail=1; fi
}
check "syslog-server server_flag" "$(vault read -field=server_flag pki_int/roles/syslog-server)" "true"
check "syslog-server client_flag" "$(vault read -field=client_flag pki_int/roles/syslog-server)" "false"
check "syslog-server ttl"         "$(vault read -field=ttl pki_int/roles/syslog-server)" "2592000"
check "router-mgmt client_flag"   "$(vault read -field=client_flag pki_int/roles/router-mgmt)" "true"
check "router-mgmt server_flag"   "$(vault read -field=server_flag pki_int/roles/router-mgmt)" "true"
check "router-mgmt ttl"           "$(vault read -field=ttl pki_int/roles/router-mgmt)" "2592000"
check "approle syslog policies"   "$(vault read -field=token_policies auth/approle/role/syslog)" "[syslog]"
check "approle syslog CIDRs"      "$(vault read -field=secret_id_bound_cidrs auth/approle/role/syslog)" "[10.255.100.71/32 10.255.100.72/32]"
[ "$fail" -eq 0 ] && echo "--- all read-back checks passed" || { echo "--- read-back FAILED" >&2; exit 1; }
