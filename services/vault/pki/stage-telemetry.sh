# Runs INSIDE the vault container with the temporary root token
# (passed in by services/vault/setup-telemetry-vault.sh). docs/07 M2, step b. Idempotent:
#   1. Policy telemetry written: read secret/lab/aaa/accounts/svc-telemetry only.
#   2. AppRole telemetry: 15-minute tokens, role and secret ID usable only from gnmic's
#      address (10.255.100.41, docs/07 M1). gnmic reads its login once at start.
#   3. Read back, and prove the policy live with a 2-minute token: it reads svc-telemetry and
#      is refused every other account and a policy write. Prints no secret.
set -eu

vault kv metadata get -mount=secret lab/aaa/accounts/svc-telemetry >/dev/null 2>&1 \
    || { echo "secret/lab/aaa/accounts/svc-telemetry missing: run load-secrets.sh first" >&2; exit 1; }
vault policy write telemetry /vault/policies/telemetry.hcl >/dev/null
echo "policy  telemetry written (secret/lab/aaa/accounts/svc-telemetry)"
vault write auth/approle/role/telemetry \
    token_policies=telemetry token_ttl=15m token_max_ttl=1h \
    token_bound_cidrs=10.255.100.41/32 secret_id_bound_cidrs=10.255.100.41/32 >/dev/null
echo "approle telemetry -> 10.255.100.41/32"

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
has   telemetry "lab/aaa/accounts/svc-telemetry"
lacks telemetry "svc-collector"
lacks telemetry "svc-executor"
lacks telemetry "svc-backup"
lacks telemetry "pki_"
lacks telemetry "sudo"
for p in executor collector nautobot services snapshot; do lacks "$p" "svc-telemetry"; done
check "approle telemetry policies"    "$(vault read -field=token_policies auth/approle/role/telemetry)" "[telemetry]"
check "approle telemetry CIDRs"       "$(vault read -field=secret_id_bound_cidrs auth/approle/role/telemetry)" "[10.255.100.41/32]"
check "approle telemetry token CIDRs" "$(vault read -field=token_bound_cidrs auth/approle/role/telemetry)" "[10.255.100.41]"
check "approle telemetry token_ttl"   "$(vault read -field=token_ttl auth/approle/role/telemetry)" "900"

echo "--- live: a 2-minute token with the telemetry policy only"
T=$(vault token create -policy=telemetry -no-default-policy -ttl=2m -field=token)
if VAULT_TOKEN=$T vault kv get -mount=secret -field=username lab/aaa/accounts/svc-telemetry 2>/dev/null | grep -qx svc-telemetry; then
    echo "  ok    reads its own login (username svc-telemetry)"
else
    echo "  FAIL  cannot read its own login"; fail=1
fi
refused() {
    if VAULT_TOKEN=$T sh -c "$2" >/dev/null 2>&1; then echo "  FAIL  allowed: $1"; fail=1; else echo "  ok    refused: $1"; fi
}
refused "read svc-collector"  "vault kv get -mount=secret lab/aaa/accounts/svc-collector"
refused "read svc-executor"   "vault kv get -mount=secret lab/aaa/accounts/svc-executor"
refused "read svc-backup"     "vault kv get -mount=secret lab/aaa/accounts/svc-backup"
refused "read the TACACS+ key" "vault kv get -mount=secret lab/aaa/tacacs"
refused "write a policy"      "vault policy write telemetry-probe /vault/policies/telemetry.hcl"
vault token revoke "$T" >/dev/null
unset T
[ "$fail" -eq 0 ] && echo "--- all read-back checks passed" || { echo "--- read-back FAILED" >&2; exit 1; }
