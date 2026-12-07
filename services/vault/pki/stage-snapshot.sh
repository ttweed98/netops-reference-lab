# Runs INSIDE the vault container with the temporary root token
# (passed in by services/vault/setup-snapshot-vault.sh). docs/06 §6, step h2. Idempotent:
#   1. Policy snapshot written: read sys/storage/raft/snapshot and secret/lab/backup/r2 only.
#   2. AppRole snapshot: 15-minute tokens, role and secret ID usable only from the lab host
#      (the bridge gateway, 10.255.255.254), like executor and collector.
#   3. Read back, and prove the policy live with a 2-minute token: it takes a snapshot and is
#      refused an account, a policy write and a PKI read. Prints no secret.
set -eu

vault policy write snapshot /vault/policies/snapshot.hcl >/dev/null
echo "policy  snapshot written (raft snapshot, secret/lab/backup/r2)"
vault write auth/approle/role/snapshot \
    token_policies=snapshot token_ttl=15m token_max_ttl=1h \
    token_bound_cidrs=10.255.255.254/32 secret_id_bound_cidrs=10.255.255.254/32 >/dev/null
echo "approle snapshot -> 10.255.255.254/32"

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
has   snapshot "sys/storage/raft/snapshot"
has   snapshot "secret/data/lab/backup/r2"
lacks snapshot "lab/aaa"
lacks snapshot "pki_"
lacks snapshot "sudo"
for p in executor collector nautobot services; do lacks "$p" "lab/backup"; done
check "approle snapshot policies"    "$(vault read -field=token_policies auth/approle/role/snapshot)" "[snapshot]"
check "approle snapshot CIDRs"       "$(vault read -field=secret_id_bound_cidrs auth/approle/role/snapshot)" "[10.255.255.254/32]"
check "approle snapshot token CIDRs" "$(vault read -field=token_bound_cidrs auth/approle/role/snapshot)" "[10.255.255.254]"
check "approle snapshot token_ttl"   "$(vault read -field=token_ttl auth/approle/role/snapshot)" "900"

echo "--- live: a 2-minute token with the snapshot policy only"
T=$(vault token create -policy=snapshot -no-default-policy -ttl=2m -field=token)
f=/tmp/stage-snapshot-test.snap
if VAULT_TOKEN=$T vault operator raft snapshot save "$f" >/dev/null 2>&1 && [ -s "$f" ]; then
    echo "  ok    takes a snapshot ($(wc -c < "$f") bytes; deleted)"
else
    echo "  FAIL  could not take a snapshot"; fail=1
fi
rm -f "$f"
refused() {
    if VAULT_TOKEN=$T sh -c "$2" >/dev/null 2>&1; then echo "  FAIL  allowed: $1"; fail=1; else echo "  ok    refused: $1"; fi
}
refused "read an account (svc-backup)"  "vault kv get -mount=secret lab/aaa/accounts/svc-backup"
refused "write a policy"                "vault policy write snapshot-probe /vault/policies/snapshot.hcl"
refused "issue a certificate (pki_int)" "vault read pki_int/roles/router-mgmt"
vault token revoke "$T" >/dev/null
unset T
[ "$fail" -eq 0 ] && echo "--- all read-back checks passed" || { echo "--- read-back FAILED" >&2; exit 1; }
