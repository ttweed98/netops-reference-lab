# Runs INSIDE the vault container with the temporary root token
# (passed in by services/vault/setup-backup-vault.sh). docs/06 B4, step b. Idempotent:
#   1. Policy nautobot reloaded: it gains read on secret/lab/aaa/accounts/svc-backup,
#      the read-only login of Golden Config's backup job.
#   2. Read back: nautobot reads svc-backup and no other account; nobody else gained it.
#      Prints no secret.
set -eu

vault kv metadata get -mount=secret lab/aaa/accounts/svc-backup >/dev/null 2>&1 \
    || { echo "secret/lab/aaa/accounts/svc-backup missing: run load-secrets.sh first (step a)" >&2; exit 1; }
vault policy write nautobot /vault/policies/nautobot.hcl >/dev/null
echo "policy  nautobot reloaded (may read lab/aaa/accounts/svc-backup)"

echo "--- read-back"
fail=0
has() {
    if vault policy read "$1" | grep -q "$2"; then echo "  ok    policy $1 has $2"; else echo "  FAIL  policy $1 lacks $2"; fail=1; fi
}
lacks() {
    if vault policy read "$1" | grep -q "$2"; then echo "  FAIL  policy $1 has $2"; fail=1; else echo "  ok    policy $1 lacks $2"; fi
}
has   nautobot "lab/aaa/accounts/svc-backup"
lacks nautobot "lab/aaa/accounts/svc-executor"
lacks nautobot "lab/aaa/accounts/svc-collector"
lacks nautobot "lab/aaa/accounts/netops"
lacks nautobot "lab/aaa/local\""
lacks nautobot "lab/aaa/accounts/\*"
has   nautobot "lab/aaa/tacacs"
has   nautobot "lab/bgp/"
lacks executor  "svc-backup"
lacks collector "svc-backup"
[ "$fail" -eq 0 ] && echo "--- all read-back checks passed" || { echo "--- read-back FAILED" >&2; exit 1; }
