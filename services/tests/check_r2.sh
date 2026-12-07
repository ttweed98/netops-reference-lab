#!/bin/sh
# Prove the lab-state backup's path to Cloudflare R2 end to end (docs/06 §6, step h3), the way
# the timer will use it: AppRole snapshot (vault-snapshot.env) -> secret/lab/backup/r2 ->
# rclone, configured only from environment variables (no rclone.conf; nothing on disk).
#   1. upload a small probe object       -> must work (Object Read & Write)
#   2. list it back                       -> must work
#   3. delete it                          -> must be REFUSED: bucket lock keep-7-days
#   4. list the account's buckets        -> must be REFUSED: the token covers one bucket only
# The probe is removed by the lifecycle rule after 30 days. Prints no secret.
# Usage (from the repo's top folder):  sh services/tests/check_r2.sh
set -eu
ENVF=vault-snapshot.env
RCLONE=$HOME/.local/bin/rclone

[ -f "$ENVF" ] || { echo "check_r2: $ENVF missing (run issue-snapshot-approle.sh)" >&2; exit 1; }
[ -x "$RCLONE" ] || { echo "check_r2: rclone missing (run ops/install-rclone.sh)" >&2; exit 1; }
# shellcheck disable=SC1090
. "./$ENVF"

json() { python3 -c "import json,sys; print(json.load(sys.stdin)$1)"; }
TOKEN=$(printf '{"role_id":"%s","secret_id":"%s"}' "$SNAPSHOT_ROLE_ID" "$SNAPSHOT_SECRET_ID" \
    | curl -sf --cacert "$VAULT_CACERT" -X POST --data-binary @- "$VAULT_ADDR/v1/auth/approle/login" | json '["auth"]["client_token"]')
unset SNAPSHOT_ROLE_ID SNAPSHOT_SECRET_ID
R2=$(printf 'header = "X-Vault-Token: %s"\n' "$TOKEN" \
    | curl -sf --cacert "$VAULT_CACERT" --config - "$VAULT_ADDR/v1/secret/data/lab/backup/r2")
printf 'header = "X-Vault-Token: %s"\n' "$TOKEN" \
    | curl -sf --cacert "$VAULT_CACERT" --config - -X POST "$VAULT_ADDR/v1/auth/token/revoke-self" >/dev/null || true
unset TOKEN
echo "vault: AppRole snapshot read secret/lab/backup/r2 (token revoked)"

export RCLONE_CONFIG=/dev/null
export RCLONE_CONFIG_R2_TYPE=s3 RCLONE_CONFIG_R2_PROVIDER=Cloudflare RCLONE_CONFIG_R2_NO_CHECK_BUCKET=true
RCLONE_CONFIG_R2_ACCESS_KEY_ID=$(printf '%s' "$R2" | json '["data"]["data"]["access_key_id"]')
RCLONE_CONFIG_R2_SECRET_ACCESS_KEY=$(printf '%s' "$R2" | json '["data"]["data"]["secret_access_key"]')
RCLONE_CONFIG_R2_ENDPOINT=$(printf '%s' "$R2" | json '["data"]["data"]["endpoint"]')
BUCKET=$(printf '%s' "$R2" | json '["data"]["data"]["bucket"]')
export RCLONE_CONFIG_R2_ACCESS_KEY_ID RCLONE_CONFIG_R2_SECRET_ACCESS_KEY RCLONE_CONFIG_R2_ENDPOINT
unset R2

fail=0
probe=probe/check-r2-$(date -u +%Y%m%dT%H%M%SZ).txt
tmp=$(mktemp); trap 'rm -f "$tmp"' EXIT
echo "netops-lab check_r2 probe $(date -u +%FT%TZ)" > "$tmp"

if "$RCLONE" copyto "$tmp" "r2:$BUCKET/$probe" 2>/dev/null; then echo "  PASS  upload $probe"; else echo "  FAIL  upload refused"; fail=1; fi
if "$RCLONE" lsf "r2:$BUCKET/probe/" 2>/dev/null | grep -qx "${probe#probe/}"; then echo "  PASS  listed back"; else echo "  FAIL  not listed"; fail=1; fi
if "$RCLONE" deletefile "r2:$BUCKET/$probe" 2>/dev/null; then
    echo "  FAIL  delete was ALLOWED: the bucket lock is not working"; fail=1
elif "$RCLONE" lsf "r2:$BUCKET/probe/" 2>/dev/null | grep -qx "${probe#probe/}"; then
    echo "  PASS  delete refused, object still there (bucket lock)"
else
    echo "  FAIL  delete reported an error but the object is gone"; fail=1
fi
if "$RCLONE" lsd r2: >/dev/null 2>&1; then
    echo "  FAIL  token can list the account's buckets (not limited to $BUCKET?)"; fail=1
else
    echo "  PASS  listing the account's buckets refused (one-bucket token)"
fi
[ "$fail" -eq 0 ] && echo "R2: all checks passed" || { echo "R2: FAILED" >&2; exit 1; }
