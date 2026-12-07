#!/bin/sh
# Put the Cloudflare R2 upload token into Vault (docs/06 §6, step h3):
#   secret/lab/backup/r2   access_key_id, secret_access_key, endpoint, bucket, expires
# The token is "netops-lab-state-upload": Object Read & Write on bucket netops-lab-state only,
# active until 2027-12-07 (on the dated list). Only policy snapshot reads it.
#
# The three values are pasted from the password manager at hidden prompts: never echoed,
# never in shell history, never on disk; they go to Vault on stdin. Prints field lengths only.
# Needs a Vault admin token in the container first:
#   docker exec -it netops-vault-vault-1 vault login -no-print -method=userpass username=netops
# Usage (from the repo's top folder):  sh services/vault/load-r2-key.sh
#                                      sh services/vault/load-r2-key.sh --replace   (new token)
set -eu
C=netops-vault-vault-1
P=lab/backup/r2
BUCKET=netops-lab-state
EXPIRES=2027-12-07

[ -d services/vault ] || { echo "load-r2-key: run from the repo's top folder" >&2; exit 1; }
docker exec "$C" vault token lookup >/dev/null 2>&1 \
    || { echo "load-r2-key: log in as the admin user first (see the header)" >&2; exit 1; }
if docker exec "$C" vault kv metadata get -mount=secret "$P" >/dev/null 2>&1 && [ "${1:-}" != "--replace" ]; then
    echo "load-r2-key: secret/$P exists; use --replace to write a new version" >&2; exit 1
fi

trap 'stty echo 2>/dev/null || true' EXIT INT TERM
ask() {
    printf '%s: ' "$1" >&2
    stty -echo
    IFS= read -r v
    stty echo
    printf '\n' >&2
    printf '%s' "$v" | tr -d '[:space:]'
}
AK=$(ask "Access Key ID (hidden)")
SK=$(ask "Secret Access Key (hidden)")
EP=$(ask "S3 endpoint, https://<account-id>.r2.cloudflarestorage.com (hidden)")

bad=0
hexlen() { printf '%s' "$1" | grep -Eq "^[0-9a-f]{$2}\$"; }
hexlen "$AK" 32 || { echo "  access key ID: not 32 hex characters (length ${#AK})" >&2; bad=1; }
hexlen "$SK" 64 || { echo "  secret access key: not 64 hex characters (length ${#SK})" >&2; bad=1; }
EP=${EP%/}
printf '%s' "$EP" | grep -Eq '^https://[0-9a-f]{32}\.r2\.cloudflarestorage\.com$' \
    || { echo "  endpoint: not https://<32 hex>.r2.cloudflarestorage.com (bucket name or jurisdiction in it?)" >&2; bad=1; }
if [ "$bad" -ne 0 ]; then unset AK SK EP; echo "load-r2-key: nothing written" >&2; exit 1; fi

printf '{"access_key_id":"%s","secret_access_key":"%s","endpoint":"%s","bucket":"%s","expires":"%s"}' \
    "$AK" "$SK" "$EP" "$BUCKET" "$EXPIRES" \
    | docker exec -i "$C" vault kv put -mount=secret "$P" - >/dev/null
unset AK SK EP
echo "wrote secret/$P"

echo "--- read-back (lengths only)"
fail=0
for f in access_key_id:32 secret_access_key:64 endpoint:65; do
    n=$(docker exec "$C" vault kv get -mount=secret -field="${f%%:*}" "$P" | tr -d '\n' | wc -c)
    if [ "$n" -eq "${f##*:}" ]; then echo "  ok    ${f%%:*}: $n characters"; else echo "  FAIL  ${f%%:*}: $n characters, want ${f##*:}"; fail=1; fi
done
for f in bucket:$BUCKET expires:$EXPIRES; do
    v=$(docker exec "$C" vault kv get -mount=secret -field="${f%%:*}" "$P")
    if [ "$v" = "${f#*:}" ]; then echo "  ok    ${f%%:*}: $v"; else echo "  FAIL  ${f%%:*}: $v"; fail=1; fi
done
[ "$fail" -eq 0 ] && echo "--- read-back passed" || { echo "--- read-back FAILED" >&2; exit 1; }
