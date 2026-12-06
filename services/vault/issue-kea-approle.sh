#!/bin/sh
# Issue the Kea servers. AppRole credentials (docs/02 §5.11)
# and write them into services/.env (git-ignored), replacing the change-me lines.
# Run from the repo's top folder, logged in as the admin user:
#     docker exec -it netops-vault-vault-1 vault login -no-print -method=userpass username=netops
#     sh services/vault/issue-kea-approle.sh
# Prints no secret. Re-running issues a new secret ID; the old one keeps working
# until revoked. The AppRole is usable only from 10.255.0.10 and .11 (dc-srv-01/02).
set -eu
C=netops-vault-vault-1
ENV=services/.env

[ -f "$ENV" ] || { echo "issue-kea-approle: $ENV not found (run from the repo's top folder)" >&2; exit 1; }
docker exec "$C" vault token lookup >/dev/null 2>&1 \
    || { echo "issue-kea-approle: log in as the admin user first" >&2; exit 1; }

ROLE_ID=$(docker exec "$C" vault read -field=role_id auth/approle/role/kea-server/role-id)
SECRET_ID=$(docker exec "$C" vault write -f -field=secret_id auth/approle/role/kea-server/secret-id)
[ -n "$ROLE_ID" ] && [ -n "$SECRET_ID" ] || { echo "issue-kea-approle: Vault returned nothing" >&2; exit 1; }

umask 077
tmp=$(mktemp)
grep -v -E '^KEA_(ROLE|SECRET)_ID=' "$ENV" > "$tmp" || true
{
    echo "KEA_ROLE_ID=$ROLE_ID"
    echo "KEA_SECRET_ID=$SECRET_ID"
} >> "$tmp"
cat "$tmp" > "$ENV"
rm -f "$tmp"
unset ROLE_ID SECRET_ID
chmod 600 "$ENV"
echo "wrote KEA_ROLE_ID and KEA_SECRET_ID to $ENV (mode 600)"
