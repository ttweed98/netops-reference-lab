#!/bin/sh
# Issue the RADIUS servers' AppRole credentials (docs/02 §5.16)
# and write them into services/.env (git-ignored), replacing the change-me lines.
# Run from the repo's top folder, logged in as the admin user:
#     docker exec -it netops-vault-vault-1 vault login -no-print -method=userpass username=netops
#     sh services/vault/issue-radius-approle.sh
# Prints no secret. Re-running issues a new secret ID; the old one keeps working
# until revoked. The AppRole is usable only from 10.255.100.81 and .82.
set -eu
C=netops-vault-vault-1
ENV=services/.env

[ -f "$ENV" ] || { echo "issue-radius-approle: $ENV not found (run from the repo's top folder)" >&2; exit 1; }
docker exec "$C" vault token lookup >/dev/null 2>&1 \
    || { echo "issue-radius-approle: log in as the admin user first" >&2; exit 1; }

ROLE_ID=$(docker exec "$C" vault read -field=role_id auth/approle/role/radius/role-id)
SECRET_ID=$(docker exec "$C" vault write -f -field=secret_id auth/approle/role/radius/secret-id)
[ -n "$ROLE_ID" ] && [ -n "$SECRET_ID" ] || { echo "issue-radius-approle: Vault returned nothing" >&2; exit 1; }

umask 077
tmp=$(mktemp)
grep -v -E '^RADIUS_(ROLE|SECRET)_ID=' "$ENV" > "$tmp" || true
{
    echo "RADIUS_ROLE_ID=$ROLE_ID"
    echo "RADIUS_SECRET_ID=$SECRET_ID"
} >> "$tmp"
cat "$tmp" > "$ENV"
rm -f "$tmp"
unset ROLE_ID SECRET_ID
chmod 600 "$ENV"
echo "wrote RADIUS_ROLE_ID and RADIUS_SECRET_ID to $ENV (mode 600)"
