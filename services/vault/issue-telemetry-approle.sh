#!/bin/sh
# Issue gnmic's AppRole credentials (docs/07 M2, step d) and write them into observability/.env
# (git-ignored by *.env, mode 600), replacing any earlier TELEMETRY_ lines and keeping the rest.
# Run from the repo's top folder, logged in as the admin user:
#     docker exec -it netops-vault-vault-1 vault login -no-print -method=userpass username=netops
#     sh services/vault/issue-telemetry-approle.sh
# Prints no secret. Re-running issues a new secret ID; the old one keeps working until revoked.
# The AppRole is usable only from 10.255.100.41 (gnmic) and reads only svc-telemetry's login.
# gnmic reads the new values at its next start: docker compose up -d gnmic (in observability/).
set -eu
C=netops-vault-vault-1
ENV=observability/.env

[ -d observability ] || { echo "issue-telemetry-approle: run from the repo's top folder" >&2; exit 1; }
docker exec "$C" vault token lookup >/dev/null 2>&1 \
    || { echo "issue-telemetry-approle: log in as the admin user first" >&2; exit 1; }

ROLE_ID=$(docker exec "$C" vault read -field=role_id auth/approle/role/telemetry/role-id)
SECRET_ID=$(docker exec "$C" vault write -f -field=secret_id auth/approle/role/telemetry/secret-id)
[ -n "$ROLE_ID" ] && [ -n "$SECRET_ID" ] || { echo "issue-telemetry-approle: Vault returned nothing" >&2; exit 1; }

umask 077
tmp=$(mktemp)
if [ -f "$ENV" ]; then
    grep -v -E '^TELEMETRY_(ROLE|SECRET)_ID=' "$ENV" > "$tmp" || true
else
    echo "# observability stack (docs/07 step d). Git-ignored: never commit." > "$tmp"
fi
{
    echo "TELEMETRY_ROLE_ID=$ROLE_ID"
    echo "TELEMETRY_SECRET_ID=$SECRET_ID"
} >> "$tmp"
cat "$tmp" > "$ENV"
rm -f "$tmp"
unset ROLE_ID SECRET_ID
chmod 600 "$ENV"
echo "wrote TELEMETRY_ROLE_ID and TELEMETRY_SECRET_ID to $ENV (mode 600)"
