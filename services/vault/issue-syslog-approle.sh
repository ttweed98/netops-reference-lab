#!/bin/sh
# Issue the syslog receivers' AppRole credentials (docs/05-syslog-design.md §3)
# and write them into services/.env (git-ignored), replacing the change-me lines.
# Run from the repo's top folder, logged in as the admin user:
#     docker exec -it netops-vault-vault-1 vault login -no-print -method=userpass username=netops
#     sh services/vault/issue-syslog-approle.sh
# Prints no secret. Re-running issues a new secret ID; the old one keeps working
# until revoked. The AppRole is usable only from 10.255.100.71 and .72.
set -eu
C=netops-vault-vault-1
ENV=services/.env

[ -f "$ENV" ] || { echo "issue-syslog-approle: $ENV not found (run from the repo's top folder)" >&2; exit 1; }
docker exec "$C" vault token lookup >/dev/null 2>&1 \
    || { echo "issue-syslog-approle: log in as the admin user first" >&2; exit 1; }

ROLE_ID=$(docker exec "$C" vault read -field=role_id auth/approle/role/syslog/role-id)
SECRET_ID=$(docker exec "$C" vault write -f -field=secret_id auth/approle/role/syslog/secret-id)
[ -n "$ROLE_ID" ] && [ -n "$SECRET_ID" ] || { echo "issue-syslog-approle: Vault returned nothing" >&2; exit 1; }

umask 077
tmp=$(mktemp)
grep -v -E '^SYSLOG_(ROLE|SECRET)_ID=' "$ENV" > "$tmp" || true
{
    echo "SYSLOG_ROLE_ID=$ROLE_ID"
    echo "SYSLOG_SECRET_ID=$SECRET_ID"
} >> "$tmp"
cat "$tmp" > "$ENV"
rm -f "$tmp"
unset ROLE_ID SECRET_ID
chmod 600 "$ENV"
echo "wrote SYSLOG_ROLE_ID and SYSLOG_SECRET_ID to $ENV (mode 600)"
