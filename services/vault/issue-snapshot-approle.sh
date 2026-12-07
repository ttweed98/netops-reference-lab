#!/bin/sh
# Issue the lab-state backup's AppRole credentials (docs/06 §6, step h2) and write them to
# vault-snapshot.env in the repo's top folder (git-ignored by *.env, mode 600). Read by
# ops/lab-state-backup (step h4). Run from the repo's top folder, logged in as the admin user:
#     docker exec -it netops-vault-vault-1 vault login -no-print -method=userpass username=netops
#     sh services/vault/issue-snapshot-approle.sh
# Prints no secret. Re-running issues a new secret ID; the old one keeps working until
# revoked. The AppRole is usable only from the lab host (10.255.255.254).
set -eu
C=netops-vault-vault-1
OUT=vault-snapshot.env

[ -d services/vault ] || { echo "issue-snapshot-approle: run from the repo's top folder" >&2; exit 1; }
docker exec "$C" vault token lookup >/dev/null 2>&1 \
    || { echo "issue-snapshot-approle: log in as the admin user first" >&2; exit 1; }

ROLE_ID=$(docker exec "$C" vault read -field=role_id auth/approle/role/snapshot/role-id)
SECRET_ID=$(docker exec "$C" vault write -f -field=secret_id auth/approle/role/snapshot/secret-id)
[ -n "$ROLE_ID" ] && [ -n "$SECRET_ID" ] || { echo "issue-snapshot-approle: Vault returned nothing" >&2; exit 1; }

umask 077
{
    echo "# AppRole credentials for the lab-state backup (docs/06 §6). Never commit."
    echo "VAULT_ADDR=https://10.255.100.51:8200"
    echo "VAULT_CACERT=services/vault/tls/ca.pem"
    echo "SNAPSHOT_ROLE_ID=$ROLE_ID"
    echo "SNAPSHOT_SECRET_ID=$SECRET_ID"
} > "$OUT"
unset ROLE_ID SECRET_ID
chmod 600 "$OUT"
echo "wrote $OUT (snapshot; mode 600)"
