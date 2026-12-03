#!/bin/sh
# Issue AppRole credentials for the host-run executor and collector and write
# them to vault-clients.env in the repo's top folder (git-ignored, mode 600).
# Run from the repo's top folder, logged in as the admin user (see load-secrets.sh):
#     sh services/vault/issue-host-approles.sh
# Re-running issues new secret IDs; the old ones keep working until revoked.
set -eu
C=netops-vault-vault-1
OUT=vault-clients.env

[ -d services/vault ] || { echo "issue-host-approles: run from the repo's top folder" >&2; exit 1; }
docker exec "$C" vault token lookup >/dev/null 2>&1 \
    || { echo "issue-host-approles: log in as the admin user first" >&2; exit 1; }

umask 077
{
    echo "# AppRole credentials for host-run Nornir tasks. Never commit."
    echo "VAULT_ADDR=https://10.255.100.51:8200"
    echo "VAULT_CACERT=services/vault/tls/ca.pem"
    for r in executor collector; do
        R=$(echo "$r" | tr a-z A-Z)
        echo "${R}_ROLE_ID=$(docker exec "$C" vault read -field=role_id "auth/approle/role/$r/role-id")"
        echo "${R}_SECRET_ID=$(docker exec "$C" vault write -f -field=secret_id "auth/approle/role/$r/secret-id")"
    done
} > "$OUT"
echo "wrote $OUT (executor, collector)"
