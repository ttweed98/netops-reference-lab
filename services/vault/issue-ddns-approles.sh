#!/bin/sh
# Issue the two Kea DDNS daemons' AppRole credentials (docs/02 §5.12) and write them
# into services/.env (git-ignored), replacing earlier lines:
#   DDNS_DC_SRV_01_ROLE_ID / _SECRET_ID   AppRole ddns-dc-srv-01, usable only from 10.255.0.10
#   DDNS_DC_SRV_02_ROLE_ID / _SECRET_ID   AppRole ddns-dc-srv-02, usable only from 10.255.0.11
# Run from the repo's top folder, logged in as the admin user:
#     docker exec -it netops-vault-vault-1 vault login -no-print -method=userpass username=netops
#     sh services/vault/issue-ddns-approles.sh
# Prints no secret. Re-running issues new secret IDs; old ones keep working until revoked.
set -eu
C=netops-vault-vault-1
ENV=services/.env

[ -f "$ENV" ] || { echo "issue-ddns-approles: $ENV not found (run from the repo's top folder)" >&2; exit 1; }
docker exec "$C" vault token lookup >/dev/null 2>&1 \
    || { echo "issue-ddns-approles: log in as the admin user first" >&2; exit 1; }

umask 077
tmp=$(mktemp)
grep -v -E '^DDNS_DC_SRV_0[12]_(ROLE|SECRET)_ID=' "$ENV" > "$tmp" || true
for srv in dc-srv-01 dc-srv-02; do
    var=DDNS_$(echo "$srv" | tr 'a-z-' 'A-Z_')
    ROLE_ID=$(docker exec "$C" vault read -field=role_id "auth/approle/role/ddns-$srv/role-id")
    SECRET_ID=$(docker exec "$C" vault write -f -field=secret_id "auth/approle/role/ddns-$srv/secret-id")
    [ -n "$ROLE_ID" ] && [ -n "$SECRET_ID" ] || { rm -f "$tmp"; echo "issue-ddns-approles: Vault returned nothing for $srv" >&2; exit 1; }
    { echo "${var}_ROLE_ID=$ROLE_ID"; echo "${var}_SECRET_ID=$SECRET_ID"; } >> "$tmp"
    echo "issued ${var}_ROLE_ID and ${var}_SECRET_ID"
done
cat "$tmp" > "$ENV"
rm -f "$tmp"
unset ROLE_ID SECRET_ID
chmod 600 "$ENV"
echo "wrote them to $ENV (mode 600)"
