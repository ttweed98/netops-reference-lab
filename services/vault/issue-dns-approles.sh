#!/bin/sh
# Issue one plane's DNS AppRole credentials (docs/02 §5.10) and write them into
# services/.env (git-ignored), replacing that plane's earlier lines:
#   mgmt (default)  DNS_PRI_*  dns-mgmt-primary (.100.60)   DNS_SEC_*  dns-mgmt-secondary (.100.61/.62)
#   data            DNS_DATA_PRI_* dns-data-primary (.0.12) DNS_DATA_SEC_* dns-data-secondary (.0.10/.0.11)
# Run from the repo's top folder, logged in as the admin user:
#     docker exec -it netops-vault-vault-1 vault login -no-print -method=userpass username=netops
#     sh services/vault/issue-dns-approles.sh [mgmt|data]
# Prints no secret. Re-running issues new secret IDs; the old ones keep working until revoked.
set -eu
C=netops-vault-vault-1
ENV=services/.env
PLANE=${1:-mgmt}
case "$PLANE" in
    mgmt) TAG=DNS ;;
    data) TAG=DNS_DATA ;;
    *) echo "issue-dns-approles: plane must be mgmt or data" >&2; exit 1 ;;
esac

[ -f "$ENV" ] || { echo "issue-dns-approles: $ENV not found (run from the repo's top folder)" >&2; exit 1; }
docker exec "$C" vault token lookup >/dev/null 2>&1 \
    || { echo "issue-dns-approles: log in as the admin user first" >&2; exit 1; }

umask 077
tmp=$(mktemp)
grep -v -E "^${TAG}_(PRI|SEC)_(ROLE|SECRET)_ID=" "$ENV" > "$tmp" || true
for pair in "PRI:dns-$PLANE-primary" "SEC:dns-$PLANE-secondary"; do
    tag=${pair%%:*}; role=${pair#*:}
    rid=$(docker exec "$C" vault read -field=role_id "auth/approle/role/$role/role-id")
    sid=$(docker exec "$C" vault write -f -field=secret_id "auth/approle/role/$role/secret-id")
    [ -n "$rid" ] && [ -n "$sid" ] || { rm -f "$tmp"; echo "issue-dns-approles: Vault returned nothing for $role" >&2; exit 1; }
    printf '%s_%s_ROLE_ID=%s\n%s_%s_SECRET_ID=%s\n' "$TAG" "$tag" "$rid" "$TAG" "$tag" "$sid" >> "$tmp"
done
unset rid sid
cat "$tmp" > "$ENV"
rm -f "$tmp"
chmod 600 "$ENV"
echo "wrote ${TAG}_PRI_ROLE_ID, ${TAG}_PRI_SECRET_ID, ${TAG}_SEC_ROLE_ID and ${TAG}_SEC_SECRET_ID to $ENV (mode 600)"
