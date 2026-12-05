#!/bin/sh
# Issue the management DNS servers' AppRole credentials (docs/02 §5.10) and write
# them into services/.env (git-ignored), replacing any earlier lines:
#   DNS_PRI_*  dns-mgmt-primary    (ns-mgmt-pri, usable only from 10.255.100.60)
#   DNS_SEC_*  dns-mgmt-secondary  (ns-mgmt-01/02, only from .61 and .62)
# Run from the repo's top folder, logged in as the admin user:
#     docker exec -it netops-vault-vault-1 vault login -no-print -method=userpass username=netops
#     sh services/vault/issue-dns-approles.sh
# Prints no secret. Re-running issues new secret IDs; the old ones keep working until revoked.
set -eu
C=netops-vault-vault-1
ENV=services/.env

[ -f "$ENV" ] || { echo "issue-dns-approles: $ENV not found (run from the repo's top folder)" >&2; exit 1; }
docker exec "$C" vault token lookup >/dev/null 2>&1 \
    || { echo "issue-dns-approles: log in as the admin user first" >&2; exit 1; }

umask 077
tmp=$(mktemp)
grep -v -E '^DNS_(PRI|SEC)_(ROLE|SECRET)_ID=' "$ENV" > "$tmp" || true
for pair in PRI:dns-mgmt-primary SEC:dns-mgmt-secondary; do
    tag=${pair%%:*}; role=${pair#*:}
    rid=$(docker exec "$C" vault read -field=role_id "auth/approle/role/$role/role-id")
    sid=$(docker exec "$C" vault write -f -field=secret_id "auth/approle/role/$role/secret-id")
    [ -n "$rid" ] && [ -n "$sid" ] || { rm -f "$tmp"; echo "issue-dns-approles: Vault returned nothing for $role" >&2; exit 1; }
    printf 'DNS_%s_ROLE_ID=%s\nDNS_%s_SECRET_ID=%s\n' "$tag" "$rid" "$tag" "$sid" >> "$tmp"
done
unset rid sid
cat "$tmp" > "$ENV"
rm -f "$tmp"
chmod 600 "$ENV"
echo "wrote DNS_PRI_ROLE_ID, DNS_PRI_SECRET_ID, DNS_SEC_ROLE_ID and DNS_SEC_SECRET_ID to $ENV (mode 600)"
