#!/bin/sh
# Issue the "nautobot" AppRole credentials into nautobot/.env (git-ignored).
# Run from the repo's top folder, logged in as the Vault admin user:
#     docker exec -it netops-vault-vault-1 vault login -no-print -method=userpass username=netops
#     sh services/vault/issue-nautobot-approle.sh
# Replaces any existing NAUTOBOT_VAULT_ROLE_ID / NAUTOBOT_VAULT_SECRET_ID lines.
# Nothing is printed except the variable names.
set -eu
C=netops-vault-vault-1
ENV=nautobot/.env

[ -f "$ENV" ] || { echo "issue-nautobot-approle: run from the repo's top folder ($ENV not found)" >&2; exit 1; }
docker exec "$C" vault token lookup >/dev/null 2>&1 \
    || { echo "issue-nautobot-approle: log in as the admin user first" >&2; exit 1; }

rid=$(docker exec "$C" vault read -field=role_id auth/approle/role/nautobot/role-id)
sid=$(docker exec "$C" vault write -f -field=secret_id auth/approle/role/nautobot/secret-id)

umask 077
tmp=$(mktemp)
grep -v -E '^NAUTOBOT_VAULT_(ROLE|SECRET)_ID=' "$ENV" > "$tmp" || true
printf 'NAUTOBOT_VAULT_ROLE_ID=%s\nNAUTOBOT_VAULT_SECRET_ID=%s\n' "$rid" "$sid" >> "$tmp"
cat "$tmp" > "$ENV"
rm -f "$tmp"
chmod 600 "$ENV"
unset rid sid
echo "updated $ENV (NAUTOBOT_VAULT_ROLE_ID, NAUTOBOT_VAULT_SECRET_ID)"
