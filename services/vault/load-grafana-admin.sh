#!/bin/sh
# Grafana's admin password (docs/07 §3, §13 D3; step d). Vault is the source:
#   1. If secret/lab/observability/grafana-admin does not exist, make a random password and
#      store it there (generated here, sent to Vault on stdin, never printed or written to disk
#      on its way in). If it exists, it is KEPT: Grafana reads the password only when it
#      creates its database (first start), so a new one would no longer match Grafana.
#   2. Render it from Vault into observability/secrets/grafana-admin, which Compose hands to
#      Grafana as a secret file (GF_SECURITY_ADMIN_PASSWORD__FILE): never in an environment
#      variable, never in `docker inspect`.
# Run from the repo's top folder, logged in as the admin user:
#     docker exec -it netops-vault-vault-1 vault login -no-print -method=userpass username=netops
#     sh services/vault/load-grafana-admin.sh
# To sign in to Grafana (user admin), read the password from Vault yourself:
#     docker exec -it netops-vault-vault-1 vault kv get -mount=secret -field=password lab/observability/grafana-admin
# (or keep it in your password manager). Changing it later: docs/07 §13.
#
# File modes: the folder observability/secrets is 700 (only you can open it on the NUC); the
# file is 644 because Grafana runs as its own user (uid 472) and Compose bind-mounts the file
# itself, so the container can read it while no other user on the NUC can reach it.
set -eu
C=netops-vault-vault-1
P=lab/observability/grafana-admin
DIR=observability/secrets
OUT=$DIR/grafana-admin

[ -d observability ] || { echo "load-grafana-admin: run from the repo's top folder" >&2; exit 1; }
docker exec "$C" vault token lookup >/dev/null 2>&1 \
    || { echo "load-grafana-admin: log in as the admin user first (see the header)" >&2; exit 1; }

if docker exec "$C" vault kv get -mount=secret "$P" >/dev/null 2>&1; then
    echo "kept    secret/$P (exists; Grafana keeps the password it started with)"
else
    openssl rand -hex 24 | tr -d '\n' | docker exec -i "$C" vault kv put -mount=secret "$P" username=admin password=- >/dev/null
    echo "created secret/$P (48 hex characters, not shown)"
fi

umask 077
mkdir -p "$DIR"
chmod 700 "$DIR"
tmp=$(mktemp "$DIR/.grafana-admin.XXXXXX")
docker exec "$C" vault kv get -mount=secret -field=password "$P" | tr -d '\n' > "$tmp"
[ -s "$tmp" ] || { rm -f "$tmp"; echo "load-grafana-admin: Vault returned nothing" >&2; exit 1; }
chmod 644 "$tmp"
mv "$tmp" "$OUT"
v=$(docker exec "$C" vault kv metadata get -mount=secret -format=json "$P" | sed -n 's/.*"current_version": \([0-9]*\).*/\1/p' | head -1)
echo "wrote   $OUT from secret/$P version ${v:-?} ($(wc -c < "$OUT") characters, not shown; folder 700, file 644)"
