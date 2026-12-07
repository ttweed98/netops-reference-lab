#!/bin/sh
# Load the lab's secrets into Vault (run on the NUC host, from the repo's top folder):
#     sh services/vault/load-secrets.sh
# First log in as the admin user inside the container:
#     docker exec -it netops-vault-vault-1 vault login -no-print -method=userpass username=netops
#
# - Phase 3 secrets are copied from services/.env (same values, so nothing changes yet).
# - The local account (bootstrap + last resort, design doc §4.8) is generated
#   here on first run only: a random password and its SHA-512 crypt hash.
#   Use --new-local to replace it.
# Values go to Vault on stdin; nothing is printed or written to disk.
set -eu
C=netops-vault-vault-1
ENV=services/.env
LOCAL_USER=breakglass

[ -f "$ENV" ] || { echo "load-secrets: run from the repo's top folder ($ENV not found)" >&2; exit 1; }
docker exec "$C" vault token lookup >/dev/null 2>&1 \
    || { echo "load-secrets: log in as the admin user first (see the header)" >&2; exit 1; }

# Value of KEY in services/.env, without a trailing newline (stdin is stored as-is).
val() { printf '%s' "$(sed -n "s/^$1=//p" "$ENV" | head -1)"; }

# put PATH field=literal ... secretfield   (the last field's value comes from stdin)
put() { docker exec -i "$C" vault kv put -mount=secret "$@" >/dev/null; }

val TACACS_KEY                | put lab/aaa/tacacs key=-
val NTP_KEY                   | put lab/ntp key=-
val TACACS_NETOPS_PASSWORD    | put lab/aaa/accounts/netops        username=netops        password=-
val TACACS_EXECUTOR_PASSWORD  | put lab/aaa/accounts/svc-executor  username=svc-executor  password=-
val TACACS_COLLECTOR_PASSWORD | put lab/aaa/accounts/svc-collector username=svc-collector password=-
val TACACS_BACKUP_PASSWORD    | put lab/aaa/accounts/svc-backup    username=svc-backup    password=-
val TACACS_TELEMETRY_PASSWORD | put lab/aaa/accounts/svc-telemetry username=svc-telemetry password=-
echo "loaded  tacacs key, ntp key, 5 TACACS+ accounts (from $ENV)"

if docker exec "$C" vault kv get -mount=secret lab/aaa/local >/dev/null 2>&1 && [ "${1:-}" != "--new-local" ]; then
    echo "kept    local account $LOCAL_USER (exists; --new-local to replace)"
else
    pw=$(openssl rand -base64 24)
    printf '%s' "$pw" | put lab/aaa/local username="$LOCAL_USER" password=-
    printf '%s' "$pw" | openssl passwd -6 -stdin | tr -d '\n' | put lab/aaa/local-hash sha512=-
    unset pw
    echo "created local account $LOCAL_USER (password + SHA-512 hash)"
fi

for p in lab/aaa/tacacs lab/ntp lab/aaa/accounts/netops lab/aaa/accounts/svc-executor \
         lab/aaa/accounts/svc-collector lab/aaa/accounts/svc-backup lab/aaa/accounts/svc-telemetry \
         lab/aaa/local lab/aaa/local-hash; do
    v=$(docker exec "$C" vault kv metadata get -mount=secret -format=json "$p" | sed -n 's/.*"current_version": \([0-9]*\).*/\1/p' | head -1)
    echo "check   secret/$p  version ${v:-MISSING}"
done
