#!/bin/sh
# Create one plane's DNS TSIG keys in Vault (docs/02 §5.10; RFC 8945, HMAC-SHA256):
#   secret/lab/dns/<plane>-xfr       zone transfers and NOTIFY, hidden primary <-> secondaries
#   secret/lab/dns/<plane>-executor  the executor's RFC 2136 updates and zone reads
# Planes: mgmt (default) and data.
# Fields: name (the TSIG key name both ends must use), algorithm, secret (base64 of
# 32 random bytes, the HMAC-SHA256 block-size-safe length RFC 8945 §6 recommends at
# least). Keys are generated INSIDE the Vault container and never printed or written
# to disk here. An existing key is never overwritten: rerunning reports "exists".
#
# Needs a Vault admin token in the container first:
#   docker exec -it netops-vault-vault-1 vault login -no-print -method=userpass username=netops
# Usage (from the repo's top folder):  sh services/vault/load-dns-keys.sh [mgmt|data]
# Afterwards revoke the token (handover, Vault operations).
set -eu
V=netops-vault-vault-1
PLANE=${1:-mgmt}
case "$PLANE" in mgmt|data) ;; *) echo "load-dns-keys: plane must be mgmt or data" >&2; exit 1 ;; esac
KEYS="$PLANE-xfr $PLANE-executor"

docker exec "$V" vault token lookup >/dev/null 2>&1 \
    || { echo "load-dns-keys: log in as the admin user first (see the header)" >&2; exit 1; }

for k in $KEYS; do
    path="secret/lab/dns/$k"
    if docker exec "$V" vault kv get -field=secret "$path" >/dev/null 2>&1; then
        echo "  exists   $path"
        continue
    fi
    docker exec "$V" sh -c "vault kv put $path name=$k algorithm=hmac-sha256 secret=\"\$(head -c 32 /dev/urandom | base64)\" >/dev/null"
    echo "  created  $path"
done

echo
echo "Keys (name, algorithm, secret length in base64 characters; the values are not shown):"
for k in $KEYS; do
    path="secret/lab/dns/$k"
    printf '  %-14s %-12s %s\n' "$(docker exec "$V" vault kv get -field=name "$path")" \
        "$(docker exec "$V" vault kv get -field=algorithm "$path")" \
        "$(docker exec "$V" vault kv get -field=secret "$path" | tr -d '\n' | wc -c)"
done
