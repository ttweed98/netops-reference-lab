#!/bin/sh
# Start the Kea DDNS daemon (D2) beside one Kea server (docs/02 §5.12):
#   1. Read the rendered intent (python -m executor kea render): this server's D2
#      configuration. Refuse to start without it, or if the node doesn't hold its
#      data-plane address yet (D2 reaches the hidden primary over the data plane).
#   2. Log in to Vault with this server's own AppRole (ddns-<server>, bound to the node's
#      management address), read its TSIG key secret/lab/dns/data-ddns-<server>, check the
#      key's name and algorithm are the ones the configuration names, write the secret to
#      tmpfs (the configuration holds only the file's path), and revoke the token.
#   3. Check the configuration with kea-dhcp-ddns -t, then run it in the foreground.
#      It listens on 127.0.0.1 only: name-change requests from its own kea-dhcp4, which
#      carry no signature, never cross a network.
set -eu

for v in D2_NAME D2_ROLE_ID D2_SECRET_ID; do
    eval "val=\${$v:-}"
    if [ -z "$val" ] || [ "$val" = "change-me" ]; then
        echo "d2-entrypoint: $v is not set (services/.env or compose.yaml)" >&2
        exit 1
    fi
done
VAULT=${VAULT_ADDR:-https://10.255.100.51:8200}
ROOT=/etc/kea-tls/lab-root.pem
R=/etc/kea/rendered
SRC="$R/kea-dhcp-ddns-$D2_NAME.json"
CONF=/etc/kea/kea-dhcp-ddns.conf
[ -s "$ROOT" ] || { echo "d2-entrypoint: lab root CA not mounted at $ROOT" >&2; exit 1; }
[ -s "$SRC" ] || { echo "d2-entrypoint: no $SRC: run python -m executor kea render" >&2; exit 1; }
DATA_IP=$(awk -v n="$D2_NAME" '$2 == n {print $3}' "$R/servers.txt")
[ -n "$DATA_IP" ] && ip -4 addr show | grep -q "inet $DATA_IP/" \
    || { echo "d2-entrypoint: this node has no data-plane address ${DATA_IP:-?} yet: run python -m orchestrator hosts first" >&2; exit 1; }
KEYNAME=$(jq -er '.DhcpDdns["tsig-keys"][0].name' "$SRC")
SECRET_FILE=$(jq -er '.DhcpDdns["tsig-keys"][0]["secret-file"]' "$SRC")
[ "$KEYNAME" = "data-ddns-$D2_NAME" ] || { echo "d2-entrypoint: $SRC names key $KEYNAME, not data-ddns-$D2_NAME" >&2; exit 1; }

# --- the TSIG key from Vault (tmpfs only; never on a volume, never printed)
mkdir -p "$(dirname "$SECRET_FILE")"
chmod 700 "$(dirname "$SECRET_FILE")"
umask 077
curlv() { curl -sS --fail --cacert "$ROOT" "$@"; }
TOKEN=$(jq -n --arg r "$D2_ROLE_ID" --arg s "$D2_SECRET_ID" '{role_id: $r, secret_id: $s}' \
    | curlv -X POST --data @- "$VAULT/v1/auth/approle/login" | jq -er .auth.client_token)
KEY=$(curlv -H "X-Vault-Token: $TOKEN" "$VAULT/v1/secret/data/lab/dns/$KEYNAME")
curlv -X POST -H "X-Vault-Token: $TOKEN" "$VAULT/v1/auth/token/revoke-self" >/dev/null || true
unset TOKEN
[ "$(echo "$KEY" | jq -er .data.data.name)" = "$KEYNAME" ] \
    || { echo "d2-entrypoint: Vault's key at lab/dns/$KEYNAME is named differently" >&2; exit 1; }
[ "$(echo "$KEY" | jq -er .data.data.algorithm)" = "hmac-sha256" ] \
    || { echo "d2-entrypoint: lab/dns/$KEYNAME is not hmac-sha256" >&2; exit 1; }
echo "$KEY" | jq -er .data.data.secret | tr -d '\n' > "$SECRET_FILE"
unset KEY
chmod 600 "$SECRET_FILE"
echo "d2-entrypoint: TSIG key $KEYNAME loaded"

# --- configuration (rendered from Nautobot)
cp "$SRC" "$CONF"
chmod 640 "$CONF"
rm -f /run/kea/*.pid   # a container restarted after power loss keeps its old /run
kea-dhcp-ddns -t "$CONF" >/dev/null 2>&1 || { kea-dhcp-ddns -t "$CONF" >&2; exit 1; }   # stop here with the reason
echo "d2-entrypoint: D2 for $D2_NAME on 127.0.0.1:$(jq -r .DhcpDdns.port "$CONF"), updates to" \
     "$(jq -r '.DhcpDdns["forward-ddns"]["ddns-domains"][0]["dns-servers"][0]["ip-address"]' "$CONF")" \
     "for $(jq -r '[.DhcpDdns["forward-ddns"]["ddns-domains"][].name, .DhcpDdns["reverse-ddns"]["ddns-domains"][].name] | join(" ")' "$CONF")"
exec kea-dhcp-ddns -c "$CONF"
