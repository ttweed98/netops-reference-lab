#!/bin/sh
# Start one Kea DHCPv4 server of the HA pair (docs/02 §5.11):
#   1. Read the rendered intent (python -m executor kea render): servers.txt names this
#      server's role, data-plane address and management address. Refuse to start if
#      KEA_NAME is not in it, if no rendered configuration exists for it, or if the node
#      doesn't hold its data-plane address yet (run `orchestrator hosts` first: Kea binds
#      only to addresses present at start).
#   2. Keep (or create once) this server's RSA key on the volume. Make a CSR for
#      <KEA_NAME>.mgmt.netops.internal with both addresses as IP SANs.
#   3. Log in to Vault with the kea-server AppRole (bound to the two nodes' management
#      addresses), have pki_kea/sign/kea-server sign it (30 days, server and client auth:
#      each server is the other's HA client), and revoke the token. The Kea CA is the
#      trust anchor of both listeners: only certificates from pki_kea are accepted.
#   4. Copy the rendered configuration to /etc/kea (config-write stays in that folder),
#      check it with kea-dhcp4 -T (with the hook libraries loaded,
#      so a missing hook or a bad HA block stops here), and run kea-dhcp4 in the foreground.
set -eu

for v in KEA_NAME KEA_ROLE_ID KEA_SECRET_ID; do
    eval "val=\${$v:-}"
    if [ -z "$val" ] || [ "$val" = "change-me" ]; then
        echo "entrypoint: $v is not set (services/.env or compose.yaml)" >&2
        exit 1
    fi
done
VAULT=${VAULT_ADDR:-https://10.255.100.51:8200}
ROOT=/etc/kea-tls/lab-root.pem          # Vault's own TLS chain (lab root), to reach Vault
R=/etc/kea/rendered
RUN=/run/kea/tls
KEY=/var/lib/kea-tls/kea.key
CONF=/etc/kea/kea-dhcp4.conf
[ -s "$ROOT" ] || { echo "entrypoint: lab root CA not mounted at $ROOT" >&2; exit 1; }
[ -s "$R/servers.txt" ] && [ -s "$R/kea-dhcp4-$KEA_NAME.json" ] \
    || { echo "entrypoint: no rendered configuration for $KEA_NAME: run python -m executor kea render" >&2; exit 1; }
set -- $(awk -v n="$KEA_NAME" '$2 == n {print $1, $3, $4}' "$R/servers.txt")
[ $# -eq 3 ] || { echo "entrypoint: $KEA_NAME is not in $R/servers.txt" >&2; exit 1; }
ROLE=$1 DATA_IP=$2 MGMT_IP=$3
ip -4 addr show | grep -q "inet $DATA_IP/" \
    || { echo "entrypoint: this node has no $DATA_IP yet: run python -m orchestrator hosts first" >&2; exit 1; }
CN="$KEA_NAME.mgmt.netops.internal"

# --- certificate from pki_kea (the key stays on the volume; renewals keep it)
mkdir -p "$RUN"
chmod 700 "$RUN"
umask 077
if [ ! -s "$KEY" ]; then
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$KEY" 2>/dev/null
    echo "entrypoint: new key created (kept across restarts and renewals)"
fi
openssl req -new -key "$KEY" -subj "/CN=$CN" \
    -addext "subjectAltName=DNS:$CN,IP:$DATA_IP,IP:$MGMT_IP" -out "$RUN/kea.csr"
curlv() { curl -sS --fail --cacert "$ROOT" "$@"; }
TOKEN=$(jq -n --arg r "$KEA_ROLE_ID" --arg s "$KEA_SECRET_ID" '{role_id: $r, secret_id: $s}' \
    | curlv -X POST --data @- "$VAULT/v1/auth/approle/login" | jq -er .auth.client_token)
SIGNED=$(jq -n --rawfile csr "$RUN/kea.csr" --arg cn "$CN" --arg ip "$DATA_IP,$MGMT_IP" \
        '{csr: $csr, common_name: $cn, ip_sans: $ip, ttl: "720h"}' \
    | curlv -X POST -H "X-Vault-Token: $TOKEN" --data @- "$VAULT/v1/pki_kea/sign/kea-server")
curlv -X POST -H "X-Vault-Token: $TOKEN" "$VAULT/v1/auth/token/revoke-self" >/dev/null || true
unset TOKEN
echo "$SIGNED" | jq -er .data.certificate > "$RUN/kea.crt"
echo "$SIGNED" | jq -er .data.issuing_ca > "$RUN/kea-ca.pem"
rm -f "$RUN/kea.csr"
openssl verify -CAfile "$RUN/kea-ca.pem" "$RUN/kea.crt" >/dev/null
echo "entrypoint: certificate for $CN ($DATA_IP, $MGMT_IP) from pki_kea, valid until $(openssl x509 -noout -enddate -in "$RUN/kea.crt" | cut -d= -f2)"

# --- configuration (rendered from Nautobot; Kea writes it back only into /etc/kea)
cp "$R/kea-dhcp4-$KEA_NAME.json" "$CONF"
chmod 640 "$CONF"
rm -f /run/kea/*.pid   # a container restarted after power loss keeps its old /run
kea-dhcp4 -T "$CONF" >/dev/null 2>&1 || { kea-dhcp4 -T "$CONF" >&2; exit 1; }   # stop here with the reason
echo "entrypoint: $KEA_NAME ($ROLE, DHCP on $DATA_IP, API https://$MGMT_IP:8004/, HA https://$DATA_IP:8005/)"
exec kea-dhcp4 -c "$CONF"
