#!/bin/sh
# Start a RADIUS server (docs/02 §5.16, R2-R4):
#   1. Keep (or create once) this server's RSA key. It never leaves the container's volume.
#      Renewals keep the key and get a new certificate.
#   2. Make a CSR for <RADIUS_NAME>.mgmt.netops.internal plus the IP address.
#   3. Log in to Vault with the radius AppRole (bound to .81/.82), have
#      pki_int/sign/radius-server sign it (30 days), and revoke the token.
#   4. Write, in /run/radius-tls (memory only):
#        server-chain.pem    this server's certificate + the intermediate (RADIUS/TLS and EAP)
#        lab-ca-bundle.pem   lab root + intermediate: the routers' certificates chain to it
#        dot1x-ca.pem        the 802.1X CA (pki_8021x), read from Vault's public CA endpoint over
#                            TLS checked against the lab root: the only CA EAP-TLS trusts
#        local-client.conf   the 127.0.0.1 test client with a secret made now, kept in
#                            local-secret (mode 600) for check_radius.sh's eapol_test, which runs
#                            inside this container: the secret never leaves it
#   5. Check the configuration (radiusd -C), then run radiusd in the foreground.
# A certificate is issued at every start; the healthcheck turns unhealthy when fewer than 7
# days remain, so a restart renews it.
set -eu

for v in RADIUS_NAME RADIUS_IP RADIUS_ROLE_ID RADIUS_SECRET_ID; do
    eval "val=\${$v:-}"
    if [ -z "$val" ] || [ "$val" = "change-me" ]; then
        echo "entrypoint: $v is not set (services/.env or compose.yaml)" >&2
        exit 1
    fi
done
VAULT=${VAULT_ADDR:-https://10.255.100.51:8200}
ROOT=/etc/radius-tls/lab-root.pem
KEY=/var/lib/radius-tls/server.key
CN="${RADIUS_NAME}.mgmt.netops.internal"
RUN=/run/radius-tls
[ -s "$ROOT" ] || { echo "entrypoint: lab root CA not mounted at $ROOT" >&2; exit 1; }
for f in clients.conf hosts.conf; do
    [ -s "/etc/raddb/rendered/$f" ] || {
        echo "entrypoint: /etc/raddb/rendered/$f missing: run 'uv run python -m executor radius render' first" >&2
        exit 1
    }
done

umask 077
if [ ! -s "$KEY" ]; then
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$KEY" 2>/dev/null
    echo "entrypoint: new key created (kept across restarts and renewals)"
fi
cp "$KEY" "$RUN/server.key"
openssl req -new -key "$KEY" -subj "/CN=${CN}" \
    -addext "subjectAltName=DNS:${CN},IP:${RADIUS_IP}" -out "$RUN/server.csr"

curlv() { curl -sS --fail --cacert "$ROOT" "$@"; }
TOKEN=$(jq -n --arg r "$RADIUS_ROLE_ID" --arg s "$RADIUS_SECRET_ID" '{role_id: $r, secret_id: $s}' \
    | curlv -X POST --data @- "$VAULT/v1/auth/approle/login" | jq -er .auth.client_token)
SIGNED=$(jq -n --rawfile csr "$RUN/server.csr" --arg cn "$CN" --arg ip "$RADIUS_IP" \
        '{csr: $csr, common_name: $cn, ip_sans: $ip, ttl: "720h"}' \
    | curlv -X POST -H "X-Vault-Token: $TOKEN" --data @- "$VAULT/v1/pki_int/sign/radius-server")
curlv -X POST -H "X-Vault-Token: $TOKEN" "$VAULT/v1/auth/token/revoke-self" >/dev/null || true
unset TOKEN

echo "$SIGNED" | jq -er .data.certificate > "$RUN/leaf.pem"
echo "$SIGNED" | jq -er .data.issuing_ca > "$RUN/intermediate.pem"
cat "$RUN/leaf.pem" "$RUN/intermediate.pem" > "$RUN/server-chain.pem"
cat "$ROOT" "$RUN/intermediate.pem" > "$RUN/lab-ca-bundle.pem"
rm -f "$RUN/server.csr"
openssl verify -CAfile "$ROOT" -untrusted "$RUN/intermediate.pem" "$RUN/leaf.pem" >/dev/null
echo "entrypoint: certificate for $CN issued, valid until $(openssl x509 -noout -enddate -in "$RUN/leaf.pem" | cut -d= -f2)"

curlv "$VAULT/v1/pki_8021x/ca/pem" > "$RUN/dot1x-ca.pem"
grep -q "BEGIN CERTIFICATE" "$RUN/dot1x-ca.pem" || { echo "entrypoint: no 802.1X CA from Vault" >&2; exit 1; }
if cmp -s "$RUN/dot1x-ca.pem" "$ROOT"; then
    echo "entrypoint: the 802.1X CA is the lab root: refusing (docs/02 5.16 R4)" >&2
    exit 1
fi
echo "entrypoint: EAP-TLS trusts only $(openssl x509 -noout -subject -in "$RUN/dot1x-ca.pem")"
mkdir -p "$RUN/no-other-cas"

SECRET=$(openssl rand -hex 24)
printf '%s\n' "$SECRET" > "$RUN/local-secret"
printf 'clients local {\n\tclient localhost {\n\t\tipaddr = 127.0.0.1\n\t\tproto = udp\n\t\tsecret = %s\n\t\tshortname = localhost\n\t\trequire_message_authenticator = yes\n\t}\n}\n' \
    "$SECRET" > "$RUN/local-client.conf"
unset SECRET

rm -f /run/radiusd/radiusd.pid   # a container restarted after power loss keeps its old /run
radiusd -C -d /etc/raddb          # config check: stop here with the reason if it fails
exec radiusd -f -l stdout -d /etc/raddb
