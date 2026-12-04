#!/bin/sh
# Start a syslog receiver (docs/05-syslog-design.md §3):
#   1. Keep (or create once) this receiver's RSA key. It never leaves the
#      container's volume. Renewals keep the key and get a new certificate.
#   2. Make a CSR for <SYSLOG_NAME>.mgmt.netops.internal plus the IP address.
#   3. Log in to Vault with the syslog AppRole (bound to .71/.72), have
#      pki_int/sign/syslog-server sign it (30 days), and revoke the token.
#   4. Write the server chain (leaf + intermediate) and the CA bundle used to
#      check routers (lab root + intermediate).
#   5. Schedule the daily retention cleanup, then run rsyslog in the foreground.
# A certificate is issued at every start; the healthcheck turns unhealthy when
# fewer than 7 days remain, so a restart renews it.
set -eu

for v in SYSLOG_NAME SYSLOG_IP SYSLOG_ROLE_ID SYSLOG_SECRET_ID; do
    eval "val=\${$v:-}"
    if [ -z "$val" ] || [ "$val" = "change-me" ]; then
        echo "entrypoint: $v is not set (services/.env or compose.yaml)" >&2
        exit 1
    fi
done
VAULT=${VAULT_ADDR:-https://10.255.100.51:8200}
ROOT=/etc/syslog-tls/lab-root.pem
KEY=/var/lib/syslog-tls/server.key
CN="${SYSLOG_NAME}.mgmt.netops.internal"
RUN=/run/syslog-tls
[ -s "$ROOT" ] || { echo "entrypoint: lab root CA not mounted at $ROOT" >&2; exit 1; }

umask 077
if [ ! -s "$KEY" ]; then
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$KEY" 2>/dev/null
    echo "entrypoint: new key created (kept across restarts and renewals)"
fi
openssl req -new -key "$KEY" -subj "/CN=${CN}" \
    -addext "subjectAltName=DNS:${CN},IP:${SYSLOG_IP}" -out "$RUN/server.csr"

curlv() { curl -sS --fail --cacert "$ROOT" "$@"; }
TOKEN=$(jq -n --arg r "$SYSLOG_ROLE_ID" --arg s "$SYSLOG_SECRET_ID" '{role_id: $r, secret_id: $s}' \
    | curlv -X POST --data @- "$VAULT/v1/auth/approle/login" | jq -er .auth.client_token)
SIGNED=$(jq -n --rawfile csr "$RUN/server.csr" --arg cn "$CN" --arg ip "$SYSLOG_IP" \
        '{csr: $csr, common_name: $cn, ip_sans: $ip, ttl: "720h"}' \
    | curlv -X POST -H "X-Vault-Token: $TOKEN" --data @- "$VAULT/v1/pki_int/sign/syslog-server")
curlv -X POST -H "X-Vault-Token: $TOKEN" "$VAULT/v1/auth/token/revoke-self" >/dev/null || true
unset TOKEN

echo "$SIGNED" | jq -er .data.certificate > "$RUN/leaf.pem"
echo "$SIGNED" | jq -er .data.issuing_ca > "$RUN/intermediate.pem"
cat "$RUN/leaf.pem" "$RUN/intermediate.pem" > "$RUN/server-chain.pem"
cat "$ROOT" "$RUN/intermediate.pem" > "$RUN/ca-bundle.pem"
rm -f "$RUN/server.csr"
openssl verify -CAfile "$ROOT" -untrusted "$RUN/intermediate.pem" "$RUN/leaf.pem" >/dev/null
echo "entrypoint: certificate for $CN issued, valid until $(openssl x509 -noout -enddate -in "$RUN/leaf.pem" | cut -d= -f2)"

# crond does not pass the container environment on, so the period goes in the line itself.
echo "17 3 * * * SYSLOG_RETENTION_DAYS=${SYSLOG_RETENTION_DAYS:-90} /usr/local/bin/cleanup.sh" > /etc/crontabs/root
crond -b -l 8
rm -f /var/run/rsyslogd.pid   # a container restarted after power loss keeps its old /run
rsyslogd -N1 -f /etc/rsyslog.conf   # config check: stop here with the reason if it fails
exec rsyslogd -n -f /etc/rsyslog.conf
