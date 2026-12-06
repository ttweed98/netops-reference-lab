#!/bin/sh
# Healthy when this server's API answers status-get over mutual TLS (the server's own
# certificate is also a pki_kea client certificate) and its certificate has 7 days or
# more left; a restart renews it (docs/02 §5.11).
set -eu
T=/run/kea/tls
MGMT_IP=$(awk -v n="$KEA_NAME" '$2 == n {print $4}' /etc/kea/rendered/servers.txt)
openssl x509 -checkend 604800 -noout -in "$T/kea.crt" >/dev/null || exit 1
curl -sS --fail --max-time 5 --cacert "$T/kea-ca.pem" --cert "$T/kea.crt" --key /var/lib/kea-tls/kea.key \
    -H 'Content-Type: application/json' -d '{"command": "status-get"}' "https://$MGMT_IP:8004/" \
    | jq -e '.[0].result == 0' >/dev/null
