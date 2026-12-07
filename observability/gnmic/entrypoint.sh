#!/bin/sh
# Start gnmic (docs/07 M2, step d):
#   1. Log in to Vault with AppRole telemetry (bound to 10.255.100.41, 15-minute tokens).
#   2. Read gnmic's own gNMI login, secret/lab/aaa/accounts/svc-telemetry, and nothing else
#      (policy telemetry allows nothing else); revoke the token.
#   3. Hand the login to gnmic in its environment only (GNMIC_USERNAME, GNMIC_PASSWORD): never
#      on the command line, never in a file, never printed. gnmic's debug mode is never used
#      (it prints the password, docs/07 §10 finding 5).
#   4. Run gnmic in the foreground: subscribe to every target in /etc/gnmic/targets.yaml.
# What svc-telemetry may do on a router is decided there, per call, by TACACS+ (profile
# telemetry: OpenConfig.Get only). After any change to the TACACS+ profiles, restart this
# container (Arista advisory 0170: end subscriptions after an AAA policy change).
set -eu

for v in TELEMETRY_ROLE_ID TELEMETRY_SECRET_ID; do
    eval "val=\${$v:-}"
    if [ -z "$val" ] || [ "$val" = "change-me" ]; then
        echo "entrypoint: $v is not set (run services/vault/issue-telemetry-approle.sh)" >&2
        exit 1
    fi
done
VAULT=${VAULT_ADDR:-https://10.255.100.51:8200}
ROOT=/etc/gnmic/lab-root.pem
[ -s "$ROOT" ] || { echo "entrypoint: lab root CA not mounted at $ROOT" >&2; exit 1; }
[ -s /etc/gnmic/targets.yaml ] || { echo "entrypoint: no targets (uv run python -m collector targets)" >&2; exit 1; }

curlv() { curl -sS --fail --cacert "$ROOT" "$@"; }
TOKEN=$(jq -n --arg r "$TELEMETRY_ROLE_ID" --arg s "$TELEMETRY_SECRET_ID" '{role_id: $r, secret_id: $s}' \
    | curlv -X POST --data @- "$VAULT/v1/auth/approle/login" | jq -er .auth.client_token)
LOGIN=$(curlv -H "X-Vault-Token: $TOKEN" "$VAULT/v1/secret/data/lab/aaa/accounts/svc-telemetry")
curlv -X POST -H "X-Vault-Token: $TOKEN" "$VAULT/v1/auth/token/revoke-self" >/dev/null || true
unset TOKEN TELEMETRY_ROLE_ID TELEMETRY_SECRET_ID

GNMIC_USERNAME=$(echo "$LOGIN" | jq -er .data.data.username)
GNMIC_PASSWORD=$(echo "$LOGIN" | jq -er .data.data.password)
unset LOGIN
[ "$GNMIC_USERNAME" = "svc-telemetry" ] \
    || { echo "entrypoint: Vault returned an unexpected account; refusing to start" >&2; exit 1; }
[ -n "$GNMIC_PASSWORD" ] || { echo "entrypoint: empty password from Vault" >&2; exit 1; }
export GNMIC_USERNAME GNMIC_PASSWORD
echo "entrypoint: gNMI login for $GNMIC_USERNAME read from Vault (password not shown); starting gnmic"

exec /usr/local/bin/gnmic --config /etc/gnmic/gnmic.yaml subscribe
