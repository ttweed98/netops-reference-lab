#!/bin/sh
# Build the lab intermediate CA in Vault (design doc §4.2, option A).
# Run on the NUC host, from the repo's top folder:
#     sh services/vault/setup-pki.sh
#
# 1. A temporary root token is generated with 2 unseal keys (entered hidden).
#    Vault 2.0+ requires a token for sys/generate-root; with none left, this
#    first run opens break-glass access (enable_unauthenticated_access, applied
#    by SIGHUP, no restart) for the ceremony only, closes it straight after,
#    and verifies it's closed. Later ceremonies use the admin login instead.
# 2. Vault creates the intermediate key internally and returns a CSR.
# 3. The lab root CA (services/vault/tls/ca.key) signs it here with openssl:
#    CA:TRUE, pathlen 0, 5 years.
# 4. Vault installs the signed intermediate, the router-mgmt role is created,
#    and the executor policy is reloaded.
# 5. The temporary root token is revoked, whatever happened.
set -eu
C=netops-vault-vault-1
TLS=services/vault/tls
P=services/vault/pki

[ -f "$TLS/ca.key" ] || { echo "setup-pki: $TLS/ca.key not found (run from the repo's top folder)" >&2; exit 1; }

revoke() {
    docker exec "$C" sh -c 'vault token revoke -self >/dev/null 2>&1; rm -f ~/.vault-token' || true
    echo "temporary root token revoked"
}

BG=/vault/config/break-glass.hcl
close_break_glass() {
    docker exec "$C" sh -c "rm -f $BG" && docker kill --signal=HUP "$C" >/dev/null
    sleep 2
    # With no token at all, the status call must be refused again.
    if docker exec "$C" sh -c 'HOME=/tmp VAULT_TOKEN= vault operator generate-root -status' >/dev/null 2>&1; then
        echo "WARNING: generate-root still reachable without a token" >&2
    else
        echo "break-glass access closed (unauthenticated generate-root refused)"
    fi
}

docker exec "$C" sh -c "printf '%s\n' 'enable_unauthenticated_access = [\"generate-root\"]' > $BG"
docker kill --signal=HUP "$C" >/dev/null
sleep 2
echo "break-glass access open for the root ceremony"
trap close_break_glass EXIT
docker exec -it "$C" sh -c "$(cat "$P/root-token.sh")"
close_break_glass
trap revoke EXIT

umask 077
docker exec "$C" sh -c "$(cat "$P/stage1.sh")" > "$TLS/intermediate.csr"
echo "intermediate CSR received from Vault"

cat > "$TLS/intermediate.ext" <<'EXT'
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
EXT
openssl x509 -req -in "$TLS/intermediate.csr" -CA "$TLS/ca.pem" -CAkey "$TLS/ca.key" \
    -CAcreateserial -days 1825 -sha256 -extfile "$TLS/intermediate.ext" -out "$TLS/intermediate.pem" 2>/dev/null
rm -f "$TLS/intermediate.csr" "$TLS/intermediate.ext" "$TLS/ca.srl"
chmod 644 "$TLS/intermediate.pem"
openssl verify -CAfile "$TLS/ca.pem" "$TLS/intermediate.pem"
cat "$TLS/intermediate.pem" "$TLS/ca.pem" | docker exec -i "$C" sh -c "$(cat "$P/stage2.sh")"
echo "PKI setup complete."
