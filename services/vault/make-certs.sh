#!/bin/sh
# Create the lab CA and Vault's server certificate in services/vault/tls/
# (git-ignored). Run once before the first `docker compose up`, from anywhere:
#     sh services/vault/make-certs.sh            # refuses to overwrite
#     sh services/vault/make-certs.sh --force    # replace (e.g. at expiry)
#
# ECDSA P-256 keys. CA valid 10 years, server certificate 397 days.
# SANs cover the management address, the planned DNS name, and 127.0.0.1
# (used by the container's own health check).
set -eu
cd "$(dirname "$0")"
OUT=tls

if [ -e "$OUT/ca.pem" ] && [ "${1:-}" != "--force" ]; then
    echo "make-certs: $OUT/ already exists; use --force to replace it" >&2
    exit 1
fi

umask 077
mkdir -p "$OUT"

openssl ecparam -name prime256v1 -genkey -noout -out "$OUT/ca.key"
openssl req -x509 -new -key "$OUT/ca.key" -sha256 -days 3650 \
    -subj "/CN=NetOps Reference Lab CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out "$OUT/ca.pem"

openssl ecparam -name prime256v1 -genkey -noout -out "$OUT/vault.key"
openssl req -new -key "$OUT/vault.key" -subj "/CN=vault.mgmt.netops.internal" -out "$OUT/vault.csr"
cat > "$OUT/vault.ext" <<'EXT'
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:vault.mgmt.netops.internal,DNS:vault,IP:10.255.100.51,IP:127.0.0.1
EXT
openssl x509 -req -in "$OUT/vault.csr" -CA "$OUT/ca.pem" -CAkey "$OUT/ca.key" \
    -CAcreateserial -days 397 -sha256 -extfile "$OUT/vault.ext" -out "$OUT/vault.pem" 2>/dev/null

rm -f "$OUT/vault.csr" "$OUT/vault.ext" "$OUT/ca.srl"
chmod 644 "$OUT/ca.pem" "$OUT/vault.pem"

openssl verify -CAfile "$OUT/ca.pem" "$OUT/vault.pem"
openssl x509 -in "$OUT/vault.pem" -noout -subject -enddate -ext subjectAltName
