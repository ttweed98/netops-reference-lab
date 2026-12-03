# Runs INSIDE the vault container with the temporary root token.
# Enables the intermediate PKI mount and prints ONLY the intermediate CSR
# (public). The intermediate private key is generated inside Vault and never
# leaves it.
set -eu
if vault secrets list | grep -q '^pki_int/'; then
    if [ -n "$(vault list -format=json pki_int/issuers 2>/dev/null | tr -d '[]" \n')" ]; then
        echo "stage1: pki_int already has an issuer; nothing to do" >&2
        exit 3
    fi
else
    vault secrets enable -path=pki_int -description="Lab intermediate CA: router management TLS" pki >/dev/null
fi
vault secrets tune -max-lease-ttl=43800h pki_int >/dev/null
vault write -field=csr pki_int/intermediate/generate/internal \
    common_name="NetOps Reference Lab Intermediate CA" key_type=ec key_bits=256
