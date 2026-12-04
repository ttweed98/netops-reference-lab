# Runs INSIDE the vault container with the temporary root token.
# stdin: the signed intermediate followed by the lab root (PEM bundle).
# Installs it, sets URLs, creates the router-mgmt role, and reloads the
# executor policy (which now may sign with that role).
set -eu
cat > /tmp/intermediate-chain.pem
vault write pki_int/intermediate/set-signed certificate=@/tmp/intermediate-chain.pem >/dev/null
rm -f /tmp/intermediate-chain.pem
echo "pki_int: signed intermediate installed"

vault write pki_int/config/urls \
    issuing_certificates="https://10.255.100.51:8200/v1/pki_int/ca" \
    crl_distribution_points="https://10.255.100.51:8200/v1/pki_int/crl" >/dev/null

# Router management certificates: sign-only (keys are generated on the router),
# names under mgmt.netops.internal plus the management IP, 30 days at most.
# Created server-auth only; services/vault/setup-syslog-pki.sh then adds client
# auth for mutual TLS to the syslog receivers. On a fresh build run both.
vault write pki_int/roles/router-mgmt \
    allowed_domains="mgmt.netops.internal" allow_subdomains=true allow_bare_domains=false \
    allow_glob_domains=false allow_wildcard_certificates=false allow_localhost=false \
    allow_ip_sans=true enforce_hostnames=true require_cn=true \
    use_csr_common_name=true use_csr_sans=true \
    server_flag=true client_flag=false code_signing_flag=false email_protection_flag=false \
    key_type=any ttl=720h max_ttl=720h >/dev/null
echo "pki_int: role router-mgmt (sign only, 30 days, *.mgmt.netops.internal + IP SANs)"

vault policy write executor /vault/policies/executor.hcl >/dev/null
echo "policy  executor reloaded (may sign with pki_int/sign/router-mgmt)"
vault policy write admin /vault/policies/admin.hcl >/dev/null
echo "policy  admin reloaded (may run future root ceremonies, with 2 unseal keys)"
