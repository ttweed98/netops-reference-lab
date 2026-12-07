#!/bin/sh
# One-time Vault setup. Runs INSIDE the vault container, after `vault login`
# with the root token from `vault operator init`:
#     docker exec -it netops-vault-vault-1 vault login -no-print
#     docker exec -it netops-vault-vault-1 sh /vault/bootstrap.sh
#
# Order: audit first (so everything after is recorded), then engines, auth
# methods, policies, AppRoles, the named admin user, and finally the root
# token is revoked. HashiCorp: root tokens are for initial setup only and are
# revoked as soon as they're no longer needed. A new one can be generated
# later with a quorum of unseal keys (vault operator generate-root).
set -eu

ADMIN_USER="${ADMIN_USER:-netops}"

vault token lookup >/dev/null 2>&1 || { echo "bootstrap: run 'vault login' with the root token first" >&2; exit 1; }

# 1. Audit device: every request is logged from here on.
vault audit list 2>/dev/null | grep -q '^file/' \
    || vault audit enable file file_path=/vault/logs/audit.log

# 2. KV v2 at secret/ (the Nautobot secrets-providers default mount).
vault secrets list | grep -q '^secret/' \
    || vault secrets enable -path=secret -version=2 kv

# 3. Auth methods: AppRole for automation, userpass for the named operator.
vault auth list | grep -q '^approle/'  || vault auth enable approle
vault auth list | grep -q '^userpass/' || vault auth enable userpass

# 4. Policies, one file per role (services/vault/policies/).
for p in /vault/policies/*.hcl; do
    vault policy write "$(basename "$p" .hcl)" "$p" >/dev/null
    echo "policy  $(basename "$p" .hcl)"
done

# 5. AppRoles. Short-lived tokens; role and secret ID usable only from the
#    consumer's own address on netops-mgmt. Host-run executor/collector
#    reach Vault through the bridge gateway, 10.255.255.254.
role() {
    vault write "auth/approle/role/$1" \
        token_policies="$1" token_ttl=15m token_max_ttl=1h \
        token_bound_cidrs="$2" secret_id_bound_cidrs="$2" >/dev/null
    echo "approle $1 -> $2"
}
role nautobot  10.255.100.10/32,10.255.100.11/32
role executor  10.255.255.254/32
role collector 10.255.255.254/32
role snapshot  10.255.255.254/32   # lab-state backup (docs/06 §6)
role services  10.255.100.21/32,10.255.100.22/32,10.255.100.31/32,10.255.100.32/32

# 6. Named operator. Logs in only from inside this container (docker exec on
#    the NUC). The password is read without echo and passed on stdin.
if ! vault read "auth/userpass/users/$ADMIN_USER" >/dev/null 2>&1; then
    stty -echo
    printf 'New password for Vault user %s: ' "$ADMIN_USER"; read -r pw1; echo
    printf 'Repeat it: '; read -r pw2; echo
    stty echo
    [ -n "$pw1" ] && [ "$pw1" = "$pw2" ] || { echo "bootstrap: passwords empty or different" >&2; exit 1; }
    printf '%s' "$pw1" | vault write "auth/userpass/users/$ADMIN_USER" \
        password=- token_policies=admin token_ttl=30m token_max_ttl=1h \
        token_bound_cidrs=127.0.0.1/32 >/dev/null
    unset pw1 pw2
fi
echo "user    $ADMIN_USER (admin)"

# 7. Revoke the root token.
vault token revoke -self
rm -f "$HOME/.vault-token"
echo "Bootstrap complete. Root token revoked."
