#!/bin/sh
# Vault changes for the RADIUS servers and 802.1X (docs/02 §5.16, step h): the 802.1X CA (pki_8021x), the host and server roles, the radius policy and AppRole.
# Run on the NUC host, from the repo's top folder, after logging in as the admin
# user inside the container:
#     docker exec -it netops-vault-vault-1 vault login -no-print -method=userpass username=netops
#     sh services/vault/setup-radius-vault.sh
#
# Policy and AppRole changes need a root token (the admin policy can't write
# them), so this runs a root ceremony with the admin login and 2 of 3 unseal
# keys (entered hidden), applies services/vault/pki/stage-radius.sh, reads every
# change back, and revokes the temporary root token whatever happens.
# Safe to re-run: every write sets the same values again.
set -eu
C=netops-vault-vault-1
P=services/vault/pki

[ -f "$P/stage-radius.sh" ] || { echo "setup-radius-vault: run from the repo's top folder" >&2; exit 1; }
for f in radius executor; do
    [ -f "services/vault/policies/$f.hcl" ] || { echo "setup-radius-vault: policies/$f.hcl missing" >&2; exit 1; }
done
docker exec "$C" vault token lookup >/dev/null 2>&1 \
    || { echo "setup-radius-vault: log in as the admin user first (see the header)" >&2; exit 1; }

revoke() {
    docker exec "$C" sh -c 'vault token revoke -self >/dev/null 2>&1; rm -f ~/.vault-token' || true
    echo "temporary root token revoked"
}
trap revoke EXIT

docker exec -it "$C" sh -c "$(cat "$P/root-token.sh")"
docker exec "$C" sh -c "$(cat "$P/stage-radius.sh")"
echo "RADIUS and 802.1X Vault setup complete."
