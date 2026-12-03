#!/bin/sh
# Create one BGP MD5 key per peer AS in Vault (docs/03-bgp-design.md §5, STIG SV-256027):
#   secret/lab/bgp/as65000  iBGP between the cores
#   secret/lab/bgp/as650NN  both sessions of branch N (N = 1..5; 5 is for the demo's br5)
# Keys are generated INSIDE the Vault container and never printed or written to disk here.
# An existing key is never overwritten: rerunning the script reports "exists".
#
# Needs a Vault admin token in the container first:
#   docker exec -it netops-vault-vault-1 vault login -no-print -method=userpass username=netops
# Usage (from the repo's top folder):  sh services/vault/load-bgp-keys.sh
# Afterwards revoke the token (see the handover, Vault operations).
set -eu
V=netops-vault-vault-1

for asn in 65000 65001 65002 65003 65004 65005; do
    path="secret/lab/bgp/as$asn"
    if docker exec "$V" vault kv get -field=password "$path" >/dev/null 2>&1; then
        echo "  exists   $path"
        continue
    fi
    # 32 random letters and digits: no characters EOS's CLI would treat specially.
    docker exec "$V" sh -c "vault kv put $path password=\"\$(head -c 96 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 32)\" >/dev/null"
    echo "  created  $path"
done

echo
echo "Key lengths (characters; the values are not shown):"
for asn in 65000 65001 65002 65003 65004 65005; do
    printf '  as%s  %s\n' "$asn" "$(docker exec "$V" vault kv get -field=password "secret/lab/bgp/as$asn" | tr -d '\n' | wc -c)"
done
