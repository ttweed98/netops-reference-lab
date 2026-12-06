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
#                                      sh services/vault/load-bgp-keys.sh --rotate as650NN
# Afterwards revoke the token (see the handover, Vault operations).
#
# --rotate as650NN (docs/02 §5.15, K4): writes a NEW version of one live AS's key, made inside
# the container, never printed, checked different from the current one. Run it just before
# "python -m orchestrator rekey 650NN", which puts the new key on every router holding it at
# once; until that run confirms, no router has the new key (orchestrator push refuses to
# change an existing BGP key). The previous version stays in Vault: if the rekey run rolls
# back, set it back with  vault kv rollback -version=<previous> secret/lab/bgp/as650NN
# Only as65000-as65004: as65005 was never rendered on a router (K5). One AS at a time: a second
# --rotate is refused until the first one's rekey has run (marker in ~/.local/state/netops-lab/bgp-rotation).
set -eu
V=netops-vault-vault-1

version() {
    docker exec "$V" vault kv metadata get -format=json "$1" | grep -o '"current_version": *[0-9]*' | grep -o '[0-9]*$'
}

if [ "${1:-}" = "--rotate" ]; then
    asn="${2:-}"
    case "$asn" in
        as65000|as65001|as65002|as65003|as65004) ;;
        *) echo "usage: load-bgp-keys.sh --rotate as65000|as65001|as65002|as65003|as65004"; exit 2 ;;
    esac
    path="secret/lab/bgp/$asn"
    # One AS at a time (2026-12-06): the cores hold every AS's key, so a second rotated key lands
    # in every core's diff and each rekey refuses. "orchestrator rekey" removes the marker once
    # routers and Vault agree (confirmed or no change).
    marks="$HOME/.local/state/netops-lab/bgp-rotation"
    mkdir -p "$marks"
    for m in "$marks"/as*; do
        [ -e "$m" ] || continue
        other=$(basename "$m")
        if [ "$other" != "$asn" ]; then
            echo "  refused  $other is rotated in Vault but not rekeyed yet ($(cat "$m"))"
            echo "           run: uv run python -m orchestrator rekey ${other#as}   (or set its key back, then that rekey ends 'no change')"
            exit 1
        fi
    done
    if ! docker exec "$V" vault kv get -field=password "$path" >/dev/null 2>&1; then
        echo "  refused  $path does not exist (or no admin login: see the header)"; exit 1
    fi
    before=$(version "$path")
    # Inside the container: a new 32-character key, refused if equal to the current one; the
    # value never leaves the container's shell.
    docker exec "$V" sh -c "old=\$(vault kv get -field=password $path) &&
        new=\$(head -c 96 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 32) &&
        [ \${#new} -eq 32 ] && [ \"\$new\" != \"\$old\" ] &&
        vault kv put $path password=\"\$new\" >/dev/null"
    after=$(version "$path")
    if [ "$after" != $((before + 1)) ]; then
        echo "  FAILED   $path: version $before -> $after (expected $((before + 1)))"; exit 1
    fi
    printf '  rotated  %s: version %s -> %s, %s characters (value not shown)\n' "$path" "$before" "$after" \
        "$(docker exec "$V" vault kv get -field=password "$path" | tr -d '\n' | wc -c)"
    echo "version $before -> $after at $(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$marks/$asn"
    echo "  next     uv run python -m orchestrator rekey ${asn#as}"
    echo "  undo     docker exec -it $V vault kv rollback -version=$before $path"
    exit 0
fi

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
