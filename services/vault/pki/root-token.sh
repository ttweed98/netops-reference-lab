# Runs INSIDE the vault container (passed in by setup-pki.sh).
# Generates a temporary root token with a quorum of unseal keys
# (vault operator generate-root), logs in with it, and prints no secret.
# setup-pki.sh revokes the token when it finishes, success or failure.
set -eu
otp=$(vault operator generate-root -generate-otp)
nonce=$(vault operator generate-root -init -otp="$otp" -format=json | sed -n 's/.*"nonce": *"\([^"]*\)".*/\1/p')
[ -n "$nonce" ] || { echo "root-token: could not start generate-root" >&2; exit 1; }
enc=""
i=1
while [ -z "$enc" ] && [ "$i" -le 3 ]; do
    stty -echo; printf 'Unseal key %s (hidden): ' "$i"; read -r k; stty echo; echo
    out=$(printf '%s' "$k" | vault operator generate-root -nonce="$nonce" -format=json -) \
        || { vault operator generate-root -cancel >/dev/null 2>&1; echo "root-token: key rejected; cancelled" >&2; exit 1; }
    unset k
    enc=$(printf '%s\n' "$out" | sed -n 's/.*"encoded_token": *"\([^"]*\)".*/\1/p')
    i=$((i + 1))
done
[ -n "$enc" ] || { vault operator generate-root -cancel >/dev/null 2>&1; echo "root-token: quorum not reached" >&2; exit 1; }
vault operator generate-root -decode="$enc" -otp="$otp" | vault login -no-print -
unset otp enc out
echo "temporary root token active (revoked when setup ends)"
