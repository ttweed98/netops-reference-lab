#!/bin/sh
# Start the 802.1X supplicant for one branch host (docs/02 §5.16, S1, S2):
#   1. Keep (or create once) the host's RSA key on this container's volume. It never leaves it:
#      the executor asks for a CSR made from it here, has Vault's 802.1X CA sign it, and installs
#      the certificate (python -m orchestrator supplicants). No Vault credentials are here.
#   2. Wait until that certificate is installed (a new branch host, or a new volume).
#   3. Write the wpa_supplicant configuration: EAP-TLS, identity <host>.netops.internal (the name
#      in the certificate), the RADIUS server verified against the lab root by its exact names.
#   4. Run wpa_supplicant (wired driver) on the host's eth1 in the foreground. A renewed
#      certificate is picked up with "wpa_cli reconfigure" (the executor sends it).
set -eu

HOST_NAME=${HOST_NAME:-}
[ -n "$HOST_NAME" ] || { echo "entrypoint: HOST_NAME is not set (compose.yaml)" >&2; exit 1; }
ID="${HOST_NAME}.netops.internal"
D=/var/lib/supplicant
ROOT=/etc/supplicant/lab-root.pem
SERVERS=${RADIUS_SERVER_NAMES:-radius-01.mgmt.netops.internal;radius-02.mgmt.netops.internal}
[ -s "$ROOT" ] || { echo "entrypoint: lab root CA not mounted at $ROOT" >&2; exit 1; }
ip link show eth1 >/dev/null 2>&1 || {
    echo "entrypoint: no eth1: this container must share ${HOST_NAME}'s network namespace" >&2; exit 1; }

umask 077
if [ ! -s "$D/host.key" ]; then
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$D/host.key" 2>/dev/null
    echo "entrypoint: new key for $ID created (kept across restarts and renewals)"
fi

said=no
until [ -s "$D/host.crt" ]; do
    if [ "$said" = no ]; then
        echo "entrypoint: waiting for the 802.1X certificate (uv run python -m orchestrator supplicants)"
        said=yes
    fi
    sleep 5
done
echo "entrypoint: certificate $(openssl x509 -noout -subject -enddate -in "$D/host.crt" | tr '\n' ' ')"

rm -f /run/wpa_supplicant/eth1   # a stale control socket from before a restart
cat > /run/wpa_supplicant.conf <<CONF
ctrl_interface=/run/wpa_supplicant
ap_scan=0
eapol_version=2
network={
	key_mgmt=IEEE8021X
	eap=TLS
	identity="$ID"
	ca_cert="$ROOT"
	client_cert="$D/host.crt"
	private_key="$D/host.key"
	domain_match="$SERVERS"
	eapol_flags=0
}
CONF
exec wpa_supplicant -D wired -i eth1 -c /run/wpa_supplicant.conf
