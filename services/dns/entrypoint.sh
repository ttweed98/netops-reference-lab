#!/bin/sh
# Start one authoritative name server (docs/02 §5.3, §5.10):
#   1. Read the plane's rendered intent (python -m executor dns render): the zone
#      list and which address is the primary and which are secondaries. Refuse to
#      start if this server's own address does not have the role it was given.
#   2. Log in to Vault with this role's AppRole (bound to this address), read the
#      TSIG keys the role may read, write them to tmpfs, and revoke the token.
#        primary:   <plane>-xfr (transfers, NOTIFY) and <plane>-executor (updates), and
#                   on the data plane each Kea server's DDNS key (ddns-keys.txt, §5.12)
#        secondary: <plane>-xfr only
#   3. Write named.conf: authoritative only, recursion off, queries only from the
#      plane's clients (DNS_ALLOW_QUERY), version hidden, no transfers and no updates
#      by default. A data-plane server also listens on its node's management address
#      (DNS_MGMT_IP), where its query list admits only the lab host: that is how the
#      executor publishes and checks without any route into the data plane.
#        primary:   each zone is dynamic; update-policy lets the executor key change
#                   it; transfers only with the transfer or executor key; NOTIFY
#                   signed to the secondaries. Where Kea DDNS owns names in a zone
#                   (policy.<zone>, rendered from Nautobot), those rules come first
#                   (BIND: first match wins): the DDNS keys may change only DHCP
#                   clients' names, the executor may not change them
#        secondary: each zone is pulled from the primary with the transfer key
#   4. Primary only: a zone with no copy on the volume starts from its rendered
#      first-start file (SOA, NS, in-zone name servers). An existing copy and its
#      journal are kept: they hold every update since.
#   5. Check the config and the zones, then run named in the foreground, logging to
#      stderr (the container log).
set -eu

for v in DNS_PLANE DNS_ROLE DNS_NAME DNS_IP DNS_ROLE_ID DNS_SECRET_ID; do
    eval "val=\${$v:-}"
    if [ -z "$val" ] || [ "$val" = "change-me" ]; then
        echo "entrypoint: $v is not set (services/.env or compose.yaml)" >&2
        exit 1
    fi
done
VAULT=${VAULT_ADDR:-https://10.255.100.51:8200}
CA=/etc/dns-tls/lab-root.pem
R=/etc/bind/rendered
RUN=/run/named
DATA=/var/lib/bind
[ -s "$CA" ] || { echo "entrypoint: lab root CA not mounted at $CA" >&2; exit 1; }
[ -s "$R/zones.txt" ] && [ -s "$R/servers.txt" ] \
    || { echo "entrypoint: $R has no rendered intent: run python -m executor dns render $DNS_PLANE" >&2; exit 1; }

ZONES=$(cat "$R/zones.txt")
PRIMARY=$(awk '$1 == "primary" {print $2}' "$R/servers.txt")
SECONDARIES=$(awk '$1 == "secondary" {print $2}' "$R/servers.txt")
case "$DNS_ROLE" in
    primary)
        [ "$DNS_IP" = "$PRIMARY" ] || { echo "entrypoint: $DNS_IP is not the primary in intent ($PRIMARY)" >&2; exit 1; }
        KEYS="$DNS_PLANE-xfr $DNS_PLANE-executor"
        if [ -s "$R/ddns-keys.txt" ]; then
            for k in $(cat "$R/ddns-keys.txt"); do
                case "$k" in "$DNS_PLANE"-ddns-[a-z0-9-]*) KEYS="$KEYS $k" ;;
                    *) echo "entrypoint: unexpected DDNS key name $k in $R/ddns-keys.txt" >&2; exit 1 ;; esac
            done
        fi ;;
    secondary)
        echo "$SECONDARIES" | grep -Fqx "$DNS_IP" \
            || { echo "entrypoint: $DNS_IP is not a secondary in intent ($SECONDARIES)" >&2; exit 1; }
        KEYS="$DNS_PLANE-xfr" ;;
    *) echo "entrypoint: DNS_ROLE must be primary or secondary" >&2; exit 1 ;;
esac
XFR="$DNS_PLANE-xfr"
EXE="$DNS_PLANE-executor"

# --- TSIG keys from Vault (tmpfs only; never on the volume, never printed)
chown root:named "$RUN"
chmod 770 "$RUN"         # named writes its pid and session key here
umask 027
curlv() { curl -sS --fail --cacert "$CA" "$@"; }
TOKEN=$(jq -n --arg r "$DNS_ROLE_ID" --arg s "$DNS_SECRET_ID" '{role_id: $r, secret_id: $s}' \
    | curlv -X POST --data @- "$VAULT/v1/auth/approle/login" | jq -er .auth.client_token)
: > "$RUN/keys.conf"
for k in $KEYS; do
    curlv -H "X-Vault-Token: $TOKEN" "$VAULT/v1/secret/data/lab/dns/$k" \
        | jq -er '.data.data | "key \"\(.name)\" { algorithm \(.algorithm); secret \"\(.secret)\"; };"' >> "$RUN/keys.conf"
done
curlv -X POST -H "X-Vault-Token: $TOKEN" "$VAULT/v1/auth/token/revoke-self" >/dev/null || true
unset TOKEN
chown root:named "$RUN/keys.conf"
chmod 640 "$RUN/keys.conf"
echo "entrypoint: TSIG keys loaded: $KEYS"

# --- named.conf
CONF=/etc/bind/named.conf
{
cat <<CONF_END
// Written at start by entrypoint.sh from the rendered intent (docs/02 §5.3, §5.10). Do not edit.
include "$RUN/keys.conf";
controls { };
options {
    directory "$DATA";
    pid-file "$RUN/named.pid";
    session-keyfile "$RUN/session.key";
    listen-on { $DNS_IP;${DNS_MGMT_IP:+ $DNS_MGMT_IP;} };
    listen-on-v6 { none; };
    recursion no;                         // authoritative only (NIST SP 800-81r3 §2.3.1)
    allow-recursion { none; };
    allow-query { ${DNS_ALLOW_QUERY:-10.255.0.0/16}; };   // first match wins
    allow-transfer { none; };             // per zone below, by key only (§3.1)
    allow-update { none; };
    notify no;
    dnssec-validation no;                 // no resolving, nothing to validate; no DNSSEC on internal zones (§3.8.6)
    version "not disclosed";
    hostname none;
    server-id none;
    querylog yes;                         // query logging (§2.1.3)
    minimal-responses yes;
};
logging {
    channel to_stderr { stderr; severity info; print-time yes; print-category yes; print-severity yes; };
    category default { to_stderr; };
    category queries { to_stderr; };
    category xfer-in { to_stderr; };
    category xfer-out { to_stderr; };
    category update { to_stderr; };
    category notify { to_stderr; };
    category security { to_stderr; };
};
CONF_END
for z in $ZONES; do
    if [ "$DNS_ROLE" = primary ]; then
        notify=""
        for s in $SECONDARIES; do notify="$notify $s key $XFR;"; done
        ddns=""
        if [ -s "$R/policy.$z" ]; then
            ddns=$(sed 's/^/        /' "$R/policy.$z")
            echo "entrypoint: $z: $(grep -c . "$R/policy.$z") DDNS rules before the executor's grant" >&2   # to the log, not into named.conf
        fi
        cat <<CONF_END
zone "$z" {
    type primary;
    file "$DATA/db.$z";
    update-policy {
        // Kea DDNS's names first (docs/02 §5.12; rendered from Nautobot; first match wins)
$ddns
        grant $EXE zonesub ANY;                   // the executor publishes Nautobot's records (RFC 2136)
    };
    allow-transfer { key $XFR; key $EXE; };       // the secondaries, and the executor reading the zone
    notify explicit;
    also-notify {$notify };
};
CONF_END
    else
        cat <<CONF_END
zone "$z" {
    type secondary;
    file "$DATA/db.$z";
    primaries { $PRIMARY key $XFR; };
    allow-notify { $PRIMARY; };
};
CONF_END
    fi
done
} > "$CONF"
chown root:named "$CONF"
chmod 640 "$CONF"        # named reads its config again after dropping to the named user

# --- first-start zone files (primary only; an existing zone and its journal are kept)
if [ "$DNS_ROLE" = primary ]; then
    for z in $ZONES; do
        if [ ! -s "$DATA/db.$z" ]; then
            cp "$R/db.$z" "$DATA/db.$z"
            echo "entrypoint: $z starts from its rendered first-start file"
        fi
    done
fi
chown -R named:named "$DATA"

rm -f "$RUN/named.pid"   # a container restarted after power loss keeps its old /run
named-checkconf -z "$CONF" >/dev/null 2>&1 || { named-checkconf -z "$CONF" >&2; exit 1; }   # stop here, with the reason
echo "entrypoint: $DNS_NAME ($DNS_ROLE, $DNS_IP) serves: $(echo $ZONES)"
# -g: foreground, every message to stderr (the container log), including errors raised
# before the logging statement is read; with -f those went to a syslog that isn't there.
exec named -g -u named -c "$CONF"
