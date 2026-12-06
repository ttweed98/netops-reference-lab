#!/bin/sh
# Prove the Kea DHCP HA pair (docs/02 §5.11, step d). Run from the repo's top folder after
# `python -m executor kea render` and `docker compose up -d kea-dc-srv-01 kea-dc-srv-02`:
#     sh services/tests/check_kea.sh
# Probes run inside the containers: the Kea API is asked over mutual TLS with each server's
# own certificate (also a Kea CA client certificate); the DHCP client is BusyBox udhcpc on
# br1-host-01, through br1's relay, so a lease proves the whole path: host -> br1 Vlan10
# relay -> BGP -> the server -> back through the relay.
# Checks:
#   health; HA from both sides (roles, hot-standby, partner in touch); the API refuses a
#   client with no certificate and one with a lab-CA certificate (a syslog receiver's);
#   br1-host-01 (client ID of its Nautobot interface eth1.10) gets its reservation
#   10.1.10.10 from the primary; the lease is on both servers (HA lease update); a release
#   clears it on both; then the primary is stopped: the standby goes partner-down and gives
#   the same lease; the primary comes back and both return to hot-standby. The take-over
#   and return times are printed (the failover timers are set from them, docs/02 §4.7).
# The DHCP client runs as a host's does: started without -q, its script puts the leased
# address on the test interface with a route to the answering server via the gateway and
# records the lease; stopped with SIGTERM, -R sends the unicast RELEASE from the BOUND
# state. (BusyBox udhcpc -q quits before it enters BOUND, so -q -R never sends a release;
# without the address and route the release would leave by eth0, the management network.)
# Leaves no lease, no interface, no script and no stopped container behind. Unknown is never green:
# a probe that can't run is PROBE-FAILED, which no check accepts.
# Note: it stops and restarts kea-dc-srv-01 (DHCP is served by the standby meanwhile).
set -u
P=netops-services-kea-dc-srv-01-1 S=netops-services-kea-dc-srv-02-1
R=services/kea/rendered
[ -s "$R/servers.txt" ] || { echo "no rendered Kea config: run python -m executor kea render" >&2; exit 2; }
set -- $(awk '$1 == "primary" {print $3, $4} $1 == "standby" {print $3, $4}' "$R/servers.txt")
PDATA=$1 PAPI=$2 SDATA=$3 SAPI=$4
HOST=clab-netops-ref-br1-host-01 VID=10 IFACE=kchk$VID
RES=10.1.10.10                        # br1-host-01 eth1.10 in Nautobot, a reservation
CID=00$(printf 'br1-host-01/eth1.%s' "$VID" | od -An -tx1 | tr -d ' \n')
SCRIPT=/tmp/kchk-udhcpc.sh LEASE=/tmp/kchk-lease PIDF=/tmp/kchk-udhcpc.pid
SYSLOG=netops-services-syslog-01-1    # holds a lab-CA (pki_int) certificate
WAIT_DOWN=150 WAIT_BACK=180
fails=0
ok()  { echo "  PASS  $1"; }
bad() { echo "  FAIL  $1${2:+ ($2)}"; fails=$((fails + 1)); }
health() { docker inspect -f '{{.State.Health.Status}}' "$1" 2>/dev/null; }
# api <container> <api address> <command json> <jq filter>: the filter's output, or PROBE-FAILED
api() {
    docker exec "$1" sh -c 'T=/run/kea/tls; curl -sS --max-time 5 --cacert $T/kea-ca.pem --cert $T/kea.crt \
        --key /var/lib/kea-tls/kea.key -H "Content-Type: application/json" -d "$1" "https://$2:8004/" \
        | jq -r "$3"' sh "$3" "$2" "$4" 2>/dev/null || echo PROBE-FAILED
}
ha()    { api "$1" "$2" '{"command":"status-get"}' '.[0].arguments["high-availability"][0]["ha-servers"] | "\(.local.role) \(.local.state) \(.remote["in-touch"])"'; }
state() { api "$1" "$2" '{"command":"status-get"}' '.[0].arguments["high-availability"][0]["ha-servers"].local.state'; }
# held <container> <api>: "yes" when the server holds an active lease on $RES
held()  { api "$1" "$2" "{\"command\":\"lease4-get\",\"arguments\":{\"ip-address\":\"$RES\"}}" \
              'if .[0].result == 0 and .[0].arguments.state == 0 then "yes" else "no" end'; }
# lease: start the client and wait for its lease; prints "<address> <server>" or the reason
lease() {
    docker exec "$HOST" rm -f "$LEASE" "$PIDF" >/dev/null 2>&1
    docker exec -d "$HOST" udhcpc -i "$IFACE" -f -R -n -t 4 -T 3 -C -x "0x3d:$CID" -s "$SCRIPT" -p "$PIDF"
    i=0
    while [ "$i" -lt 20 ]; do
        got=$(docker exec "$HOST" cat "$LEASE" 2>/dev/null) && [ -n "$got" ] && { echo "$got"; return; }
        sleep 1; i=$((i + 1))
    done
    echo "no lease within 20 s"
}
# release: SIGTERM to the client; with -R it unicasts a RELEASE, then its script removes
# the address, the route and the lease record
release() {
    docker exec "$HOST" sh -c "test -s $PIDF && kill -TERM \$(cat $PIDF)" >/dev/null 2>&1
    i=0
    while [ "$i" -lt 10 ] && docker exec "$HOST" test -e "$LEASE" 2>/dev/null; do sleep 1; i=$((i + 1)); done
    sleep 1
}
cleanup() {
    docker exec "$HOST" sh -c "test -s $PIDF && kill -TERM \$(cat $PIDF)" >/dev/null 2>&1   # releases, if still running
    sleep 1
    docker exec "$HOST" ip link del "$IFACE" >/dev/null 2>&1   # takes its address and route with it
    docker exec "$HOST" rm -f "$SCRIPT" "$LEASE" "$PIDF" >/dev/null 2>&1
    [ "$(docker inspect -f '{{.State.Running}}' "$P" 2>/dev/null)" = true ] || docker start "$P" >/dev/null 2>&1
}
trap cleanup EXIT

echo "Health"
for c in $P $S; do h=$(health "$c"); [ "$h" = healthy ] && ok "$c healthy" || bad "$c healthy" "${h:-not running}"; done

echo "High availability"
got=$(ha "$P" "$PAPI"); [ "$got" = "primary hot-standby true" ] && ok "dc-srv-01: $got" || bad "dc-srv-01 primary, hot-standby, partner in touch" "$got"
got=$(ha "$S" "$SAPI"); [ "$got" = "standby hot-standby true" ] && ok "dc-srv-02: $got" || bad "dc-srv-02 standby, hot-standby, partner in touch" "$got"

echo "API access (mutual TLS, Kea CA only)"
if docker exec "$SYSLOG" curl -sk --max-time 5 -d '{"command":"status-get"}' "https://$PAPI:8004/" >/dev/null 2>&1; then
    bad "a client without a certificate is refused"
else ok "a client without a certificate is refused"; fi
if docker exec "$SYSLOG" sh -c "test -s /run/syslog-tls/leaf.pem" 2>/dev/null; then
    if docker exec "$SYSLOG" curl -sk --max-time 5 --cert /run/syslog-tls/leaf.pem --key /var/lib/syslog-tls/server.key \
            -d '{"command":"status-get"}' "https://$PAPI:8004/" >/dev/null 2>&1; then
        bad "a lab-CA certificate (syslog-01's) is refused"
    else ok "a lab-CA certificate (syslog-01's) is refused"; fi
else
    bad "a lab-CA certificate is refused" "PROBE-FAILED: $SYSLOG has no certificate to test with"
fi

echo "Lease through br1's relay"
if grep -q "\"ip-address\": \"$RES\"" "$R/kea-dhcp4-dc-srv-01.json" \
   && docker exec "$HOST" sh -c "ip link add link eth1 name $IFACE type vlan id $VID && ip link set $IFACE up" 2>/dev/null \
   && docker exec -i "$HOST" sh -c "cat > $SCRIPT && chmod 700 $SCRIPT" <<'EOF_SCRIPT'
#!/bin/sh
# udhcpc script for check_kea.sh: address and a /32 route to the server, on this interface only
case "$1" in
    deconfig)    ip -4 addr flush dev "$interface"; ip -4 route flush dev "$interface"
                 rm -f /tmp/kchk-lease ;;
    bound|renew) ip -4 addr add "$ip/$mask" dev "$interface"
                 ip -4 route replace "$serverid/32" via "$router" dev "$interface"
                 echo "$ip $serverid" > /tmp/kchk-lease ;;
esac
exit 0
EOF_SCRIPT
then
    ok "test interface $IFACE (VLAN $VID) on br1-host-01; reservation $RES in the rendered config"
    got=$(lease); [ "$got" = "$RES $PDATA" ] && ok "lease $RES from the primary ($PDATA)" || bad "lease $RES from the primary" "$got"
    sleep 1
    [ "$(held "$P" "$PAPI")" = yes ] && ok "primary holds the lease" || bad "primary holds the lease"
    [ "$(held "$S" "$SAPI")" = yes ] && ok "standby holds it too (HA lease update)" || bad "standby holds it too (HA lease update)"
    release
    [ "$(held "$P" "$PAPI")" = no ] && [ "$(held "$S" "$SAPI")" = no ] && ok "a release clears it on both" || bad "a release clears it on both"

    echo "Failover (primary stopped)"
    docker stop "$P" >/dev/null; t0=$(date +%s); s=""
    while [ $(( $(date +%s) - t0 )) -lt "$WAIT_DOWN" ]; do
        s=$(state "$S" "$SAPI"); [ "$s" = partner-down ] && break; sleep 3
    done
    took=$(( $(date +%s) - t0 ))
    [ "$s" = partner-down ] && ok "standby went partner-down ${took} s after the primary stopped" \
                            || bad "standby went partner-down within ${WAIT_DOWN} s" "state $s"
    got=$(lease); [ "$got" = "$RES $SDATA" ] && ok "lease $RES from the standby ($SDATA)" || bad "lease $RES from the standby" "$got"
    release
    docker start "$P" >/dev/null; t0=$(date +%s); a="" b=""
    while [ $(( $(date +%s) - t0 )) -lt "$WAIT_BACK" ]; do
        a=$(state "$P" "$PAPI"); b=$(state "$S" "$SAPI")
        [ "$a" = hot-standby ] && [ "$b" = hot-standby ] && break; sleep 3
    done
    took=$(( $(date +%s) - t0 ))
    [ "$a" = hot-standby ] && [ "$b" = hot-standby ] && ok "both back in hot-standby ${took} s after the primary started" \
        || bad "both back in hot-standby within ${WAIT_BACK} s" "primary $a, standby $b"
    [ "$(held "$P" "$PAPI")" = no ] && [ "$(held "$S" "$SAPI")" = no ] && ok "no lease left behind" || bad "no lease left behind"
else
    bad "test interface on br1-host-01" "VLAN $VID sub-interface could not be created, or $RES is not reserved in $R"
fi

echo
[ "$fails" -eq 0 ] && { echo "All checks passed."; exit 0; } || { echo "$fails check(s) FAILED."; exit 1; }
