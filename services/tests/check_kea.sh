#!/bin/sh
# Prove the Kea DHCP HA pair (docs/02 §5.11, step d) and its DDNS (§5.12, step e). Run from the
# repo's top folder after `python -m executor kea render`, `python -m executor dns render data`
# and `docker compose up -d kea-dc-srv-01 kea-dc-srv-02 d2-dc-srv-01 d2-dc-srv-02`:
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
# DDNS (§5.12): with each lease the client's name from Nautobot (eth1-10.br1-host-01.<zone>)
#   appears forward (A, DHCID) and reverse (PTR) on both secondaries, sent by the D2 of the
#   server that gave the lease (the primary's log names its key; the partner sends nothing); orchestrator dns's read
#   sees Nautobot's records unchanged and the DDNS records set aside; the hidden primary
#   refuses the DDNS key on a router's name and on a gateway's PTR and the executor key on
#   the client's name, and lets the DDNS key write in the pool subdomain (so the refusals are
#   the policy, not a broken key); a release removes the name from both secondaries.
# The DHCP client runs as a host's does: started without -q, its script puts the leased
# address on the test interface with a route to the answering server via the gateway and
# records the lease; stopped with SIGTERM, -R sends the unicast RELEASE from the BOUND
# state. (BusyBox udhcpc -q quits before it enters BOUND, so -q -R never sends a release;
# without the address and route the release would leave by eth0, the management network.)
# Leaves no lease, no interface, no script and no stopped container behind. Unknown is never green:
# a probe that can't run is PROBE-FAILED, which no check accepts.
# Note: it stops and restarts kea-dc-srv-01 (DHCP is served by the standby meanwhile).
# Probe updates are signed inside the hidden primary's container with keys it already holds
# in tmpfs; no key leaves it or is printed.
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
WAIT_DOWN=150 WAIT_BACK=180 WAIT_NAME=30
D1=netops-services-d2-dc-srv-01-1 D2=netops-services-d2-dc-srv-02-1
NSP=netops-services-dns-dc-ns-01-1 NSQ=netops-services-dns-dc-srv-01-1   # hidden primary; where dig runs
NSPIP=10.0.30.12 SECS="$PDATA $SDATA"   # the data-plane secondaries are the two Kea servers' nodes
FWD=$(grep -v in-addr.arpa services/dns/rendered/data/zones.txt 2>/dev/null | head -1)
FQDN="eth1-$VID.br1-host-01.$FWD"     # Nautobot: interface eth1.10 on br1-host-01
PTRN=$(echo "$RES" | awk -F. '{print $4"."$3"."$2"."$1".in-addr.arpa"}')
GW=$(echo "$RES" | awk -F. '{print $1"."$2"."$3".1"}')
GWPTR=$(echo "$GW" | awk -F. '{print $4"."$3"."$2"."$1".in-addr.arpa"}')
REVZ=$(echo "$RES" | awk -F. '{print $2"."$1".in-addr.arpa"}')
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
# dns <type> <name> <server>: dig +short from the data plane, or PROBE-FAILED
dns()   { docker exec "$NSQ" dig +time=2 +tries=1 +short "@$3" "$1" "$2" 2>/dev/null || echo PROBE-FAILED; }
# named <present|absent>: wait until both secondaries answer the client's A and PTR as wanted
named() {
    t0=$(date +%s)
    while :; do
        good=yes
        for ip in $SECS; do
            a=$(dns A "$FQDN" "$ip"); r=$(dns PTR "$PTRN" "$ip")
            if [ "$1" = present ]; then [ "$a" = "$RES" ] && [ "$r" = "$FQDN." ] || good=no
            else [ -z "$a" ] && [ -z "$r" ] || good=no; fi
        done
        [ "$good" = yes ] && { echo "$(( $(date +%s) - t0 ))"; return 0; }
        [ $(( $(date +%s) - t0 )) -ge "$WAIT_NAME" ] && { echo "A '$a', PTR '$r' after ${WAIT_NAME} s"; return 1; }
        sleep 1
    done
}
# upd <key name> <zone> <update line>: a signed RFC 2136 update sent from inside the hidden
# primary with a key it holds; prints the response code (NOERROR, REFUSED, ...) or PROBE-FAILED
upd() {
    docker exec "$NSP" sh -c '
        s=$(sed -n "s/.*key \"$1\".*secret \"\([^\"]*\)\".*/\1/p" /run/named/keys.conf)
        [ -n "$s" ] || { echo NO-KEY; exit 0; }
        out=$(printf "server %s\nzone %s\nupdate %s\nsend\n" "$4" "$2" "$3" | nsupdate -y "hmac-sha256:$1:$s" 2>&1)
        case "$out" in *REFUSED*) echo REFUSED ;; *NOTAUTH*) echo NOTAUTH ;; "") echo NOERROR ;; *) echo "$out" | head -1 ;; esac
    ' sh "$1" "$2" "$3" "$NSPIP" 2>/dev/null || echo PROBE-FAILED
}
# signed <key> <since>: the hidden primary logged an update signed with this key since then
signed() { docker logs --since "$2" "$NSP" 2>&1 | grep -q "/key $1: updating zone"; }
cleanup() {
    upd data-ddns-dc-srv-01 "$FWD" "delete probe.dyn.$FWD A" >/dev/null 2>&1
    docker exec "$HOST" sh -c "test -s $PIDF && kill -TERM \$(cat $PIDF)" >/dev/null 2>&1   # releases, if still running
    sleep 1
    docker exec "$HOST" ip link del "$IFACE" >/dev/null 2>&1   # takes its address and route with it
    docker exec "$HOST" rm -f "$SCRIPT" "$LEASE" "$PIDF" >/dev/null 2>&1
    [ "$(docker inspect -f '{{.State.Running}}' "$P" 2>/dev/null)" = true ] || docker start "$P" >/dev/null 2>&1
}
trap cleanup EXIT

echo "Health"
for c in $P $S $D1 $D2; do h=$(health "$c"); [ "$h" = healthy ] && ok "$c healthy" || bad "$c healthy" "${h:-not running}"; done
[ -n "$FWD" ] && grep -q "\"hostname\": \"$FQDN.\"" "$R/kea-dhcp4-dc-srv-01.json" \
    && ok "reservation $RES is named $FQDN in the rendered config" \
    || bad "reservation $RES is named $FQDN in the rendered config" "run executor kea render and executor dns render data"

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
    since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    got=$(lease); [ "$got" = "$RES $PDATA" ] && ok "lease $RES from the primary ($PDATA)" || bad "lease $RES from the primary" "$got"
    sleep 1
    [ "$(held "$P" "$PAPI")" = yes ] && ok "primary holds the lease" || bad "primary holds the lease"
    [ "$(held "$S" "$SAPI")" = yes ] && ok "standby holds it too (HA lease update)" || bad "standby holds it too (HA lease update)"

    echo "DDNS (names from the lease)"
    got=$(named present) && ok "$FQDN A $RES and PTR on both secondaries ${got} s after the lease" \
                         || bad "$FQDN A and PTR on both secondaries" "$got"
    d=$(dns DHCID "$FQDN" "$PDATA"); [ -n "$d" ] && [ "$d" != PROBE-FAILED ] && ok "DHCID beside the name (RFC 4703)" || bad "DHCID beside the name (RFC 4703)" "${d:-none}"
    signed data-ddns-dc-srv-01 "$since" && ok "sent by the primary's D2 (key data-ddns-dc-srv-01)" \
                                        || bad "sent by the primary's D2 (key data-ddns-dc-srv-01)" "no such update in $NSP's log"
    signed data-ddns-dc-srv-02 "$since" && bad "the standby sent nothing for the primary's lease (HA lease update only)" "key data-ddns-dc-srv-02 in $NSP's log" \
                                        || ok "the standby sent nothing for the primary's lease (HA lease update only)"
    own=$(uv run --quiet python - <<'EOF_PY' 2>/dev/null
from executor import dns
zs = dns.zones("data"); own = dns.ddns_ownership("data", zones_=zs)["zones"]
prim = dns.control_addresses(dns.servers(zs))["primary"][1]; key = dns.tsig_key("data")
diffs = ddns = 0
for z in zs:
    live = dns.read_live(z.name, prim, key, owned=own.get(z.name))
    d = dns.diff(dns.intended(z), live["records"])
    diffs += len(d["add"]) + len(d["delete"]); ddns += live["ddns"]
print(diffs, ddns)
EOF_PY
)
    set -- ${own:-x x}
    [ "$1" = 0 ] && [ "${2:-0}" -ge 3 ] 2>/dev/null && ok "orchestrator dns's read: Nautobot's records unchanged, $2 DDNS records set aside" \
        || bad "orchestrator dns's read: Nautobot's records unchanged, DDNS records set aside" "${own:-PROBE-FAILED}"

    echo "DDNS update-policy (hidden primary)"
    got=$(upd data-ddns-dc-srv-01 "$FWD" "add vlan$VID.br1-rtr-01.$FWD 60 A 10.9.9.9")
    [ "$got" = REFUSED ] && ok "DDNS key refused on a router's name (vlan$VID.br1-rtr-01)" || bad "DDNS key refused on a router's name" "$got"
    got=$(upd data-ddns-dc-srv-02 "$REVZ" "add $GWPTR 60 PTR x.$FWD.")
    [ "$got" = REFUSED ] && ok "DDNS key refused on the gateway's PTR ($GWPTR)" || bad "DDNS key refused on the gateway's PTR" "$got"
    got=$(upd data-executor "$FWD" "delete $FQDN A")
    [ "$got" = REFUSED ] && ok "executor key refused on the client's name" || bad "executor key refused on the client's name" "$got"
    got=$(upd data-ddns-dc-srv-01 "$FWD" "add probe.dyn.$FWD 60 A 10.9.9.9")
    [ "$got" = NOERROR ] && ok "DDNS key accepted in the pool subdomain (the refusals are the policy)" \
                         || bad "DDNS key accepted in the pool subdomain" "$got"
    upd data-ddns-dc-srv-01 "$FWD" "delete probe.dyn.$FWD A" >/dev/null
    a=$(dns A "vlan$VID.br1-rtr-01.$FWD" "$NSPIP"); r=$(dns A "$FQDN" "$NSPIP")
    echo "$a" | grep -q 10.9.9.9 || [ "$a" = PROBE-FAILED ] || [ "$r" != "$RES" ] \
        && bad "nothing changed by the refused updates" "router A '$a', client A '$r'" \
        || ok "nothing changed by the refused updates"

    release
    [ "$(held "$P" "$PAPI")" = no ] && [ "$(held "$S" "$SAPI")" = no ] && ok "a release clears it on both" || bad "a release clears it on both"
    got=$(named absent) && ok "the release removes the name and PTR from both secondaries (${got} s)" \
                        || bad "the release removes the name and PTR from both secondaries" "$got"

    echo "Failover (primary stopped)"
    docker stop "$P" >/dev/null; t0=$(date +%s); s=""
    while [ $(( $(date +%s) - t0 )) -lt "$WAIT_DOWN" ]; do
        s=$(state "$S" "$SAPI"); [ "$s" = partner-down ] && break; sleep 3
    done
    took=$(( $(date +%s) - t0 ))
    [ "$s" = partner-down ] && ok "standby went partner-down ${took} s after the primary stopped" \
                            || bad "standby went partner-down within ${WAIT_DOWN} s" "state $s"
    since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    got=$(lease); [ "$got" = "$RES $SDATA" ] && ok "lease $RES from the standby ($SDATA)" || bad "lease $RES from the standby" "$got"
    got=$(named present) && ok "$FQDN on both secondaries ${got} s after the standby's lease" \
                         || bad "$FQDN on both secondaries after the standby's lease" "$got"
    signed data-ddns-dc-srv-02 "$since" && ok "sent by the standby's D2 (key data-ddns-dc-srv-02, across the cores)" \
                                        || bad "sent by the standby's D2 (key data-ddns-dc-srv-02)" "no such update in $NSP's log"
    release
    got=$(named absent) && ok "its release removes the name from both secondaries (${got} s)" \
                        || bad "its release removes the name from both secondaries" "$got"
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
