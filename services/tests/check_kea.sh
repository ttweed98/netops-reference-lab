#!/bin/sh
# Prove the Kea DHCP HA pair (docs/02 §5.11, step d) and its DDNS (§5.12, step e). Run from the
# repo's top folder after `python -m executor kea render`, `python -m executor dns render data`
# and `docker compose up -d kea-dc-srv-01 kea-dc-srv-02 d2-dc-srv-01 d2-dc-srv-02`:
#     sh services/tests/check_kea.sh
# Probes run inside the containers: the Kea API is asked over mutual TLS with each server's
# own certificate (also a Kea CA client certificate). The DHCP client is br1-host-01's own
# client on eth1.10 (docs/02 §5.13, started by `orchestrator hosts`): SIGUSR2 makes it release,
# SIGUSR1 makes it ask again, and it keeps running, so a lease proves the whole path: host ->
# br1 Vlan10 relay -> BGP -> the server -> back through the relay. Needs every branch host's
# clients running (`executor hosts --check` green); the check stops if br1-host-01's isn't.
# Checks:
#   health; HA from both sides (roles, hot-standby, partner in touch); the API refuses a
#   client with no certificate and one with a lab-CA certificate (a syslog receiver's);
#   the host's release clears the lease on both servers and its name from both secondaries;
#   asked again, it gets its reservation 10.1.10.10 from the primary and the lease is on both
#   servers (HA lease update).
# DDNS (§5.12): with the lease the client's name from Nautobot (eth1-10.br1-host-01.<zone>)
#   appears forward (A, DHCID) and reverse (PTR) on both secondaries, sent by the D2 of the
#   server that gave the lease (the primary's log names its key; the partner sends nothing);
#   orchestrator dns's read sees Nautobot's records unchanged and the DDNS records set aside;
#   the hidden primary refuses the DDNS key on a router's name and on a gateway's PTR and the
#   executor key on the client's name, and lets the DDNS key write in the pool subdomain (so
#   the refusals are the policy, not a broken key).
# Pool (§5.13 F6): a temporary second client on br1-host-01 eth1.10 with a client ID no
#   reservation holds gets an address in the pool (.128-.191) from the primary and the name
#   dhcp-<a-b-c-d>.dyn.<zone> on both secondaries; its release removes both. Its address sits
#   on eth1.10 as a /32 with a rule into VLAN 10's table only while it holds the lease.
# Failover with real clients (§5.13 F5): the primary is stopped; the standby goes
#   partner-down; every other branch-host lease (31) keeps its address and name meanwhile;
#   br1-host-01 eth1.10, released beforehand, gets its reservation from the standby, its
#   name sent with the standby's key; a forced renew (SIGUSR1) on br2-host-01 eth1.10 is
#   timed until the standby answers (the renew goes by unicast to the primary first);
#   the primary comes back, both return to hot-standby, both hold all 32 reservations, and
#   every branch-host VLAN is green again. The take-over, renew and return times are printed
#   (the failover timers are set from them, docs/02 §4.7).
# Leaves every host client bound (the two it used on the primary again), no pool lease, no
# probe record and no stopped container behind. A client's renewals and release go by
# unicast to the server that gave its lease, and in hot-standby the standby answers nothing
# (found 2026-12-06), so the check starts and ends with its clients on the primary. Unknown is never green: a probe that can't run is PROBE-FAILED, which no check accepts.
# Note: it stops and restarts kea-dc-srv-01 (DHCP is served by the standby meanwhile).
# Probe updates are signed inside the hidden primary's container with keys it already holds
# in tmpfs; no key leaves it or is printed.
set -u
P=netops-services-kea-dc-srv-01-1 S=netops-services-kea-dc-srv-02-1
R=services/kea/rendered
[ -s "$R/servers.txt" ] || { echo "no rendered Kea config: run python -m executor kea render" >&2; exit 2; }
set -- $(awk '$1 == "primary" {print $3, $4} $1 == "standby" {print $3, $4}' "$R/servers.txt")
PDATA=$1 PAPI=$2 SDATA=$3 SAPI=$4
HOST=clab-netops-ref-br1-host-01 VID=10 IFACE=eth1.10
RES=10.1.10.10                        # br1-host-01 eth1.10 in Nautobot, a reservation
RUN=/run/netops-dhcp                  # the host clients' records (executor/dhcp_hosts.py)
LEASE=$RUN/$IFACE.lease PIDF=$RUN/$IFACE.pid
HOST2=clab-netops-ref-br2-host-01     # the forced-renew client during the take-over
POOLCID=00$(printf 'check-kea/pool' | od -An -tx1 | tr -d ' \n')   # held by no reservation
PSCRIPT=/tmp/kchk-pool.sh PLEASE=/tmp/kchk-pool-lease PPIDF=/tmp/kchk-pool.pid
PPREF=299                             # the pool client's rule, ahead of VLAN 10's (310)
WAIT_LEASE=30 WAIT_RENEW=120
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
# lease: SIGUSR1 to the host's client (asks again after a release); waits for its lease
# record; prints "<address> <server>" or the reason
lease() {
    docker exec "$HOST" sh -c "kill -USR1 \$(cat $PIDF)" >/dev/null 2>&1 || { echo "no client (pid file $PIDF)"; return; }
    i=0
    while [ "$i" -lt "$WAIT_LEASE" ]; do
        got=$(docker exec "$HOST" cat "$LEASE" 2>/dev/null) && [ -n "$got" ] && { echo "$got" | awk '{print $1, $4}'; return; }
        sleep 1; i=$((i + 1))
    done
    echo "no lease within $WAIT_LEASE s"
}
# release: SIGUSR2 to the host's client: it unicasts a RELEASE from BOUND, its script
# (deconfig) removes the address, rule, routes and lease record, and it stays running,
# released, until SIGUSR1
release() {
    docker exec "$HOST" sh -c "kill -USR2 \$(cat $PIDF)" >/dev/null 2>&1
    i=0
    while [ "$i" -lt 10 ] && docker exec "$HOST" test -e "$LEASE" 2>/dev/null; do sleep 1; i=$((i + 1)); done
    sleep 1
}
# onprimary <container>: the host's eth1.10 client holds its lease from the primary afterwards.
# A client unicasts its renewals and its release to the server that gave the lease; after
# a take-over that is the standby, which in hot-standby answers nothing (found 2026-12-06),
# so the release may be ignored; the fresh request is a broadcast through the relay, which
# the primary answers. Prints "yes" or the server it holds the lease from.
onprimary() {
    f=/run/netops-dhcp/eth1.10.lease p=/run/netops-dhcp/eth1.10.pid
    if [ "$(docker exec "$1" cut -d' ' -f4 "$f" 2>/dev/null)" != "$PDATA" ]; then
        docker exec "$1" sh -c "kill -USR2 \$(cat $p)" >/dev/null 2>&1; sleep 3
        docker exec "$1" sh -c "kill -USR1 \$(cat $p)" >/dev/null 2>&1; i=0
        while [ "$i" -lt "$WAIT_LEASE" ] && [ "$(docker exec "$1" cut -d' ' -f4 "$f" 2>/dev/null)" != "$PDATA" ]; do sleep 1; i=$((i + 1)); done
    fi
    got=$(docker exec "$1" cut -d' ' -f4 "$f" 2>/dev/null)
    [ "$got" = "$PDATA" ] && echo yes || echo "${got:-no lease}"
}
# bound: the host's client holds a lease (its record exists)
bound() { docker exec "$HOST" test -s "$LEASE" 2>/dev/null; }
# vlans [skip]: "<green> <total> | <first problems>" over every branch-host VLAN, from the
# executor's own checks (lease = reservation, rule and routes, name and PTR on both
# secondaries); "<host>/<interface>" in skip is left out
vlans() {
    uv run --quiet python - "$@" <<'EOF_PY' 2>/dev/null || echo "PROBE-FAILED"
import sys
from executor import dhcp_hosts as d, hosts
skip, ctx = set(sys.argv[1:]), d.name_context()
good = total = 0
bad = []
for h in hosts.hosts(None):
    if not hosts.is_dhcp(h):
        continue
    st = d.read_state(h)
    names = {c["check"].split()[0]: c for c in d.name_checks(h, ctx)} if st.get("ok") else {}
    for v in h.vlans:
        if f"{h.name}/{v.iface}" in skip:
            continue
        total += 1
        wrong = d._vlan_problems(h, v, st)[0] if st.get("ok") else ["unreadable"]
        n = names.get(v.iface, {"status": "grey", "detail": "no name check"})
        if not wrong and n["status"] == "green":
            good += 1
        else:
            bad.append(f"{h.name} {v.iface}: {'; '.join(wrong) or n['detail']}")
print(good, total, "|", "; ".join(bad[:3]))
EOF_PY
}
# reservations <container> <api>: how many of the branch hosts' reservations (10.N.vid.10) the
# server holds as active leases
reservations() { api "$1" "$2" '{"command":"lease4-get-all"}' \
    '[.[0].arguments.leases[]? | select(.state == 0) | .["ip-address"] | split(".") | select(.[0] == "10" and .[1] != "0" and .[3] == "10")] | length'; }
# pool_* : the temporary pool client (F6) on the host's eth1.10, with its own script
pool_start() {
    docker exec -i "$HOST" sh -c "cat > $PSCRIPT && chmod 700 $PSCRIPT" <<EOF_SCRIPT
#!/bin/sh
# check_kea.sh's pool client: its address as a /32 on eth1.10 and a rule into VLAN 10's
# table, so its RELEASE leaves from that address by VLAN 10; never the host's own address
case "\$1" in
    deconfig) ip=\$(cut -d' ' -f1 $PLEASE 2>/dev/null)
              [ -n "\$ip" ] && { ip rule del pref $PPREF 2>/dev/null; ip -4 addr del "\$ip/32" dev "\$interface" 2>/dev/null; }
              rm -f $PLEASE ;;
    bound|renew) ip -4 addr add "\$ip/32" dev "\$interface" 2>/dev/null
              ip rule del pref $PPREF 2>/dev/null; ip rule add from "\$ip" table 310 pref $PPREF
              echo "\$ip \$serverid" > $PLEASE ;;
esac
exit 0
EOF_SCRIPT
    docker exec -d "$HOST" udhcpc -i "$IFACE" -f -R -n -t 4 -T 3 -C -x "0x3d:$POOLCID" -s "$PSCRIPT" -p "$PPIDF"
    i=0
    while [ "$i" -lt "$WAIT_LEASE" ]; do
        got=$(docker exec "$HOST" cat "$PLEASE" 2>/dev/null) && [ -n "$got" ] && { echo "$got"; return; }
        sleep 1; i=$((i + 1))
    done
    echo "no lease within $WAIT_LEASE s"
}
pool_stop() {
    docker exec "$HOST" sh -c "test -s $PPIDF && kill -TERM \$(cat $PPIDF)" >/dev/null 2>&1
    i=0
    while [ "$i" -lt 10 ] && docker exec "$HOST" test -e "$PLEASE" 2>/dev/null; do sleep 1; i=$((i + 1)); done
    sleep 1
}
# pool_held <container> <api> <address>: "yes" when the server holds an active lease on it
pool_held() { api "$1" "$2" "{\"command\":\"lease4-get\",\"arguments\":{\"ip-address\":\"$3\"}}" \
              'if .[0].result == 0 and .[0].arguments.state == 0 then "yes" else "no" end'; }
# dns <type> <name> <server>: dig +short from the data plane, or PROBE-FAILED
dns()   { docker exec "$NSQ" dig +time=2 +tries=1 +short "@$3" "$1" "$2" 2>/dev/null || echo PROBE-FAILED; }
# named <present|absent> [fqdn address]: wait until both secondaries answer the A and PTR as
# wanted (default: br1-host-01 eth1.10's name and reservation)
named() {
    n_fqdn=${2:-$FQDN} n_ip=${3:-$RES}
    n_ptr=$(echo "$n_ip" | awk -F. '{print $4"."$3"."$2"."$1".in-addr.arpa"}')
    t0=$(date +%s)
    while :; do
        good=yes
        for ip in $SECS; do
            a=$(dns A "$n_fqdn" "$ip"); r=$(dns PTR "$n_ptr" "$ip")
            if [ "$1" = present ]; then [ "$a" = "$n_ip" ] && [ "$r" = "$n_fqdn." ] || good=no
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
    pool_stop                                                  # releases, if still running
    docker exec "$HOST" rm -f "$PSCRIPT" "$PLEASE" "$PPIDF" >/dev/null 2>&1
    [ "$(docker inspect -f '{{.State.Running}}' "$P" 2>/dev/null)" = true ] || docker start "$P" >/dev/null 2>&1
    bound || lease >/dev/null                                  # the host's client asks again if left released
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

echo "Lease through br1's relay (br1-host-01's own client on $IFACE)"
if grep -q "\"ip-address\": \"$RES\"" "$R/kea-dhcp4-dc-srv-01.json" \
   && [ "$(docker exec "$HOST" sh -c "cat /proc/\$(cat $PIDF)/comm" 2>/dev/null)" = udhcpc ] && bound; then
    ok "br1-host-01's client runs on $IFACE and holds a lease; reservation $RES in the rendered config"
    got=$(onprimary "$HOST"); [ "$got" = yes ] && ok "its lease is from the primary, so its release reaches a server that answers" \
                                               || bad "br1-host-01 $IFACE holds its lease from the primary" "from $got"
    release
    [ "$(held "$P" "$PAPI")" = no ] && [ "$(held "$S" "$SAPI")" = no ] && ok "its release clears the lease on both servers" \
                                                                     || bad "its release clears the lease on both servers"
    got=$(named absent) && ok "the release removes the name and PTR from both secondaries (${got} s)" \
                        || bad "the release removes the name and PTR from both secondaries" "$got"
    since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    got=$(lease); [ "$got" = "$RES $PDATA" ] && ok "asked again: lease $RES from the primary ($PDATA)" || bad "lease $RES from the primary" "$got"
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


    echo "Pool (a client no reservation holds)"
    since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    set -- $(pool_start)
    PIP=${1:-none} PSRV=${2:-}
    case "$PIP" in
        10.1.10.12[89]|10.1.10.1[3-8][0-9]|10.1.10.19[01])
            [ "$PSRV" = "$PDATA" ] && ok "pool lease $PIP from the primary (pool .128-.191)" || bad "pool lease from the primary" "$PIP from $PSRV" ;;
        *) bad "pool lease in .128-.191" "$*" ;;
    esac
    PNAME="dhcp-$(echo "$PIP" | tr . -).dyn.$FWD"
    got=$(named present "$PNAME" "$PIP") && ok "$PNAME A and PTR on both secondaries ${got} s after the lease" \
                                         || bad "$PNAME A and PTR on both secondaries" "$got"
    pool_stop
    [ "$(pool_held "$P" "$PAPI" "$PIP")" = no ] && [ "$(pool_held "$S" "$SAPI" "$PIP")" = no ] \
        && ok "its release clears the pool lease on both servers" || bad "its release clears the pool lease on both servers"
    got=$(named absent "$PNAME" "$PIP") && ok "and removes its name and PTR from both secondaries (${got} s)" \
                                        || bad "its release removes its name and PTR" "$got"
    docker exec "$HOST" sh -c "ip -o -4 addr show dev $IFACE | grep -q ' $PIP/'; [ \$? -ne 0 ] && ! ip rule show | grep -q '^$PPREF:'" 2>/dev/null \
        && ok "nothing of the pool client left on br1-host-01" || bad "nothing of the pool client left on br1-host-01"

    echo "Failover with real clients (primary stopped)"
    release
    got=$(named absent) && ok "br1-host-01 $IFACE released first, so the standby's lease is a new one (${got} s)" \
                        || bad "br1-host-01 $IFACE released first" "$got"
    # br2-host-01 eth1.10 must hold its lease from the primary, or the forced renew below
    # would go to a live standby and prove nothing (an earlier run leaves it there)
    L2=/run/netops-dhcp/eth1.10.lease
    got=$(onprimary "$HOST2"); [ "$got" = yes ] && ok "br2-host-01 eth1.10 holds its lease from the primary before the take-over" \
                                                || bad "br2-host-01 eth1.10 holds its lease from the primary before the take-over" "from $got"
    docker stop "$P" >/dev/null; t0=$(date +%s); s=""
    while [ $(( $(date +%s) - t0 )) -lt "$WAIT_DOWN" ]; do
        s=$(state "$S" "$SAPI"); [ "$s" = partner-down ] && break; sleep 3
    done
    took=$(( $(date +%s) - t0 ))
    [ "$s" = partner-down ] && ok "standby went partner-down ${took} s after the primary stopped" \
                            || bad "standby went partner-down within ${WAIT_DOWN} s" "state $s"
    set -- $(vlans "br1-host-01/$IFACE")
    [ "${1:-x}" = "${2:-y}" ] && [ "${2:-0}" -gt 0 ] 2>/dev/null \
        && ok "every other branch-host lease kept its address and name during the take-over ($1 of $2)" \
        || bad "every other branch-host lease kept its address and name during the take-over" "$*"
    since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    got=$(lease); [ "$got" = "$RES $SDATA" ] && ok "lease $RES from the standby ($SDATA)" || bad "lease $RES from the standby" "$got"
    got=$(named present) && ok "$FQDN on both secondaries ${got} s after the standby's lease" \
                         || bad "$FQDN on both secondaries after the standby's lease" "$got"
    signed data-ddns-dc-srv-02 "$since" && ok "sent by the standby's D2 (key data-ddns-dc-srv-02, across the cores)" \
                                        || bad "sent by the standby's D2 (key data-ddns-dc-srv-02)" "no such update in $NSP's log"
    # a new lease record only: the record's own time (field 6, written by the host, which
    # shares this clock) must be from after the signal, so an old lease from the standby
    # (left by an earlier run) never counts
    t0=$(date +%s); srv="" at=0
    docker exec "$HOST2" sh -c "kill -USR1 \$(cat /run/netops-dhcp/eth1.10.pid)" >/dev/null 2>&1
    while [ $(( $(date +%s) - t0 )) -lt "$WAIT_RENEW" ]; do
        set -- $(docker exec "$HOST2" cat "$L2" 2>/dev/null) x x x x x 0
        srv=$4 at=$6
        [ "$srv" = "$SDATA" ] && [ "$at" -ge "$t0" ] 2>/dev/null && break; sleep 1
    done
    took=$(( $(date +%s) - t0 ))
    [ "$srv" = "$SDATA" ] && [ "$at" -ge "$t0" ] 2>/dev/null && ok "forced renew on br2-host-01 eth1.10 answered by the standby after ${took} s (unicast to the primary first)" \
                          || bad "forced renew on br2-host-01 eth1.10 answered by the standby within ${WAIT_RENEW} s" "server '${srv:-no lease}'"
    docker start "$P" >/dev/null; t0=$(date +%s); a="" b=""
    while [ $(( $(date +%s) - t0 )) -lt "$WAIT_BACK" ]; do
        a=$(state "$P" "$PAPI"); b=$(state "$S" "$SAPI")
        [ "$a" = hot-standby ] && [ "$b" = hot-standby ] && break; sleep 3
    done
    took=$(( $(date +%s) - t0 ))
    [ "$a" = hot-standby ] && [ "$b" = hot-standby ] && ok "both back in hot-standby ${took} s after the primary started" \
        || bad "both back in hot-standby within ${WAIT_BACK} s" "primary $a, standby $b"
    a=$(onprimary "$HOST"); b=$(onprimary "$HOST2")
    [ "$a" = yes ] && [ "$b" = yes ] && ok "br1-host-01 and br2-host-01 eth1.10 back on the primary (their renewals reach a server that answers)" \
                                     || bad "br1-host-01 and br2-host-01 eth1.10 back on the primary" "br1 from $a, br2 from $b"
    sleep 2
    a=$(reservations "$P" "$PAPI"); b=$(reservations "$S" "$SAPI")
    [ "$a" = 32 ] && [ "$b" = 32 ] && ok "both hold all 32 branch-host reservations as leases" \
                                   || bad "both hold all 32 branch-host reservations as leases" "primary $a, standby $b"
    set -- $(vlans)
    [ "${1:-x}" = "${2:-y}" ] && [ "${2:-0}" -gt 0 ] 2>/dev/null && ok "every branch-host VLAN green again ($1 of $2)" \
                                                            || bad "every branch-host VLAN green again" "$*"
else
    bad "br1-host-01's client on $IFACE" "not running or holding no lease: run executor hosts --check, then orchestrator hosts br1-host-01"
fi

echo
[ "$fails" -eq 0 ] && { echo "All checks passed."; exit 0; } || { echo "$fails check(s) FAILED."; exit 1; }
