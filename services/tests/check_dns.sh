#!/bin/sh
# Prove the management-plane DNS (docs/02 §5.3, §5.10; NIST SP 800-81r3). Run from the
# repo's top folder after `docker compose up -d` in services/:
#     sh services/tests/check_dns.sh
# Probes run inside the name-server containers (dig and nsupdate come with the image).
# Checks, on the hidden primary .60 and both secondaries .61/.62:
#   health, SOA for every zone on every server, equal SOA serials, the NS set is the two
#   secondaries only, recursion refused, version hidden, zone transfer refused without
#   a key everywhere, secondaries refuse transfers even with the transfer key, the
#   primary allows one with it, an unsigned update is refused; then the primary is
#   stopped: both secondaries keep answering, and the primary comes back healthy.
# Prints no key. Note: it stops and restarts ns-mgmt-pri.
set -u
P=netops-services-ns-mgmt-pri-1
S1=netops-services-ns-mgmt-01-1
S2=netops-services-ns-mgmt-02-1
PRI=10.255.100.60
SECS="10.255.100.61 10.255.100.62"
ZONES=$(cat services/dns/rendered/mgmt/zones.txt 2>/dev/null) || { echo "no rendered zones: run python -m executor dns render" >&2; exit 2; }
FWD=$(echo "$ZONES" | grep -v in-addr.arpa | head -1)
fails=0
ok()   { echo "  PASS  $1"; }
bad()  { echo "  FAIL  $1${2:+ ($2)}"; fails=$((fails + 1)); }
# A query from ns-mgmt-01. If the probe itself cannot run (container stopped), the
# output is the word PROBE-FAILED, which no check accepts: unknown is never green.
q()    { docker exec "$S1" dig +time=2 +tries=1 "$@" 2>/dev/null || echo PROBE-FAILED; }
key()  { docker exec "$1" sh -c 'sed -n "s/.*key \"\([^\"]*xfr\)\".*algorithm \([^;]*\);.*secret \"\([^\"]*\)\".*/\2:\1:\3/p" /run/named/keys.conf'; }
health() { docker inspect -f '{{.State.Health.Status}}' "$1" 2>/dev/null; }

echo "Health"
for c in $P $S1 $S2; do
    h=$(health "$c"); [ "$h" = healthy ] && ok "$c healthy" || bad "$c healthy" "${h:-not running}"
done
if [ "$(health "$S1")" != healthy ]; then
    echo "  ns-mgmt-01 runs every probe and is not healthy: nothing else can be checked"
    echo; echo "$fails check(s) FAILED."; exit 1
fi

echo "Answers"
for z in $ZONES; do
    serials=""
    for ip in $PRI $SECS; do
        soa=$(q +short @"$ip" SOA "$z" | grep -E '^[^ ]+\. [^ ]+\. [0-9]+ ')
        [ -n "$soa" ] && ok "$ip answers SOA $z" || bad "$ip answers SOA $z" "no answer"
        serials="$serials $(echo "${soa:-none}" | awk '{print $3}')"
    done
    [ "$(echo $serials | tr ' ' '\n' | sort -u | wc -l)" -eq 1 ] && ! echo "$serials" | grep -qw none && ok "$z serial equal on all three ($(echo $serials | cut -d' ' -f1))" \
        || bad "$z serial equal on all three" "$serials"
    ns=$(q +short @10.255.100.61 NS "$z" | sort | tr '\n' ' ')
    [ "$ns" = "ns-mgmt-01.$FWD. ns-mgmt-02.$FWD. " ] && ok "$z NS set is the two secondaries" || bad "$z NS set is the two secondaries" "$ns"
done

echo "Hardening"
for ip in $PRI $SECS; do
    st=$(q @"$ip" example.com A | sed -n 's/.*status: \([A-Z]*\).*/\1/p')
    [ "$st" = REFUSED ] && ok "$ip refuses recursion (example.com: REFUSED)" || bad "$ip refuses recursion" "status $st"
    v=$(q +short @"$ip" CH TXT version.bind)
    [ "$v" = '"not disclosed"' ] && ok "$ip hides its version" || bad "$ip hides its version" "$v"
    x=$(q @"$ip" AXFR "$FWD" | grep -c "Transfer failed")
    [ "$x" -ge 1 ] && ok "$ip refuses a zone transfer without a key" || bad "$ip refuses a zone transfer without a key"
done
K=$(key "$S2")
x=$(docker exec "$S2" dig +time=2 +tries=1 -y "$K" @10.255.100.61 AXFR "$FWD" 2>&1 | grep -c "Transfer failed")
[ "$x" -ge 1 ] && ok "a secondary refuses transfers even with the transfer key" || bad "a secondary refuses transfers even with the transfer key"
n=$(docker exec "$S2" dig +time=2 +tries=1 -y "$K" @$PRI AXFR "$FWD" 2>&1 | grep -c "IN[[:space:]]*SOA")
[ "$n" -ge 2 ] && ok "the primary allows a transfer signed with the transfer key" || bad "the primary allows a transfer signed with the transfer key" "$n SOA lines"
unset K
st=$(printf 'server %s\nzone %s\nupdate add check-unsigned.%s 60 A 10.255.0.250\nsend\n' "$PRI" "$FWD" "$FWD" \
    | docker exec -i "$S1" nsupdate 2>&1 | sed -n 's/.*status: \([A-Z]*\).*/\1/p; s/.*update failed: \([A-Z]*\).*/\1/p' | head -1)
[ "$st" = REFUSED ] && ok "the primary refuses an unsigned update" || bad "the primary refuses an unsigned update" "${st:-no status}"
[ "$(q +short @$PRI A check-unsigned.$FWD)" = "" ] && ok "nothing was added by it" || bad "nothing was added by it"

echo "Primary down"
docker stop "$P" >/dev/null
for ip in $SECS; do
    [ -n "$(q +short @"$ip" SOA "$FWD" | grep -E '^[^ ]+\. [^ ]+\. [0-9]+ ')" ] && ok "$ip still answers with the primary stopped" || bad "$ip still answers with the primary stopped"
done
docker start "$P" >/dev/null
i=0; while [ "$(health "$P")" != healthy ] && [ $i -lt 30 ]; do sleep 2; i=$((i + 1)); done
[ "$(health "$P")" = healthy ] && ok "the primary is healthy again after $((i * 2)) s" || bad "the primary is healthy again" "$(health "$P")"

echo
[ $fails -eq 0 ] && echo "All checks passed." || echo "$fails check(s) FAILED."
[ $fails -eq 0 ]
