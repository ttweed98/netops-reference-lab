#!/bin/sh
# NetOps lab: udhcpc event script for one branch-host VLAN interface (docs/02 §5.13).
# Installed by the executor (executor/dhcp_hosts.py) as /usr/local/sbin/netops-udhcpc; one
# BusyBox udhcpc per eth1.<vid> runs it. The lease decides the address and the gateway (Kea,
# from Nautobot); this script only puts them in place:
#   address  on the VLAN interface
#   rule     from <address> lookup table 300+<vid>, priority 300+<vid>: traffic from this
#            VLAN's address leaves by this VLAN (renews, releases, pings, later DNS)
#   route    10.0.0.0/8 via the lease's router, in that table
#   main     10.0.0.0/8 via the lease's router in the main table, only on the interface named
#            in /run/netops-dhcp/main (VLAN 10)
# Never a default route: management keeps its default via eth0 (host-LAN rule, docs/01).
# /run/netops-dhcp/<interface>.lease is the record the executor reads:
#   <address> <prefix length> <router> <server id> <lease seconds> <unix time>
RUN=${NETOPS_DHCP_RUN:-/run/netops-dhcp}   # overridable only for the offline test
vid=${interface##*.}
table=$((300 + vid))     # 310-555 for VLANs 10-255: BusyBox ip refuses tables above 1023
rec=$RUN/$interface.lease
gw=${router%% *}

clear() {
    while ip rule del pref "$table" 2>/dev/null; do :; done
    ip -4 route flush table "$table" 2>/dev/null
    [ "$(cat "$RUN/main" 2>/dev/null)" = "$interface" ] && ip -4 route del 10.0.0.0/8 dev "$interface" 2>/dev/null
    ip -4 addr flush dev "$interface"
    rm -f "$rec"
}

case "$1" in
    deconfig|leasefail|nak)
        clear ;;
    bound|renew)
        old=$(cut -d' ' -f1 "$rec" 2>/dev/null)
        if [ "$1" = bound ] || [ "$old" != "$ip" ]; then
            clear
            ip -4 addr add "$ip/$mask" dev "$interface" || exit 1
        fi
        while ip rule del pref "$table" 2>/dev/null; do :; done
        ip rule add from "$ip" table "$table" pref "$table"
        ip -4 route replace 10.0.0.0/8 via "$gw" dev "$interface" table "$table"
        if [ "$(cat "$RUN/main" 2>/dev/null)" = "$interface" ]; then
            ip -4 route replace 10.0.0.0/8 via "$gw" dev "$interface"
        fi
        echo "$ip $mask $gw $serverid $lease $(date +%s)" > "$rec" ;;
esac
exit 0
