#!/bin/sh
# Capture EOS's canonical running-config ORDER for the full v1 feature set,
# WITHOUT changing the device (design doc §4.5, template rule 2).
#
# Enters every template feature in ONE configuration session, prints
# "show session-config" (the whole candidate config, in the order EOS writes
# it), then ABORTS. The running config is hashed before and after: the two
# hashes must match. The main template lays its sections out in this order, so
# intended config reads like "show running-config" and compliance shows only
# real drift.
#
# Lines come from tests/ceos/syntax_check.sh (already proven on 4.34.0F).
# All secret values are dummies. Output goes to Downloads for review.
# Usage (from the repo's top folder):
#   sh tests/ceos/canonical_order.sh br1-rtr-01    # branch feature set
#   sh tests/ceos/canonical_order.sh dc-core-01    # core feature set
set -u
DEV="${1:-br1-rtr-01}"
C="clab-netops-ref-$DEV"
OUT="/mnt/c/Users/tonyt/Downloads/${DEV}-canonical.txt"
DUMMY_HASH=$(printf '%s' 'dummy-not-a-real-password' | openssl passwd -6 -stdin)

cli() { docker exec "$C" Cli -p 15 -c "$1" 2>&1; }
hash_running() { cli "show running-config" | grep -v '^! Command:' | sha256sum | cut -c1-16; }

# Lines every router gets: management plane, AAA, NTP, login, DNS client.
COMMON="no username admin
username breakglass privilege 15 role network-admin secret sha512 $DUMMY_HASH
tacacs-server key 0 DummyTacacsKey123
tacacs-server timeout 5
tacacs-server host 10.255.100.21 vrf MGMT
tacacs-server host 10.255.100.22 vrf MGMT
ip tacacs vrf MGMT source-interface Management0
aaa group server tacacs+ LAB-TACACS
   server 10.255.100.21 vrf MGMT
   server 10.255.100.22 vrf MGMT
aaa authentication login default group LAB-TACACS local
aaa authorization exec default group LAB-TACACS local
aaa authorization commands all default group LAB-TACACS local
aaa accounting exec default start-stop group LAB-TACACS
aaa accounting commands all default start-stop group LAB-TACACS
aaa authentication policy lockout failure 3 duration 900
ntp authentication-key 1 sha1 0 DummyNtpKey123
ntp trusted-key 1
ntp authenticate
ntp server vrf MGMT 10.255.100.31 iburst key 1 source Management0
ntp server vrf MGMT 10.255.100.32 iburst key 1 source Management0
banner login
AUTHORIZED USE ONLY
This device is part of the NetOps Reference Lab.
EOF
no snmp-server
ip name-server vrf MGMT 10.255.100.61
ip name-server vrf MGMT 10.255.100.62
dns domain mgmt.netops.internal
ip domain lookup vrf MGMT source-interface Management0
ip access-list standard MGMT-ACCESS
   10 permit 10.255.100.0/24
   20 permit host 10.255.255.254
management ssh
   ip access-group MGMT-ACCESS vrf MGMT in
   idle-timeout 5
   shutdown
   vrf MGMT
      no shutdown
management console
   idle-timeout 5
management security
   ssl profile LAB-MGMT
      tls versions 1.2 1.3
      certificate mgmt.crt key mgmt.key
management api http-commands
   protocol https ssl profile LAB-MGMT
   no protocol http
   vrf MGMT
      no shutdown
management api gnmi
   transport grpc default
      vrf MGMT
      ip access-group MGMT-ACCESS
      ssl profile LAB-MGMT
no management api netconf
interface Management0
   no lldp transmit
   no lldp receive
ip routing
vlan 998
   name PARKING
vlan 999
   name NATIVE"

case "$DEV" in
  br*)
ROLE="ip access-list CP-ACL
   10 permit icmp any any
   20 permit ip any any tracked
   30 permit tcp 10.1.1.0/31 any eq bgp
   40 permit tcp 10.1.1.0/31 eq bgp any
   50 permit udp 10.1.1.0/31 any eq bfd ttl eq 255
   60 permit udp 10.1.1.0/31 any eq bfd-echo ttl eq 254
   70 permit tcp 10.255.100.0/24 any eq ssh
   80 permit tcp host 10.255.255.254 any eq ssh
   90 permit tcp 10.255.100.0/24 any eq https
   100 permit tcp 10.255.100.0/24 any eq gnmi
   110 permit udp host 10.255.100.31 eq ntp any
   120 permit udp host 10.255.100.32 eq ntp any
   130 permit udp any any eq bootps bootpc
system control-plane
   ip access-group CP-ACL in
   ip access-group CP-ACL vrf MGMT in
vlan 10
   name DATA
vlan 20
   name PRINTERS
interface Ethernet1
   description to dc-core-01 Ethernet1
   no switchport
   ip address 10.1.1.1/31
interface Ethernet2
   description to dc-core-02 Ethernet1
   no switchport
   ip address 10.1.1.3/31
interface Ethernet3
   description to br1-host-01 eth1 (trunk)
   switchport mode trunk
   switchport trunk native vlan 999
   switchport trunk allowed vlan 10,20
interface Ethernet4
   description unused
   shutdown
   switchport access vlan 998
interface Loopback0
   description Router ID
   ip address 10.1.0.1/32
interface Vlan10
   description DATA gateway
   ip address 10.1.10.1/24
   ip helper-address 10.0.30.10
interface Vlan20
   description PRINTERS gateway
   ip address 10.1.20.1/24
ip prefix-list PL-DEFAULT seq 10 permit 0.0.0.0/0
ip prefix-list PL-BR1-OWN seq 10 permit 10.1.0.0/16
ip route 10.1.0.0/16 Null0
route-map RM-CORE-IN permit 10
   match ip address prefix-list PL-DEFAULT
route-map RM-CORE-OUT permit 10
   match ip address prefix-list PL-BR1-OWN
router bgp 65001
   router-id 10.1.0.1
   no bgp default ipv4-unicast
   bgp missing-policy direction in action deny
   bgp missing-policy direction out action deny
   maximum-paths 2
   neighbor 10.1.1.0 remote-as 65000
   neighbor 10.1.1.0 bfd
   neighbor 10.1.1.0 description dc-core-01
   neighbor 10.1.1.0 ttl maximum-hops 1
   neighbor 10.1.1.0 route-map RM-CORE-IN in
   neighbor 10.1.1.0 route-map RM-CORE-OUT out
   neighbor 10.1.1.0 password 0 DummyBgpKey123
   neighbor 10.1.1.0 maximum-routes 10 warning-limit 75 percent
   neighbor 10.1.1.2 remote-as 65000
   neighbor 10.1.1.2 bfd
   neighbor 10.1.1.2 description dc-core-02
   neighbor 10.1.1.2 ttl maximum-hops 1
   neighbor 10.1.1.2 route-map RM-CORE-IN in
   neighbor 10.1.1.2 route-map RM-CORE-OUT out
   neighbor 10.1.1.2 password 0 DummyBgpKey123
   neighbor 10.1.1.2 maximum-routes 10 warning-limit 75 percent
   address-family ipv4
      neighbor 10.1.1.0 activate
      neighbor 10.1.1.2 activate
      network 10.1.0.0/16" ;;
  dc*)
ROLE="ip access-list CP-ACL
   10 permit icmp any any
   20 permit ip any any tracked
   30 permit tcp 10.1.1.0/31 any eq bgp
   40 permit tcp 10.1.1.0/31 eq bgp any
   50 permit tcp host 10.0.0.2 any eq bgp
   60 permit tcp host 10.0.0.2 eq bgp any
   70 permit udp 10.1.1.0/31 any eq bfd ttl eq 255
   80 permit tcp 10.255.100.0/24 any eq ssh
   90 permit udp any any eq bootps bootpc
system control-plane
   ip access-group CP-ACL in
   ip access-group CP-ACL vrf MGMT in
vlan 30
   name SERVERS
interface Ethernet1
   description to br1-rtr-01 Ethernet1
   no switchport
   ip address 10.1.1.0/31
interface Ethernet5
   description reserved for br5-rtr-01 (not in service)
   shutdown
   switchport access vlan 998
interface Ethernet6
   description to dc-core-02 Ethernet6
   no switchport
   ip address 10.0.1.0/31
interface Ethernet7
   description to dc-srv-01 eth1
   switchport access vlan 30
interface Loopback0
   description Router ID
   ip address 10.0.0.1/32
interface Vlan30
   description SERVERS gateway
   ip address 10.0.30.1/24
ip prefix-list PL-DEFAULT seq 10 permit 0.0.0.0/0
ip prefix-list PL-BR1-IN seq 10 permit 10.1.0.0/16 le 24
ip prefix-list PL-IBGP seq 10 permit 10.1.0.0/16 le 24
ip prefix-list PL-IBGP seq 60 permit 10.0.0.0/16 ge 24 le 24
ip route 10.0.0.2/32 10.0.1.1
route-map RM-BR1-IN permit 10
   match ip address prefix-list PL-BR1-IN
   set community 65000:1
route-map RM-BRANCH-OUT permit 10
   match ip address prefix-list PL-DEFAULT
route-map RM-IBGP permit 10
   match ip address prefix-list PL-IBGP
router bgp 65000
   router-id 10.0.0.1
   no bgp default ipv4-unicast
   bgp missing-policy direction in action deny
   bgp missing-policy direction out action deny
   neighbor 10.0.0.2 remote-as 65000
   neighbor 10.0.0.2 next-hop-self
   neighbor 10.0.0.2 update-source Loopback0
   neighbor 10.0.0.2 description dc-core-02
   neighbor 10.0.0.2 route-map RM-IBGP in
   neighbor 10.0.0.2 route-map RM-IBGP out
   neighbor 10.0.0.2 password 0 DummyIbgpKey123
   neighbor 10.0.0.2 send-community
   neighbor 10.0.0.2 maximum-routes 16 warning-limit 75 percent
   neighbor 10.1.1.1 remote-as 65001
   neighbor 10.1.1.1 bfd
   neighbor 10.1.1.1 description br1-rtr-01
   neighbor 10.1.1.1 ttl maximum-hops 1
   neighbor 10.1.1.1 route-map RM-BR1-IN in
   neighbor 10.1.1.1 route-map RM-BRANCH-OUT out
   neighbor 10.1.1.1 password 0 DummyBgpKey123
   neighbor 10.1.1.1 default-originate
   neighbor 10.1.1.1 maximum-routes 10 warning-limit 75 percent
   address-family ipv4
      neighbor 10.0.0.2 activate
      neighbor 10.1.1.1 activate
      network 10.0.30.0/24" ;;
  *) echo "usage: sh tests/ceos/canonical_order.sh br1-rtr-01|dc-core-01" >&2; exit 2 ;;
esac

{
echo "### device $DEV"
BEFORE=$(hash_running)
echo "### running-config hash BEFORE: $BEFORE"
echo
SESSION=$(cli "configure session canon
$COMMON
$ROLE
show session-config
abort")
echo "### errors while entering the lines (should be none):"
printf '%s\n' "$SESSION" | grep -n "% " || echo "(none)"
echo
echo "### show session-config (EOS canonical order; everything the session printed):"
printf '%s\n' "$SESSION"
echo
echo "### configuration sessions left behind (should be none pending):"
cli "show configuration sessions"
AFTER=$(hash_running)
echo
echo "### running-config hash AFTER:  $AFTER"
[ "$BEFORE" = "$AFTER" ] && echo "### UNCHANGED: running config identical before and after" \
                         || echo "### WARNING: running config CHANGED"
} > "$OUT"

echo "wrote $OUT"
grep -E "^### (running-config hash|UNCHANGED|WARNING)" "$OUT"
