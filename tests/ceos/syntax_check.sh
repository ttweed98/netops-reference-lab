#!/bin/sh
# Verify EOS syntax for every template feature on a real cEOS 4.34.0F device,
# WITHOUT changing it (design doc §4.11). Each feature is entered in its own
# configuration session, its diff is shown, and the session is ABORTED.
# The running config is hashed before and after: the two hashes must match.
#
# All secret values are dummies. Output goes to Downloads for review.
# Usage (from the repo's top folder):  sh tests/ceos/syntax_check.sh [device]
set -u
DEV="${1:-br1-rtr-01}"
C="clab-netops-ref-$DEV"
OUT="/mnt/c/Users/tonyt/Downloads/${DEV}-syntax.txt"
DUMMY_HASH=$(printf '%s' 'dummy-not-a-real-password' | openssl passwd -6 -stdin)

cli() { docker exec "$C" Cli -p 15 -c "$1" 2>&1; }
hash_running() { cli "show running-config" | grep -v '^! Command:' | sha256sum | cut -c1-16; }

# session NAME BODY: enter BODY in session NAME, show the diff, abort.
session() {
    echo "=================================================================="
    echo "### session $1"
    echo "=================================================================="
    cli "configure session chk-$1
$2
show session-config diffs
abort"
    echo
}

{
echo "### device $DEV"
BEFORE=$(hash_running)
echo "### running-config hash BEFORE: $BEFORE"
echo

echo "### reference: Arista's built-in control-plane ACL"
cli "show ip access-lists default-control-plane-acl"
echo
echo "### reference: control-plane, ssh and console settings"
cli "show running-config all section system control-plane"
cli "show running-config all section management ssh"
cli "show running-config all section management console"
echo

session mgmt "ip routing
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
management api http-commands
   protocol https
   no protocol http
   vrf MGMT
      no shutdown
management api gnmi
   transport grpc default
      vrf MGMT
      ip access-group MGMT-ACCESS
no management api netconf
management security
   ssl profile LAB-MGMT
      tls versions 1.2 1.3
interface Management0
   no lldp transmit
   no lldp receive"

session aaa "tacacs-server key 0 DummyTacacsKey123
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
username breakglass privilege 15 role network-admin secret sha512 $DUMMY_HASH
no username admin"

session ntp "ntp authentication-key 1 sha1 0 DummyNtpKey123
ntp trusted-key 1
ntp authenticate
ntp server vrf MGMT 10.255.100.31 iburst key 1 source Management0
ntp server vrf MGMT 10.255.100.32 iburst key 1 source Management0
clock timezone UTC"

session login "banner login
AUTHORIZED USE ONLY
This device is part of the NetOps Reference Lab.
EOF
no snmp-server"

session dns "ip name-server vrf MGMT 10.255.100.61
ip name-server vrf MGMT 10.255.100.62
dns domain mgmt.netops.internal
ip domain lookup vrf MGMT source-interface Management0"

session interfaces "vlan 10
   name DATA
vlan 998
   name PARKING
vlan 999
   name NATIVE
interface Ethernet1
   description to dc-core-01 Ethernet1
   no switchport
   ip address 192.0.2.1/31
   bfd interval 300 min-rx 300 multiplier 3
interface Ethernet2
   description unused - parked
   switchport mode access
   switchport access vlan 998
   shutdown
interface Ethernet3
   description to br1-host-01 eth1
   switchport mode trunk
   switchport trunk native vlan 999
   switchport trunk allowed vlan 10,20,30,40,50,60,100,200
interface Vlan10
   description DATA
   ip address 10.1.10.1/24
   ip helper-address 10.0.30.10
   ip helper-address 10.0.31.10
interface Loopback0
   ip address 10.1.0.1/32"

session bgp "ip routing
ip prefix-list PL-BR1-OUT seq 10 permit 10.1.0.0/16 le 32
ip prefix-list PL-CORE-IN seq 10 permit 10.0.0.0/8 le 32
route-map RM-BR1-OUT permit 10
   match ip address prefix-list PL-BR1-OUT
ip access-list CP-ACL-TEST
   10 permit tcp 192.0.2.0/31 any eq bgp
   20 permit tcp 192.0.2.0/31 eq bgp any
router bgp 65001
   router-id 10.1.0.1
   maximum-paths 2
   neighbor 192.0.2.0 remote-as 65000
   neighbor 192.0.2.0 description dc-core-01
   neighbor 192.0.2.0 password 0 DummyBgpKey123
   neighbor 192.0.2.0 ttl maximum-hops 1
   neighbor 192.0.2.0 maximum-routes 1000
   neighbor 192.0.2.0 bfd
   neighbor 192.0.2.0 route-map RM-BR1-OUT out
   neighbor 192.0.2.0 next-hop-self
   network 10.1.0.1/32"

echo "=================================================================="
echo "### exec: on-device key + CSR (test files are deleted afterwards)"
echo "=================================================================="
cli "security pki key generate rsa 2048 chk-mgmt.key"
cli "security pki certificate generate signing-request key chk-mgmt.key parameters common-name $DEV subject-alternative-name ip $(cli 'show interfaces Management0' | sed -n 's/.*Internet address is \([0-9.]*\)\/.*/\1/p') dns $DEV.mgmt.netops.internal"
cli "dir sslkey:"
cli "delete sslkey:chk-mgmt.key"
cli "dir sslkey:"
echo

session tls "management security
   ssl profile LAB-MGMT
      tls versions 1.2 1.3
      certificate mgmt.crt key mgmt.key
management api http-commands
   protocol https ssl profile LAB-MGMT
management api gnmi
   transport grpc default
      ssl profile LAB-MGMT"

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
grep -c "% " "$OUT" | sed 's/^/error or warning lines: /'
