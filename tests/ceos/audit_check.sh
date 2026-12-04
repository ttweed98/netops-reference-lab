#!/bin/sh
# Read-only cEOS 4.34.0F check for the STIG audit (docs/04-stig-audit.md).
# Answers four questions before any template change:
#   1. Which SSH ciphers/MACs EOS uses by default (ARST-ND-000690/000700/000470)
#   2. Whether zero-touch provisioning is active (ARST-RT-000490)
#   3. Whether directed broadcast and proxy ARP are already off (ARST-RT-000520/000640)
#   4. Whether cEOS accepts the proposed lines: SSH crypto, session limit,
#      password length, entropy, login logging, syslog, ACL logging, fragments,
#      uRPF, root guard and BPDU guard
# Run 2 adds: the narrowed SSH lines, the anti-spoofing ACL on a LAN gateway
# (cEOS has no uRPF), and 'exit' after each ACL so 'abort' ends the session
# (inside an ACL, 'abort' only discards that ACL's edits).
# Method (same as syntax_check.sh): each group is entered in its own
# configuration session, its diff is shown, and the session is ABORTED.
# A line accepted with no "%" error but absent from the diff is the EOS default.
# The running config is hashed before and after: the two hashes must match.
# Nothing is written to flash. All secret values are dummies.
# Usage (from the repo's top folder):  sh tests/ceos/audit_check.sh [device]
set -u
DEV="${1:-br1-rtr-01}"
C="clab-netops-ref-$DEV"
OUT="/mnt/c/Users/tonyt/Downloads/${DEV}-audit-check.txt"

cli() { docker exec "$C" Cli -p 15 -c "$1" 2>&1; }
hash_running() { cli "show running-config" | grep -v '^! Command:' | sha256sum | cut -c1-16; }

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

echo "### reference: EOS version (ARST-ND-000860)"
cli "show version" | grep -i -E "software image version|architecture"
echo
echo "### reference 1: SSH defaults"
cli "show running-config all section management ssh"
cli "show management ssh"
echo
echo "### reference 1: management security defaults"
cli "show running-config all section management security"
echo
echo "### reference 2: zero-touch provisioning state (read only; nothing is disabled)"
cli "show zerotouch"
echo
echo "### reference: current logging settings"
cli "show running-config all section logging"
cli "show logging" | head -20
echo

session ssh-crypto "management ssh
   key-exchange ecdh-sha2-nistp521 ecdh-sha2-nistp384 ecdh-sha2-nistp256
   mac hmac-sha2-512-etm@openssh.com hmac-sha2-256-etm@openssh.com hmac-sha2-512 hmac-sha2-256
   hostkey server ecdsa-nistp521 rsa
   connection limit 5
   fips restrictions"

session password "management security
   password minimum length 15"

session entropy-hw "management security
   entropy source hardware"

session entropy-haveged "management security
   entropy source haveged"

session aaa-log "tacacs-server host 10.255.100.21 vrf MGMT
aaa group server tacacs+ LAB-TACACS
   server 10.255.100.21 vrf MGMT
aaa authentication policy on-success log
aaa authentication policy on-failure log
aaa accounting system default start-stop group LAB-TACACS"

session syslog "logging buffered 32000 informational
logging trap informational
logging format timestamp high-resolution
logging vrf MGMT host 10.255.100.71
logging vrf MGMT host 10.255.100.72
logging vrf MGMT source-interface Management0"

session acl-log "ip access-list CP-ACL
   5 deny ip any any fragments
   10 permit icmp any any
   1000 deny ip any any log
   exit
ip access-list standard MGMT-ACCESS
   10 permit 10.255.100.0/24
   1000 deny any log
   exit"

session l3-defaults "ip routing
vlan 10
   name DATA
interface Vlan10
   ip address 10.1.10.1/24
   no ip directed-broadcast
   no ip proxy-arp
   ip verify unicast source reachable-via rx"

session antispoof "ip routing
vlan 10
   name DATA
ip access-list LAN-VLAN10-IN
   10 permit ip 10.1.10.0/24 any
   20 permit udp host 0.0.0.0 eq bootpc host 255.255.255.255 eq bootps
   1000 deny ip any any log
   exit
interface Vlan10
   ip address 10.1.10.1/24
   ip access-group LAN-VLAN10-IN in"

session l2-guard "vlan 10
   name DATA
interface Ethernet3
   switchport trunk native vlan 999
   switchport trunk allowed vlan 10
   switchport mode trunk
   spanning-tree portfast
   spanning-tree bpduguard enable
   spanning-tree guard root"

AFTER=$(hash_running)
echo "### running-config hash AFTER:  $AFTER"
if [ "$BEFORE" = "$AFTER" ]; then
    echo "### RESULT: running config unchanged"
else
    echo "### RESULT: RUNNING CONFIG CHANGED - stop and report"
fi
echo "### sessions left open (expect none):"
cli "show configuration sessions" | grep -i "chk-" || echo "none"
} > "$OUT" 2>&1

echo "Wrote $OUT ($(wc -l < "$OUT") lines)"
tail -4 "$OUT"
