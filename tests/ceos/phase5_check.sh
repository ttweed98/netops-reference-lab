#!/bin/sh
# Read-only cEOS 4.34.0F check before Phase 5 builds anything (docs/02 §5, docs/04).
# Answers, per feature: does cEOS accept the line, write it as given (or in another
# form), or refuse it ("not supported on this hardware platform", as uRPF was)?
#   1. VLAN 1 suspended (ARST-RT-000260)
#   2. DHCP relay on a LAN gateway (ip helper-address; relay option 82)
#   3. DHCP snooping (ARST-L2-000090)
#   4. IP source guard (ARST-L2-000100)
#   5. ARP inspection (ARST-L2-000110)
#   6. RADIUS: two servers in VRF MGMT, a server group, source interface;
#      and RADIUS over TLS (RadSec, RFC 6614) with the LAB-SYSLOG client profile
#   7. 802.1X (ARST-L2-000020): global, on the host's trunk port, on an access port
#   8. DNS client lines (Phase 5 dns template) and hostname FQDN in syslog
# Run 2 (after reading DISA's L2S V2R3 in full) adds:
#   9. storm control on the host port (ARST-L2-000030), in pps and in percent
#  10. loop guard globally (ARST-L2-000070)
#  11. the STIG's own 802.1X port lines: reauthentication, single-host, quiet period,
#      and DOT1X logging (ARST-L2-000020 fix text)
#  12. IGMP snooping and spanning-tree mode as they are now (ARST-L2-000130, -000140)
# Accepted is not the same as working: anything accepted still needs a live test
# with a server and a client before the design relies on it.
# Method (same as audit_check.sh): each group in its own configuration session, its
# diff shown, then the session is ABORTED. One "exit" after a sub-mode that is not an
# interface (inside some sub-modes "abort" only discards that sub-mode's edits).
# A line accepted with no "%" error but absent from the diff is the EOS default.
# The running config is hashed before and after: the two hashes must match, and no
# chk- session may be left open. Nothing is written to flash. Keys are dummies.
# Usage (from the repo's top folder):  sh tests/ceos/phase5_check.sh [device]
set -u
DEV="${1:-br4-rtr-01}"
C="clab-netops-ref-$DEV"
OUT="/mnt/c/Users/tonyt/Downloads/${DEV}-phase5-check.txt"

cli() { docker exec "$C" Cli -p 15 -c "$1" 2>&1; }
hash_running() { cli "show running-config" | grep -v '^! Command:' | sha256sum | cut -c1-16; }

session() {
    echo "=================================================================="
    echo "### session $1"
    echo "=================================================================="
    cli "configure session chk-p5-$1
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

echo "### reference: VLAN 1 today (which ports carry it)"
cli "show vlan 1"
echo
echo "### reference: feature status commands (an 'Invalid input' here means no such feature)"
for c in "show dot1x" "show ip dhcp snooping" "show ip arp inspection" "show ip verify source" \
         "show ip dhcp relay" "show radius" "show storm-control" "show ip igmp snooping" \
         "show spanning-tree summary"; do
    echo "--- $c"
    cli "$c" | head -12
done
echo

session vlan1 "vlan 1
   state suspend
   exit"

session relay "interface Vlan10
   ip helper-address 10.0.30.10
   ip helper-address 10.0.31.11"

session relay-opt82 "ip dhcp relay information option"

session snooping "ip dhcp snooping
ip dhcp snooping vlan 10
ip dhcp snooping information option"

session source-guard "interface Ethernet3
   ip verify source"

session arp-inspection "ip arp inspection vlan 10
interface Ethernet3
   ip arp inspection trust"

session radius "radius-server host 10.255.100.81 vrf MGMT key 0 labdummykey0001
radius-server host 10.255.100.82 vrf MGMT key 0 labdummykey0001
aaa group server radius LAB-RADIUS
   server 10.255.100.81 vrf MGMT
   server 10.255.100.82 vrf MGMT
   exit
ip radius vrf MGMT source-interface Management0"

session radsec "radius-server host 10.255.100.81 vrf MGMT tls ssl-profile LAB-SYSLOG"

session dot1x-global "radius-server host 10.255.100.81 vrf MGMT key 0 labdummykey0001
aaa group server radius LAB-RADIUS
   server 10.255.100.81 vrf MGMT
   exit
aaa authentication dot1x default group LAB-RADIUS
dot1x system-auth-control"

session dot1x-trunk "interface Ethernet3
   dot1x pae authenticator
   dot1x port-control auto
   dot1x host-mode multi-host"

session dot1x-access "interface Ethernet4
   switchport access vlan 10
   dot1x pae authenticator
   dot1x port-control auto"

session dns-client "dns domain mgmt.netops.internal
ip name-server vrf MGMT 10.255.100.61
ip name-server vrf MGMT 10.255.100.62
logging format hostname fqdn"

session storm-pps "interface Ethernet3
   storm-control broadcast level pps 5000
   storm-control multicast level pps 5000
   storm-control unknown-unicast level pps 5000"

session storm-pct "interface Ethernet3
   storm-control broadcast level 1
   storm-control multicast level 1
   storm-control unknown-unicast level 1"

session loop-guard "spanning-tree guard loop default"

session dot1x-stig "logging level DOT1X informational
interface Ethernet3
   dot1x pae authenticator
   dot1x reauthentication
   dot1x port-control auto
   dot1x host-mode single-host
   dot1x timeout quiet-period 10"

AFTER=$(hash_running)
echo "### running-config hash AFTER:  $AFTER"
if [ "$BEFORE" = "$AFTER" ]; then
    echo "### RESULT: running config unchanged"
else
    echo "### RESULT: RUNNING CONFIG CHANGED - stop and report"
fi
echo "### sessions left open (expect none):"
cli "show configuration sessions" | grep -i "chk-p5" || echo "none"
} > "$OUT" 2>&1

echo "Wrote $OUT ($(wc -l < "$OUT") lines)"
tail -4 "$OUT"
