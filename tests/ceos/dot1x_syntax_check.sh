#!/bin/sh
# Read-only cEOS check of the exact 802.1X router lines before the live proof (docs/02 §5.16,
# step h5, R6). phase5_check.sh (h1) proved RadSec on one `radius-server host` line and 802.1X on
# a server group of plain UDP servers. Open until this runs:
#   1. the CLI help for the RadSec host line and for a server-group member (which keywords exist)
#   2. SSL profile LAB-RADIUS: the router certificate and key, the lab root as trust, the chain
#   3. two RadSec hosts with that profile
#   4. a server group of those two, member lines as written (with and without `tls`)
#   5. everything together on Ethernet3 with the STIG's port lines: the full R6 set
# Method (as phase5_check.sh): each group in its own configuration session, its diff shown,
# then ABORTED. The running config is hashed before and after: the two must match, and no
# chk- session may be left open. Nothing is written to flash; no secret is used (RadSec has none).
# Usage (from the repo's top folder):  sh tests/ceos/dot1x_syntax_check.sh [device, default br3-rtr-01]
set -u
DEV="${1:-br3-rtr-01}"
C="clab-netops-ref-$DEV"
OUT="/mnt/c/Users/tonyt/Downloads/${DEV}-dot1x-syntax-check.txt"
R1=10.255.100.81
R2=10.255.100.82

cli() { docker exec "$C" Cli -p 15 -c "$1" 2>&1; }
hash_running() { cli "show running-config" | grep -v '^! Command:' | sha256sum | cut -c1-16; }

session() {
    echo "=================================================================="
    echo "### session $1"
    echo "=================================================================="
    cli "configure session chk-dot1x-$1
$2
show session-config diffs
abort"
    echo
}

PROFILE="management security
   ssl profile LAB-RADIUS
      tls versions 1.2 1.3
      certificate mgmt.crt key mgmt.key
      trust certificate lab-root.crt
      chain certificate lab-int.crt
   exit
   exit"
HOSTS="radius-server host $R1 vrf MGMT tls ssl-profile LAB-RADIUS
radius-server host $R2 vrf MGMT tls ssl-profile LAB-RADIUS"

{
echo "### device $DEV"
BEFORE=$(hash_running)
echo "### running-config hash BEFORE: $BEFORE"
echo
echo "### reference: certificate files and SSL profiles the router has now"
cli "show management security ssl certificate" | grep -E "^Certificate|Subject|Common" | head -12
cli "show management security ssl profile" | head -20
echo

echo "=================================================================="
echo "### CLI help (inside an aborted session)"
echo "=================================================================="
for q in "radius-server host $R1 vrf MGMT ?" "radius-server host $R1 vrf MGMT tls ?" \
         "radius-server host $R1 vrf MGMT tls ssl-profile LAB-RADIUS ?"; do
    echo "--- $q"
    cli "configure session chk-dot1x-help
$q
abort" | head -20
done
echo "--- aaa group server radius LAB-RADIUS / server $R1 vrf MGMT ?"
cli "configure session chk-dot1x-help
aaa group server radius LAB-RADIUS
server $R1 ?
server $R1 vrf MGMT ?
exit
abort" | head -30
echo

session profile "$PROFILE"
session hosts "$PROFILE
$HOSTS"
session group-plain "$PROFILE
$HOSTS
aaa group server radius LAB-RADIUS
   server $R1 vrf MGMT
   server $R2 vrf MGMT
   exit"
session group-tls "$PROFILE
$HOSTS
aaa group server radius LAB-RADIUS
   server $R1 vrf MGMT tls
   server $R2 vrf MGMT tls
   exit"
session full-r6 "$PROFILE
$HOSTS
aaa group server radius LAB-RADIUS
   server $R1 vrf MGMT
   server $R2 vrf MGMT
   exit
ip radius vrf MGMT source-interface Management0
aaa authentication dot1x default group LAB-RADIUS
dot1x system-auth-control
logging level DOT1X informational
interface Ethernet3
   dot1x pae authenticator
   dot1x reauthentication
   dot1x port-control auto
   dot1x host-mode single-host
   dot1x timeout quiet-period 10"

AFTER=$(hash_running)
echo "### running-config hash AFTER:  $AFTER"
[ "$BEFORE" = "$AFTER" ] && echo "### PASS running config unchanged" || echo "### FAIL running config CHANGED"
LEFT=$(cli "show configuration sessions" | grep -c "chk-dot1x" || true)
[ "$LEFT" = 0 ] && echo "### PASS no chk-dot1x session left" || echo "### FAIL $LEFT chk-dot1x session(s) left open"
} | tee "$OUT"
echo "Wrote $OUT"
