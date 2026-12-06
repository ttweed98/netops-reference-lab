#!/bin/sh
# Where does EOS write the 802.1X lines in its running config? (docs/02 §5.16, step h6)
#
# Same method as canonical_order.sh: the R6 set (as proven live in h5, members with `tls`, the
# default re-authentication period per R11) goes into ONE configuration session on top of the
# router's current config, "show session-config" prints the whole candidate in the order EOS
# writes it, then the session is ABORTED. The running config is hashed before and after: the
# two must match. The templates place each new line where this shows it, so intended config
# keeps reading like "show running-config" and compliance shows only real drift.
# No secret is involved (RadSec has none). Output goes to Downloads for review.
# Usage (from the repo's top folder):  sh tests/ceos/dot1x_order.sh [device, default br3-rtr-01]
set -u
DEV="${1:-br3-rtr-01}"
C="clab-netops-ref-$DEV"
OUT="/mnt/c/Users/tonyt/Downloads/${DEV}-dot1x-order.txt"

cli() { docker exec "$C" Cli -p 15 -c "$1" 2>&1; }
hash_running() { cli "show running-config" | grep -v '^! Command:' | sha256sum | cut -c1-16; }

R6="management security
   ssl profile LAB-RADIUS
      tls versions 1.2 1.3
      certificate mgmt.crt key mgmt.key
      trust certificate lab-root.crt
      chain certificate lab-int.crt
   exit
   exit
radius-server host 10.255.100.81 vrf MGMT tls ssl-profile LAB-RADIUS
radius-server host 10.255.100.82 vrf MGMT tls ssl-profile LAB-RADIUS
aaa group server radius LAB-RADIUS
   server 10.255.100.81 vrf MGMT tls
   server 10.255.100.82 vrf MGMT tls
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
   dot1x timeout quiet-period 10
   exit"

{
echo "### device $DEV"
BEFORE=$(hash_running)
echo "### running-config hash BEFORE: $BEFORE"
echo "### the whole candidate config with R6, in EOS's order (secrets masked by EOS)"
cli "configure session chk-dot1x-order
$R6
show session-config
abort"
AFTER=$(hash_running)
echo "### running-config hash AFTER:  $AFTER"
[ "$BEFORE" = "$AFTER" ] && echo "### PASS running config unchanged" || echo "### FAIL running config CHANGED"
LEFT=$(cli "show configuration sessions" | grep -c "chk-dot1x" || true)
[ "$LEFT" = 0 ] && echo "### PASS no chk-dot1x session left" || echo "### FAIL $LEFT chk-dot1x session(s) left open"
} > "$OUT"
grep -n -E "logging|ssl profile|radius|dot1x|^interface Ethernet3|spanning-tree (portfast|bpduguard|guard)|tacacs|^aaa|^ip (tacacs|radius)|management (ssh|api)|^end|hash|PASS|FAIL" "$OUT"
echo "Wrote $OUT"
