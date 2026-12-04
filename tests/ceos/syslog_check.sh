#!/bin/sh
# Read-only cEOS 4.34.0F check for the syslog design (docs/05-syslog-design.md):
# which syslog-over-TLS (RFC 5425) syntax EOS accepts, and RFC 5424 output.
# Several candidate spellings are tried, each in its own configuration session
# that is shown and then ABORTED. A "%" error marks a spelling EOS rejects.
# The running config is hashed before and after: the two hashes must match.
# Nothing is written to flash; no certificate is created.
# Usage (from the repo's top folder):  sh tests/ceos/syslog_check.sh [device]
set -u
DEV="${1:-br1-rtr-01}"
C="clab-netops-ref-$DEV"
OUT="/mnt/c/Users/tonyt/Downloads/${DEV}-syslog-check.txt"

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

# The client-side TLS profile: trusts the lab root, TLS 1.2/1.3 only.
PROFILE="management security
   ssl profile LAB-SYSLOG
      tls versions 1.2 1.3
      trust certificate lab-root.crt
   exit
exit"

session tls-a "$PROFILE
logging vrf MGMT host 10.255.100.71 6514 protocol tls"

session tls-b "$PROFILE
logging vrf MGMT host 10.255.100.71 6514 protocol tls ssl-profile LAB-SYSLOG"

session tls-c "$PROFILE
logging vrf MGMT host 10.255.100.71 6514 protocol tls
logging vrf MGMT ssl-profile LAB-SYSLOG"

session tls-d "$PROFILE
logging ssl-profile LAB-SYSLOG
logging vrf MGMT host 10.255.100.71 6514 protocol tls"

session tcp "logging vrf MGMT host 10.255.100.71 514 protocol tcp"

session rfc5424 "logging format rfc5424
logging format hostname fqdn"

session mtls "management security
   ssl profile LAB-SYSLOG
      tls versions 1.2 1.3
      trust certificate lab-root.crt
      certificate mgmt.crt key mgmt.key
   exit
exit"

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
