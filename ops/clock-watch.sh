#!/bin/sh
# Clock watch (DV-10, docs/04): measure the NUC's clock against the public NTP pool every
# 15 minutes (ops/systemd/netops-clock-watch.timer) so drift shows up within a quarter of
# an hour, not at the next push. It only measures: it never sets a clock. Every lab
# container shares this clock, and the fix is on the Windows side (README, "Keep the host
# clock right"; handover §6).
#
#   green  within 0.128 s of pool.ntp.org (services/tests/check_host_clock.sh PASS)
#   red    further off
#   grey   no answer from the pool (or the probe address 10.255.100.99 was busy with a
#          manual check_host_clock.sh / check_ntp.sh): retried once after 30 s, then grey.
#          Unknown is never green.
#
# Every run writes one line to the journal (journalctl -u netops-clock-watch). A file
# clock-watch-<UTC time>-RED.txt (or -GREY.txt) lands in Downloads only when the state
# changes from green to red or grey, so a long red spell leaves one file, not one every
# 15 minutes; the return to green is logged in the journal. Exit code 0 only when green.
# Usage (from the repo's top folder): sh ops/clock-watch.sh
set -u
cd "$(dirname "$0")/.." || exit 2
DOWNLOADS=/mnt/c/Users/tonyt/Downloads
STATE_DIR=${XDG_STATE_HOME:-$HOME/.local/state}/netops
STATE=$STATE_DIR/clock-watch.last
mkdir -p "$STATE_DIR"

measure() { sh services/tests/check_host_clock.sh 2>&1; }
out=$(measure)
if echo "$out" | grep -q '^FAIL  no answer'; then
    sleep 30
    out=$(measure)
fi
case "$out" in
    PASS*)               status=GREEN ;;
    "FAIL  no answer"*)  status=GREY ;;
    *)                   status=RED ;;
esac

last=$(cat "$STATE" 2>/dev/null || echo GREEN)
echo "$status" > "$STATE"
echo "clock-watch: $status  $out"

if [ "$status" != GREEN ] && [ "$last" = GREEN ]; then
    stamp=$(date -u +%Y%m%dT%H%M%SZ)
    {
        echo "NetOps lab clock watch, $stamp (UTC): $status"
        echo "$out"
        echo
        echo "Routers stop reporting NTP synchronised above 0.128 s, and a push then rolls back (DV-10)."
        echo "Fix (handover section 6), elevated PowerShell:"
        echo "  w32tm /stripchart /computer:time.windows.com /samples:3 /dataonly"
        echo "  offsets of 0.1 s or more: Restart-Service w32time; w32tm /resync /force"
        echo "  offsets near +00.00: Windows is right and WSL is lagging; wait 1-2 minutes"
        echo "Then in WSL: sh services/tests/check_host_clock.sh"
        echo "History: journalctl -u netops-clock-watch --since today --no-pager"
    } > "$DOWNLOADS/clock-watch-$stamp-$status.txt" 2>/dev/null \
        || echo "clock-watch: could not write to $DOWNLOADS"
fi
[ "$status" = GREEN ]
