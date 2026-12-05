#!/bin/sh
# Measure the NUC's clock against the public NTP pool (DV-10, docs/04).
#
# The lab's NTP servers serve the host clock, so they always agree with it and
# can't show whether lab time has drifted from UTC. This check can. A throwaway
# container on the management network (10.255.100.99) asks pool.ntp.org through
# Docker's NAT; chronyd -Q only measures, it never sets a clock.
#
#   offset under 0.128 s -> PASS (EOS ntpd's step threshold; also the limit we keep UTC to)
#   offset over          -> FAIL: resync Windows (elevated PowerShell: w32tm /resync /force)
#   no answer            -> FAIL: the pool isn't reachable; nothing is known (grey, not green)
#
# Run before each wave. It does not block a push. Not at the same time as
# check_ntp.sh: both use 10.255.100.99.
# Usage (from the repo's top folder): sh services/tests/check_host_clock.sh

IMAGE=netops-ntp:4.9
LIMIT=0.128

out=$(docker run --rm --network netops-mgmt --ip 10.255.100.99 --entrypoint chronyd "$IMAGE" \
    -Q -d -u root -t 15 "port 0" "cmdport 0" "pool pool.ntp.org iburst maxsources 3" 2>&1 \
    | grep -o 'System clock wrong by [-0-9.]*')
off=${out##* }

if [ -z "$off" ]; then
    echo "FAIL  no answer from pool.ntp.org: host clock unknown"; exit 1
fi
# Positive: the host clock is behind; negative: ahead.
if awk -v o="$off" -v l="$LIMIT" 'BEGIN { if (o < 0) o = -o; exit !(o < l) }'; then
    echo "PASS  host clock is $off s from pool.ntp.org (limit $LIMIT s)"
else
    echo "FAIL  host clock is $off s from pool.ntp.org (limit $LIMIT s): resync Windows, then rerun"; exit 1
fi
