#!/bin/sh
# Prove both NTP servers answer authenticated requests, and only those.
#
# For each server, a throwaway client container on the management network
# (10.255.100.99) asks for the time twice: once with the right key 1, once with
# a wrong one. chronyd -Q only measures; it never sets a clock.
#
#   right key -> "System clock wrong by <offset> seconds"   (expected)
#   wrong key -> no time accepted                            (expected)
#
# Usage (from the repo's top folder): sh services/tests/check_ntp.sh

IMAGE=netops-ntp:4.9
KEY=$(grep '^NTP_KEY=' services/.env | cut -d= -f2-)
failed=0

ask() {  # ask <server> <key>: prints chronyd's one-line verdict
    docker run --rm --network netops-mgmt --ip 10.255.100.99 \
        -e K="$2" --entrypoint sh "$IMAGE" -c \
        'umask 077; printf "1 SHA1 %s\n" "$K" > /tmp/k; chronyd -Q -d -u root -t 15 "port 0" "cmdport 0" "keyfile /tmp/k" "server '"$1"' iburst key 1" 2>&1' \
        | grep "System clock wrong" | sed 's/^.*System clock wrong/System clock wrong/'
}

for server in 10.255.100.31 10.255.100.32; do
    echo "NTP server $server"
    good=$(ask "$server" "$KEY")
    case "$good" in
        "System clock wrong"*) echo "  PASS  right key answered: $good" ;;
        *) echo "  FAIL  right key: ${good:-no answer}"; failed=$((failed + 1)) ;;
    esac
    bad=$(ask "$server" "wrong-$KEY")
    if [ -z "$bad" ]; then
        echo "  PASS  wrong key: no time accepted"
    else
        echo "  FAIL  wrong key was accepted: $bad"; failed=$((failed + 1))
    fi
done

if [ "$failed" -eq 0 ]; then echo; echo "All checks passed."; else echo; echo "$failed check(s) FAILED."; exit 1; fi
