#!/bin/sh
# Prove both NTP servers answer authenticated requests, and only those.
#
# For each server, a throwaway client container on the management network
# (10.255.100.99) asks for the time with the right key under NTP_KEY_ID, and with a
# wrong one; during a key rotation (NTP_KEY_OLD set, docs/02 5.14) also with the previous
# key under its ID. chronyd -Q only measures; it never sets a clock.
#
#   right key -> "System clock wrong by <offset> seconds"   (expected)
#   wrong key -> no time accepted                            (expected)
#
# Usage (from the repo's top folder): sh services/tests/check_ntp.sh

IMAGE=netops-ntp:4.9
env_value() { grep "^$1=" services/.env | cut -d= -f2-; }
KEY=$(env_value NTP_KEY) ID=$(env_value NTP_KEY_ID); ID=${ID:-1}
OLD=$(env_value NTP_KEY_OLD) OLD_ID=$(env_value NTP_KEY_OLD_ID)
failed=0

ask() {  # ask <server> <key> <id>: prints chronyd's one-line verdict
    docker run --rm --network netops-mgmt --ip 10.255.100.99 \
        -e K="$2" -e I="$3" --entrypoint sh "$IMAGE" -c \
        'umask 077; printf "%s SHA1 %s\n" "$I" "$K" > /tmp/k; chronyd -Q -d -u root -t 15 "port 0" "cmdport 0" "keyfile /tmp/k" "server '"$1"' iburst key $I" 2>&1' \
        | grep "System clock wrong" | sed 's/^.*System clock wrong/System clock wrong/'
}

for server in 10.255.100.31 10.255.100.32; do
    echo "NTP server $server"
    good=$(ask "$server" "$KEY" "$ID")
    case "$good" in
        "System clock wrong"*) echo "  PASS  right key (ID $ID) answered: $good" ;;
        *) echo "  FAIL  right key (ID $ID): ${good:-no answer}"; failed=$((failed + 1)) ;;
    esac
    if [ -n "$OLD" ]; then
        prev=$(ask "$server" "$OLD" "$OLD_ID")
        case "$prev" in
            "System clock wrong"*) echo "  PASS  previous key (ID $OLD_ID) still answered during the rotation" ;;
            *) echo "  FAIL  previous key (ID $OLD_ID) during the rotation: ${prev:-no answer}"; failed=$((failed + 1)) ;;
        esac
    fi
    bad=$(ask "$server" "wrong-$KEY" "$ID")
    if [ -z "$bad" ]; then
        echo "  PASS  wrong key: no time accepted"
    else
        echo "  FAIL  wrong key was accepted: $bad"; failed=$((failed + 1))
    fi
done

if [ "$failed" -eq 0 ]; then echo; echo "All checks passed."; else echo; echo "$failed check(s) FAILED."; exit 1; fi
