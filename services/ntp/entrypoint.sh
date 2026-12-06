#!/bin/sh
# Write the chrony key file from NTP_KEY under NTP_KEY_ID (services/.env; default ID 1),
# then start chronyd in the foreground. During a key rotation (docs/02 5.14) the previous
# key is kept under its own ID (NTP_KEY_OLD, NTP_KEY_OLD_ID), so routers on either key
# keep syncing until every one has moved.
#
# chronyd runs with -x: it serves time but never changes the clock. A container
# shares the host's clock and isn't allowed to set it.
set -eu

if [ -z "${NTP_KEY:-}" ] || [ "$NTP_KEY" = "change-me" ]; then
    echo "entrypoint: NTP_KEY is not set in services/.env" >&2
    exit 1
fi

# The routers run ntpd, which reads an ASCII key only up to 20 characters; chrony
# reads longer ones. A longer key makes the two sides sign with different keys and
# the routers never sync (found 2026-12-04, tests/ceos/ntp_check.py). Letters and
# digits only also keep Golden Config's autoescape from changing it.
valid_key() { [ "${#1}" -le 20 ] && printf '%s' "$1" | grep -Eq '^[A-Za-z0-9]+$'; }
valid_id()  { printf '%s' "$1" | grep -Eq '^[1-9][0-9]{0,4}$' && [ "$1" -le 65535 ]; }
if ! valid_key "$NTP_KEY"; then
    echo "entrypoint: NTP_KEY must be 1-20 letters and digits (ntpd's ASCII key limit)" >&2
    exit 1
fi
NTP_KEY_ID=${NTP_KEY_ID:-1}
valid_id "$NTP_KEY_ID" || { echo "entrypoint: NTP_KEY_ID must be 1-65535" >&2; exit 1; }
if [ -n "${NTP_KEY_OLD:-}" ]; then
    valid_key "$NTP_KEY_OLD" || { echo "entrypoint: NTP_KEY_OLD must be 1-20 letters and digits" >&2; exit 1; }
    valid_id "${NTP_KEY_OLD_ID:-}" || { echo "entrypoint: NTP_KEY_OLD_ID must be 1-65535" >&2; exit 1; }
    [ "$NTP_KEY_OLD_ID" != "$NTP_KEY_ID" ] || { echo "entrypoint: NTP_KEY_OLD_ID must differ from NTP_KEY_ID" >&2; exit 1; }
    [ "$NTP_KEY_OLD" != "$NTP_KEY" ] || { echo "entrypoint: NTP_KEY_OLD equals NTP_KEY" >&2; exit 1; }
fi

# chronyd refuses a run directory that others can read, and warns if the
# account it runs as could rewrite its own key file.
mkdir -p /run/chrony
chown chrony:chrony /run/chrony
chmod 750 /run/chrony
cp /etc/chrony/chrony.conf /run/chrony/chrony.conf
{
    printf '%s SHA1 %s\n' "$NTP_KEY_ID" "$NTP_KEY"
    [ -n "${NTP_KEY_OLD:-}" ] && printf '%s SHA1 %s\n' "$NTP_KEY_OLD_ID" "$NTP_KEY_OLD"
} > /run/chrony/chrony.keys
[ -n "${NTP_KEY_OLD:-}" ] && echo "entrypoint: key rotation: keys $NTP_KEY_ID (current) and $NTP_KEY_OLD_ID (previous)" >&2
chown root:chrony /run/chrony/chrony.keys
chmod 640 /run/chrony/chrony.keys

# A container restarted after a crash or power loss keeps its old /run, so
# chronyd.pid can still name PID 1. chronyd then sees itself as "another
# chronyd" and exits. Nothing else runs in this container, so the file is
# always stale here.
rm -f /run/chrony/chronyd.pid

exec chronyd -d -x -u chrony -f /run/chrony/chrony.conf
