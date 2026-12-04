#!/bin/sh
# Write the chrony key file from NTP_KEY (services/.env), then start chronyd
# in the foreground.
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
if [ "${#NTP_KEY}" -gt 20 ] || ! printf '%s' "$NTP_KEY" | grep -Eq '^[A-Za-z0-9]+$'; then
    echo "entrypoint: NTP_KEY must be 1-20 letters and digits (ntpd's ASCII key limit)" >&2
    exit 1
fi

# chronyd refuses a run directory that others can read, and warns if the
# account it runs as could rewrite its own key file.
mkdir -p /run/chrony
chown chrony:chrony /run/chrony
chmod 750 /run/chrony
cp /etc/chrony/chrony.conf /run/chrony/chrony.conf
printf '1 SHA1 %s\n' "$NTP_KEY" > /run/chrony/chrony.keys
chown root:chrony /run/chrony/chrony.keys
chmod 640 /run/chrony/chrony.keys

# A container restarted after a crash or power loss keeps its old /run, so
# chronyd.pid can still name PID 1. chronyd then sees itself as "another
# chronyd" and exits. Nothing else runs in this container, so the file is
# always stale here.
rm -f /run/chrony/chronyd.pid

exec chronyd -d -x -u chrony -f /run/chrony/chrony.conf
