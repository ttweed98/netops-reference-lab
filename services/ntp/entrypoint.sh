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
