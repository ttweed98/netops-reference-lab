#!/bin/sh
# Daily retention cleanup (docs/05-syslog-design.md §6): delete received log
# files older than SYSLOG_RETENTION_DAYS (default 90), then empty folders.
# Run by crond inside the container at 03:17 UTC.
set -eu
DAYS=${SYSLOG_RETENTION_DAYS:-90}
find /var/log/remote -type f -name '*.log' -mtime +"$DAYS" -print -delete
find /var/log/remote -mindepth 1 -type d -empty -delete
