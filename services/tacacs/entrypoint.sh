#!/bin/sh
# Render the tac_plus-ng configuration from environment variables, check it,
# then start the daemon in the foreground.
#
# Inputs (from services/.env through compose.yaml):
#   TACACS_KEY                  shared secret between the devices and this server
#   TACACS_KEY_OLD              optional, during a key rotation only: the previous key,
#                               still accepted, every use logged (docs/02 5.14)
#   TACACS_NETOPS_PASSWORD      people (full access)
#   TACACS_EXECUTOR_PASSWORD    Nornir change executor (full access)
#   TACACS_COLLECTOR_PASSWORD   collectors (read only)
#   TACACS_BACKUP_PASSWORD      Nautobot's Golden Config backups (read only, docs/06 B3)
#   TACACS_TELEMETRY_PASSWORD   gnmic's gNMI login (OpenConfig.Get only, docs/07 M2)
#
# Passwords are converted to SHA-512 crypt hashes here, so the rendered
# configuration never holds them in clear text.
set -eu

for var in TACACS_KEY TACACS_NETOPS_PASSWORD TACACS_EXECUTOR_PASSWORD TACACS_COLLECTOR_PASSWORD TACACS_BACKUP_PASSWORD TACACS_TELEMETRY_PASSWORD; do
    eval "value=\${$var:-}"
    if [ -z "$value" ] || [ "$value" = "change-me" ]; then
        echo "entrypoint: $var is not set in services/.env" >&2
        exit 1
    fi
done

NETOPS_HASH=$(openssl passwd -6 -stdin <<END
$TACACS_NETOPS_PASSWORD
END
)
EXECUTOR_HASH=$(openssl passwd -6 -stdin <<END
$TACACS_EXECUTOR_PASSWORD
END
)
COLLECTOR_HASH=$(openssl passwd -6 -stdin <<END
$TACACS_COLLECTOR_PASSWORD
END
)
BACKUP_HASH=$(openssl passwd -6 -stdin <<END
$TACACS_BACKUP_PASSWORD
END
)
TELEMETRY_HASH=$(openssl passwd -6 -stdin <<END
$TACACS_TELEMETRY_PASSWORD
END
)
export NETOPS_HASH EXECUTOR_HASH COLLECTOR_HASH BACKUP_HASH TELEMETRY_HASH

# Key rotation (docs/02 5.14): the previous key, accepted with a warning per use.
TACACS_KEY_OLD_LINE=""
if [ -n "${TACACS_KEY_OLD:-}" ]; then
    if [ "$TACACS_KEY_OLD" = "$TACACS_KEY" ]; then
        echo "entrypoint: TACACS_KEY_OLD equals TACACS_KEY" >&2
        exit 1
    fi
    TACACS_KEY_OLD_LINE="		key warn = \"$TACACS_KEY_OLD\""
    echo "entrypoint: key rotation: the previous key is still accepted (every use logged)" >&2
fi
export TACACS_KEY_OLD_LINE

# Only these variables are replaced; any other "$" in the file is left alone.
envsubst '${TACACS_KEY} ${TACACS_KEY_OLD_LINE} ${NETOPS_HASH} ${EXECUTOR_HASH} ${COLLECTOR_HASH} ${BACKUP_HASH} ${TELEMETRY_HASH}' \
    < /etc/tac_plus-ng/tac_plus-ng.cfg.template > /run/tac_plus-ng.cfg
chmod 600 /run/tac_plus-ng.cfg

# Stop here with a clear error if the rendered file doesn't parse.
/usr/local/sbin/tac_plus-ng -P /run/tac_plus-ng.cfg

exec /usr/local/sbin/tac_plus-ng -f /run/tac_plus-ng.cfg
