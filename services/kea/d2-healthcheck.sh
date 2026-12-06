#!/bin/sh
# Healthy while D2 runs, listens for name-change requests on 127.0.0.1 (its port from its
# configuration) and holds its TSIG key. Whether its updates are accepted is check_kea.sh's
# finding (a name on both secondaries), not the container's health (docs/02 §5.12).
set -eu
CONF=/etc/kea/kea-dhcp-ddns.conf
pgrep -x kea-dhcp-ddns >/dev/null
[ -s "$(jq -er '.DhcpDdns["tsig-keys"][0]["secret-file"]' "$CONF")" ]
netstat -uln | grep -q " 127.0.0.1:$(jq -er .DhcpDdns.port "$CONF") "
