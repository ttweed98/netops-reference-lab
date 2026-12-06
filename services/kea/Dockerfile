# Kea DHCPv4 server for the NetOps Reference Lab (docs/02 §5.11).
# ISC Kea 3.0 (first long-term support line): kea-dhcp4 with the high-availability and
# lease-commands hooks. No control agent: Kea 3.0 deprecated it and each daemon serves
# its own API (control-sockets). Two containers run from this image, inside the
# containerlab nodes dc-srv-01 (HA primary) and dc-srv-02 (standby) (services/compose.yaml).
# Each gets its TLS certificate from Vault (pki_kea, AppRole kea-server) at start; its
# configuration comes from Nautobot (python -m executor kea render). Nothing secret is
# in the image or in Compose.
# The same image runs each server's DDNS daemon, kea-dhcp-ddns (D2, docs/02 §5.12), as its
# own Compose service in the same node (d2-dc-srv-01, d2-dc-srv-02): Compose sets
# d2-entrypoint.sh and d2-healthcheck.sh for those.
#
# Upstream: https://www.isc.org/kea/ (Alpine packages kea-dhcp4, kea-dhcp-ddns, kea-hook-ha,
# kea-hook-lease-cmds)

ARG BASE=alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
FROM ${BASE}
ARG KEA_VERSION=3.0.3-r0
LABEL org.opencontainers.image.title="netops-kea" \
      org.opencontainers.image.description="ISC Kea DHCPv4 HA server for the NetOps Reference Lab" \
      org.opencontainers.image.source="https://github.com/ttweed98/netops-reference-lab" \
      org.opencontainers.image.version="${KEA_VERSION}"
# Kea pinned exactly; curl, jq and openssl (key, CSR, Vault, healthcheck) come from the
# pinned Alpine base's repository. The build fails here if either hook library is
# missing; the entrypoint's `kea-dhcp4 -T` then proves Kea finds them by their bare names.
# kea-dhcp4 -W (the build's directories) is kept in the image for reference.
RUN apk add --no-cache "kea-dhcp4=${KEA_VERSION}" "kea-dhcp-ddns=${KEA_VERSION}" "kea-hook-ha=${KEA_VERSION}" \
        "kea-hook-lease-cmds=${KEA_VERSION}" curl jq openssl \
 && kea-dhcp4 -W > /etc/kea-build-info.txt \
 && find /usr/lib -name libdhcp_ha.so | grep -q . \
 && find /usr/lib -name libdhcp_lease_cmds.so | grep -q . \
 && mkdir -p /etc/kea /var/lib/kea /var/lib/kea-tls /run/kea \
 && chmod 750 /etc/kea /var/lib/kea /var/lib/kea-tls /run/kea
COPY --chmod=755 entrypoint.sh healthcheck.sh d2-entrypoint.sh d2-healthcheck.sh /usr/local/bin/
EXPOSE 67/udp 8004/tcp 8005/tcp
# Healthy while the API answers status-get over mutual TLS and the certificate has 7 days
# or more left. HA state is not part of health: a standby whose partner is down is a
# finding for check_kea.sh, not a broken container.
HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --retries=3 CMD /usr/local/bin/healthcheck.sh
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
