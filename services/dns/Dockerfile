# Authoritative name server for the NetOps Reference Lab (docs/02 §5.3, §5.10).
# ISC BIND 9.20 (extended support version), authoritative only, recursion off.
# Three containers run from this image per plane: the hidden primary and two
# secondaries (services/compose.yaml). Each fetches its TSIG keys from Vault at
# start through its own AppRole; nothing secret is in the image or in Compose.
#
# Upstream: https://www.isc.org/bind/ (Alpine packages bind, bind-tools)

ARG BASE=alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
FROM ${BASE}
ARG BIND_VERSION=9.20.30-r0
LABEL org.opencontainers.image.title="netops-bind" \
      org.opencontainers.image.description="BIND 9 authoritative name server for the NetOps Reference Lab" \
      org.opencontainers.image.source="https://github.com/ttweed98/netops-reference-lab" \
      org.opencontainers.image.version="${BIND_VERSION}"
# BIND is pinned exactly (bind-tools gives dig and nsupdate for the healthcheck and
# tests); curl and jq to talk to Vault come from the pinned Alpine base's repository.
RUN apk add --no-cache "bind=${BIND_VERSION}" "bind-tools=${BIND_VERSION}" curl jq \
 && mkdir -p /var/lib/bind /run/named \
 && chown named:named /var/lib/bind /run/named \
 && chmod 750 /var/lib/bind /run/named
COPY --chmod=755 entrypoint.sh healthcheck.sh /usr/local/bin/
EXPOSE 53/udp 53/tcp
# Healthy only while this server answers SOA for every zone it serves: a secondary
# that has not transferred a zone yet is unhealthy, never green.
HEALTHCHECK --interval=30s --timeout=10s --start-period=20s --retries=3 CMD /usr/local/bin/healthcheck.sh
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
