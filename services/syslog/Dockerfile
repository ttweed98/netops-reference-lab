# Syslog receiver for the NetOps Reference Lab (docs/05-syslog-design.md).
# rsyslog with the OpenSSL TLS driver: syslog over TLS (RFC 5425) on TCP 6514,
# mutual TLS with certificates from the lab CA in Vault.
# Two containers run from this image (syslog-01, syslog-02); see services/compose.yaml.
#
# Upstream: https://www.rsyslog.com (Alpine packages rsyslog, rsyslog-openssl)

ARG BASE=alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
FROM ${BASE}
ARG RSYSLOG_VERSION=8.2610.0-r1
LABEL org.opencontainers.image.title="netops-syslog" \
      org.opencontainers.image.description="rsyslog TLS syslog receiver for the NetOps Reference Lab" \
      org.opencontainers.image.source="https://github.com/ttweed98/netops-reference-lab" \
      org.opencontainers.image.version="${RSYSLOG_VERSION}"
# rsyslog is pinned exactly; the helpers (openssl for the key and CSR, curl and
# jq to talk to Vault) come from the pinned Alpine base's own repository.
RUN apk add --no-cache "rsyslog=${RSYSLOG_VERSION}" "rsyslog-openssl=${RSYSLOG_VERSION}" \
        openssl curl jq \
 && mkdir -p /var/lib/rsyslog /var/lib/syslog-tls /var/log/remote /run/syslog-tls \
 && chmod 700 /var/lib/syslog-tls /run/syslog-tls \
 && chmod 750 /var/log/remote
COPY rsyslog.conf /etc/rsyslog.conf
COPY --chmod=755 entrypoint.sh cleanup.sh /usr/local/bin/
EXPOSE 6514/tcp
# Healthy only while rsyslog listens on 6514 AND its certificate has more than
# 7 days left: an expiring certificate shows as unhealthy, never as green.
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD netstat -ltn | grep -q ':6514 ' \
     && openssl x509 -checkend 604800 -noout -in /run/syslog-tls/server-chain.pem
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
