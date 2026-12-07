# gnmic for the NetOps Reference Lab (docs/07 M1, M2; step d).
# The gnmic binary comes from the upstream release image, pinned by digest; it runs on the lab's
# pinned Alpine base with curl and jq, so the entrypoint can log in to Vault (AppRole telemetry)
# and read its gNMI login before gnmic starts. The upstream image is built on alpine:latest
# (goreleaser-alpine.dockerfile), which this lab does not pin to, and has no Vault client.
#
# Upstream: https://github.com/openconfig/gnmic (v0.50.0, 2026-11-20)

# An ARG used in a FROM line must come before the first FROM (Docker build rule).
ARG BASE=alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf

FROM ghcr.io/openconfig/gnmic:0.50.0@sha256:b93295aed11b06ff18b1825c9fbc1772a9593b6f7494d0e1244340f09050147c AS upstream

FROM ${BASE}
ARG GNMIC_VERSION=0.50.0
LABEL org.opencontainers.image.title="netops-gnmic" \
      org.opencontainers.image.description="gnmic gNMI collector for the NetOps Reference Lab" \
      org.opencontainers.image.source="https://github.com/ttweed98/netops-reference-lab" \
      org.opencontainers.image.version="${GNMIC_VERSION}"
# curl and jq come from the pinned Alpine base's own repository (as in the syslog image).
RUN apk add --no-cache curl jq \
 && adduser -D -H -u 10001 gnmic
COPY --from=upstream /app/gnmic /usr/local/bin/gnmic
COPY --chmod=755 entrypoint.sh /usr/local/bin/entrypoint.sh
USER gnmic
EXPOSE 9804/tcp 9805/tcp 9806/tcp 7890/tcp
# Healthy only while gnmic's API answers; a router it can't reach shows in gnmic_target_up,
# not here (one unreachable router must not make the whole collector unhealthy).
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD curl -fs http://127.0.0.1:7890/api/v1/healthz >/dev/null
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
