# NTP server for the NetOps Reference Lab (standard G): chrony, built from
# source at a pinned release so it supports SHA1 keys. (Alpine's packaged
# chrony is built without them, which would leave only MD5; RFC 8573 says MD5
# must not be used for NTP authentication.)
# Two containers run from this image (ntp-01, ntp-02); see services/compose.yaml.
#
# Upstream: https://chrony-project.org (source mirror: github.com/mlichvar/chrony)

ARG BASE=alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf

# ---- build stage: compile chrony with nettle (SHA hashes) ------------------
FROM ${BASE} AS build
ARG CHRONY_VERSION=4.9
ARG CHRONY_COMMIT=8df4f1263e206585e6c4e61352d042c2dd12916a
RUN apk add --no-cache build-base git bison nettle-dev libcap-dev
RUN git clone https://github.com/mlichvar/chrony /src \
 && cd /src \
 && git checkout --detach "${CHRONY_COMMIT}" \
 && echo "${CHRONY_VERSION}" > version.txt \
 && ./configure --prefix=/usr --sysconfdir=/etc/chrony --with-user=chrony \
        --disable-nts --without-gnutls --without-nss --without-tomcrypt \
 && make \
 && install -D -m 755 chronyd /out/usr/sbin/chronyd \
 && install -D -m 755 chronyc /out/usr/bin/chronyc

# ---- runtime stage ----------------------------------------------------------
FROM ${BASE}
ARG CHRONY_COMMIT=8df4f1263e206585e6c4e61352d042c2dd12916a
LABEL org.opencontainers.image.title="netops-ntp" \
      org.opencontainers.image.description="chrony NTP server for the NetOps Reference Lab" \
      org.opencontainers.image.source="https://github.com/ttweed98/netops-reference-lab" \
      org.opencontainers.image.revision="${CHRONY_COMMIT}"
RUN apk add --no-cache nettle libcap \
 && addgroup -S chrony \
 && adduser -S -D -H -G chrony -h /run/chrony -s /sbin/nologin chrony
COPY --from=build /out/ /
COPY chrony.conf /etc/chrony/
COPY --chmod=755 entrypoint.sh /usr/local/bin/
EXPOSE 123/udp
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD chronyc -n tracking > /dev/null || exit 1
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
