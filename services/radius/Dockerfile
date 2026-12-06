# RADIUS server for the NetOps Reference Lab (docs/02 §5.16, step h): FreeRADIUS 3.2.11 built
# from its release tag, RADIUS/TLS (RFC 6614) from the routers and EAP-TLS for the branch hosts.
# Two containers run from this image (radius-01, radius-02); see services/compose.yaml.
#
# Built from source because Alpine v3.24 ships only FreeRADIUS 3.0.27, from the 3.0 branch the
# project is ending (R1, 2026-12-06). Upstream: https://github.com/FreeRADIUS/freeradius-server

ARG BASE=alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf

# ---- build stage: compile FreeRADIUS ----------------------------------------
FROM ${BASE} AS build
ARG FREERADIUS_TAG=release_3_2_11
ARG FREERADIUS_COMMIT=6f62142bc4bada1fcfe189d8a54855594f4ad68f
# openssl (the command): make install bootstraps FreeRADIUS's sample test certificates into its
# sample raddb, which is deleted below (we use our own config); without it the install stops.
RUN apk add --no-cache build-base git linux-headers openssl-dev openssl talloc-dev pax-utils
# The tag must point at the pinned commit, or the build stops (a moved tag is not trusted).
# --disable-developer: configure turns a developer build on by itself when it finds .git (extra
# pointer checks and experimental modules, seen in the first build on 2026-12-06): not for a server.
RUN git clone --depth 1 --branch "${FREERADIUS_TAG}" https://github.com/FreeRADIUS/freeradius-server /src \
 && cd /src \
 && test "$(git rev-parse HEAD)" = "${FREERADIUS_COMMIT}" \
 && ./configure --prefix=/usr/local --sysconfdir=/etc --localstatedir=/var --with-raddbdir=/etc/raddb \
        --disable-developer \
 && make -j"$(nproc)" \
 && make install R=/out \
 && rm -rf /out/etc/raddb
# The shared libraries the installed binaries and modules need, as Alpine "so:" names, so the
# runtime stage installs exactly those and nothing else.
RUN scanelf --needed --nobanner --format '%n#p' --recursive /out/usr/local \
    | tr ',' '\n' | sort -u \
    | while read -r lib; do [ -e "/out/usr/local/lib/$lib" ] || echo "so:$lib"; done > /out/so-deps \
 && cat /out/so-deps

# ---- runtime stage: only what the daemon needs ------------------------------
FROM ${BASE}
ARG FREERADIUS_COMMIT=6f62142bc4bada1fcfe189d8a54855594f4ad68f
ARG WPA_SUPPLICANT_VERSION=2.11-r4
LABEL org.opencontainers.image.title="netops-radius" \
      org.opencontainers.image.description="FreeRADIUS RADIUS/TLS and EAP-TLS server for the NetOps Reference Lab" \
      org.opencontainers.image.source="https://github.com/ttweed98/netops-reference-lab" \
      org.opencontainers.image.version="3.2.11" \
      org.opencontainers.image.revision="${FREERADIUS_COMMIT}"
COPY --from=build /out/so-deps /tmp/so-deps
# openssl, curl, jq: the key, the CSR and Vault at start (as the syslog receivers).
# wpa_supplicant: only for its eapol_test, which services/tests/check_radius.sh runs inside the
# container against the 127.0.0.1 test listener.
RUN apk add --no-cache $(cat /tmp/so-deps) openssl curl jq "wpa_supplicant=${WPA_SUPPLICANT_VERSION}" \
 && rm /tmp/so-deps \
 && mkdir -p /etc/raddb/rendered /var/lib/radius-tls /run/radius-tls /run/radiusd /var/log/radius \
 && chmod 700 /var/lib/radius-tls /run/radius-tls
COPY --from=build /out/usr/local/ /usr/local/
COPY radiusd.conf /etc/raddb/radiusd.conf
COPY --chmod=755 entrypoint.sh /usr/local/bin/
EXPOSE 2083/tcp
# Healthy only while radiusd listens on 2083 AND its certificate has more than 7 days left:
# an expiring certificate shows as unhealthy, never as green (a restart renews it). The
# scheduled renewal restarts each server at 10 days left, so this is red only if it did not
# (docs/02 §5.16 h7, SA-001 radius_servers).
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD netstat -ltn | grep -q ':2083 ' \
     && openssl x509 -checkend 604800 -noout -in /run/radius-tls/server-chain.pem
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
