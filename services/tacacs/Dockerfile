# TACACS+ server for the NetOps Reference Lab (standard E), built from the
# upstream tac_plus-ng source at a pinned commit. Two containers run from this
# image (tacacs-01, tacacs-02); see services/compose.yaml.
#
# Upstream: https://github.com/tacplus-ng/event-driven-servers (tac_plus-ng by Marc Huber)

ARG BASE=alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf

# ---- build stage: compile tac_plus-ng --------------------------------------
FROM ${BASE} AS build
ARG TACPLUS_NG_COMMIT=08019e20898206f6784175f50f2cffa9df58cfa9
RUN apk add --no-cache build-base clang perl git linux-headers pcre2-dev openssl-dev
RUN git clone https://github.com/tacplus-ng/event-driven-servers /src \
 && cd /src \
 && git checkout --detach "${TACPLUS_NG_COMMIT}" \
 && ./configure --prefix=/usr/local --installroot=/out tac_plus-ng \
 && make \
 && make install

# ---- runtime stage: only what the daemon needs -----------------------------
FROM ${BASE}
ARG TACPLUS_NG_COMMIT=08019e20898206f6784175f50f2cffa9df58cfa9
LABEL org.opencontainers.image.title="netops-tacacs" \
      org.opencontainers.image.description="tac_plus-ng TACACS+ server for the NetOps Reference Lab" \
      org.opencontainers.image.source="https://github.com/ttweed98/netops-reference-lab" \
      org.opencontainers.image.revision="${TACPLUS_NG_COMMIT}"
# openssl: libraries for the daemon and the CLI that hashes passwords at start.
# gettext-envsubst: renders the configuration template.
RUN apk add --no-cache pcre2 openssl gettext-envsubst
COPY --from=build /out/usr/local/sbin/tac_plus-ng /usr/local/sbin/
COPY --from=build /out/usr/local/lib/ /usr/local/lib/
COPY tac_plus-ng.cfg.template /etc/tac_plus-ng/
COPY --chmod=755 entrypoint.sh /usr/local/bin/
EXPOSE 49/tcp
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD nc -z 127.0.0.1 49 || exit 1
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
