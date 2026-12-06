# 802.1X supplicant for one branch host (docs/02 §5.16, step h4, S1): wpa_supplicant (wired driver)
# in a Compose service that shares the host node's network namespace, as BIND and Kea share the
# server nodes' (§5.10, §5.11). It sends EAPOL from the host's own eth1; the host image stays plain
# Alpine. One container per branch host (supplicant-br<N>-host-01); see services/compose.yaml.

ARG BASE=alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
FROM ${BASE}
ARG WPA_SUPPLICANT_VERSION=2.11-r4
LABEL org.opencontainers.image.title="netops-supplicant" \
      org.opencontainers.image.description="802.1X EAP-TLS supplicant for the NetOps Reference Lab branch hosts" \
      org.opencontainers.image.source="https://github.com/ttweed98/netops-reference-lab" \
      org.opencontainers.image.version="${WPA_SUPPLICANT_VERSION}"
# openssl: the host's key and its CSR (the executor signs it; this container has no Vault access).
RUN apk add --no-cache "wpa_supplicant=${WPA_SUPPLICANT_VERSION}" openssl \
 && mkdir -p /var/lib/supplicant /run/wpa_supplicant \
 && chmod 700 /var/lib/supplicant
COPY --chmod=755 entrypoint.sh /usr/local/bin/
# Healthy only while wpa_supplicant runs AND the certificate has more than 7 days left: no
# certificate yet, or one about to expire, shows as unhealthy, never as green. The scheduled
# renewal replaces the certificate at 10 days left, so this is red only if it did not
# (docs/02 §5.16 h7, SA-001 hosts_8021x).
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD pidof wpa_supplicant >/dev/null \
     && openssl x509 -checkend 604800 -noout -in /var/lib/supplicant/host.crt
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
