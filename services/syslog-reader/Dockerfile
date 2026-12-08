# The syslog reader (docs/07 M10, step h, H4): counts chosen messages in the two receivers' files
# and writes the counts for the collector exporter. See reader.py. One container, no network, the
# receivers' log volumes read-only (services/compose.yaml).
#
# It runs as root inside the container because rsyslog writes the files as root, mode 0640, and the
# reader must not change them; it keeps no capability (cap_drop: ALL), so root here can read what
# root owns and write only where root owns the folder (the /out folder, made root-owned on the host,
# docs/07 section 17 runbook).

ARG BASE=alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
FROM ${BASE}
ARG PYTHON_VERSION=3.14.10-r2
LABEL org.opencontainers.image.title="netops-syslog-reader" \
      org.opencontainers.image.description="Counts chosen syslog messages for the NetOps Reference Lab's alerts" \
      org.opencontainers.image.source="https://github.com/ttweed98/netops-reference-lab" \
      org.opencontainers.image.version="${PYTHON_VERSION}"
RUN apk add --no-cache "python3=${PYTHON_VERSION}"
# Into a folder the base already has (755): COPY --chmod into a new folder makes the folder 644 too,
# and root with no capability can't enter it (session 29: "can't open file ... Permission denied").
COPY --chmod=644 reader.py /usr/local/bin/netops-syslog-reader.py
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
# Healthy while counts.json is being replaced every 30 s.
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD python3 -c "import os, sys, time; sys.exit(0 if time.time() - os.path.getmtime('/out/counts.json') < 90 else 1)"
ENTRYPOINT ["python3", "/usr/local/bin/netops-syslog-reader.py"]
