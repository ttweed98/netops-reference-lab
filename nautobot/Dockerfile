FROM networktocode/nautobot:3.2.10-py3.13@sha256:1a3550d0de2c07c20b17c6ea6e1a4cada445ec378fc86ff0d9d9988a5fa1c31c

LABEL org.opencontainers.image.title="netops-nautobot" \
      org.opencontainers.image.description="Nautobot 3.2.10 with Golden Config, Nornir, Secrets Providers, DNS Models and BGP Models"\
      org.opencontainers.image.source="https://github.com/ttweed98/netops-reference-lab"

USER root
# requirements-apps.lock is optional: after the first build it pins every
# transitive version, so rebuilds produce the same image.
COPY requirements-apps.* /tmp/
RUN C=""; [ -f /tmp/requirements-apps.lock ] && C="-c /tmp/requirements-apps.lock"; \
    pip install --no-cache-dir -r /tmp/requirements-apps.txt $C && \
    rm -f /tmp/requirements-apps.*

COPY --chown=nautobot:nautobot nautobot_config.py /opt/nautobot/nautobot_config.py
USER nautobot
