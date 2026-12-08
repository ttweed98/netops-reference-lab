"""The observability stack's files keep the decisions of docs/07 (M1, M2, section 3; step d).

Offline: reads observability/ and nautobot/seed/sites.yaml only.
  - every address is the one sites.yaml declares (one declaration per address)
  - every image is pinned by digest (the gnmic image's upstream and base too)
  - Grafana and Prometheus are published on 127.0.0.1 only; nothing else is published
  - gnmic verifies every router (no skip-verify, no insecure, no debug) and holds no login
  - Grafana: password from a secret file, anonymous access and sign-up off
  - Prometheus keeps 90 days and scrapes only declared addresses (and the lab host's exporter)
"""

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent.parent
OBS = ROOT / "observability"
SEED = yaml.safe_load((ROOT / "nautobot" / "seed" / "sites.yaml").read_text())["services"]
# The lab host on netops-mgmt (the bridge gateway): where the collector exporter listens (docs/07 E7).
LAB_HOST = yaml.safe_load((ROOT / "topology" / "lab.clab.yml").read_text())["mgmt"]["ipv4-gw"]
COMPOSE = yaml.safe_load((OBS / "compose.yaml").read_text())
SERVICES = COMPOSE["services"]
GNMIC = yaml.safe_load((OBS / "gnmic" / "gnmic.yaml").read_text())
PROM = yaml.safe_load((OBS / "prometheus" / "prometheus.yml").read_text())
DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")


def test_addresses_are_the_seeds():
    for name in ("gnmic", "prometheus", "grafana", "alertmanager"):
        assert SERVICES[name]["networks"]["mgmt"]["ipv4_address"] == SEED[name], name


def test_on_the_lab_management_network():
    assert COMPOSE["networks"]["mgmt"] == {"name": "netops-mgmt", "external": True}
    assert COMPOSE["name"] == "netops-observability"


def test_pulled_images_are_pinned_by_digest():
    for name in ("prometheus", "grafana", "alertmanager"):
        assert DIGEST.search(SERVICES[name]["image"]), name


def test_gnmic_image_is_built_from_pinned_images():
    text = (OBS / "gnmic" / "Dockerfile").read_text()
    froms = re.findall(r"^(?:FROM|ARG BASE=)\s*(\S+)", text, re.M)
    pinned = [f for f in froms if "@sha256:" in f]
    assert any(f.startswith("ghcr.io/openconfig/gnmic:0.50.0@sha256:") for f in pinned)
    assert any(f.startswith("alpine:3.24.4@sha256:") for f in pinned)


def test_only_grafana_and_prometheus_are_published_and_only_on_localhost():
    published = {n: s.get("ports", []) for n, s in SERVICES.items() if s.get("ports")}
    assert set(published) == {"grafana", "prometheus"}
    for name, ports in published.items():
        for p in ports:
            assert str(p).startswith("127.0.0.1:"), (name, p)


def test_gnmic_verifies_every_router_and_holds_no_login():
    assert GNMIC["skip-verify"] is False and GNMIC["insecure"] is False
    assert GNMIC["tls-ca"] == "/etc/gnmic/lab-root.pem"
    text = (OBS / "gnmic" / "gnmic.yaml").read_text()
    for key in ("password:", "username:", "debug: true", "log-tls-secret"):
        assert key not in text, key
    assert GNMIC["api-server"]["expose-target-secrets"] is False
    assert "-d" not in (OBS / "gnmic" / "entrypoint.sh").read_text().split("subscribe")[0].split()


def test_gnmic_login_reaches_gnmic_through_the_environment_only():
    entry = (OBS / "gnmic" / "entrypoint.sh").read_text()
    assert "export GNMIC_USERNAME GNMIC_PASSWORD" in entry
    assert "secret/data/lab/aaa/accounts/svc-telemetry" in entry
    assert not re.search(r"echo[^\n]*GNMIC_PASSWORD", entry)
    assert "--password" not in entry and "-p " not in entry


def test_grafana_password_from_a_file_and_no_anonymous_access():
    env = SERVICES["grafana"]["environment"]
    assert env["GF_SECURITY_ADMIN_PASSWORD__FILE"] == "/run/secrets/grafana_admin"
    assert "GF_SECURITY_ADMIN_PASSWORD" not in env
    assert env["GF_AUTH_ANONYMOUS_ENABLED"] == "false"
    assert env["GF_USERS_ALLOW_SIGN_UP"] == "false"
    assert COMPOSE["secrets"]["grafana_admin"]["file"] == "./secrets/grafana-admin"


def test_prometheus_keeps_90_days():
    assert "--storage.tsdb.retention.time=90d" in SERVICES["prometheus"]["command"]


def test_prometheus_scrapes_only_declared_addresses():
    declared = set(SEED.values()) | {"127.0.0.1", LAB_HOST}
    for job in PROM["scrape_configs"]:
        for sc in job["static_configs"]:
            for t in sc["targets"]:
                assert t.rsplit(":", 1)[0] in declared, (job["job_name"], t)
    for am in PROM["alerting"]["alertmanagers"]:
        for sc in am["static_configs"]:
            for t in sc["targets"]:
                assert t.rsplit(":", 1)[0] == SEED["alertmanager"]


def test_prometheus_scrapes_every_gnmic_endpoint():
    gnmic_ports = sorted([int(o["listen"].lstrip(":")) for o in GNMIC["outputs"].values()] + [7890])
    scraped = sorted(int(t.rsplit(":", 1)[1]) for job in PROM["scrape_configs"] for sc in job["static_configs"]
                     for t in sc["targets"] if t.startswith(SEED["gnmic"] + ":"))
    assert scraped == gnmic_ports


def test_every_subscription_goes_to_a_defined_output():
    for name, sub in GNMIC["subscriptions"].items():
        for out in sub["outputs"]:
            assert out in GNMIC["outputs"], (name, out)


def test_state_enums_become_numbers():
    procs = GNMIC["outputs"]["prom-state"]["event-processors"]
    for p in procs:
        assert p in GNMIC["processors"], p
    assert GNMIC["outputs"]["prom-state"]["strings-as-labels"] is False


def test_grafana_data_source_is_prometheus_at_its_address():
    ds = yaml.safe_load((OBS / "grafana" / "provisioning" / "datasources" / "prometheus.yaml").read_text())
    assert ds["datasources"][0]["url"] == f"http://{SEED['prometheus']}:9090"


def test_prometheus_scrapes_the_collector_exporter_on_the_lab_host():
    from collector import exporter
    host, port = exporter.LISTEN
    assert host == LAB_HOST == "10.255.255.254"
    jobs = {j["job_name"]: j for j in PROM["scrape_configs"]}
    assert [t for sc in jobs["collector"]["static_configs"] for t in sc["targets"]] == [f"{host}:{port}"]
    others = [t for name, j in jobs.items() if name != "collector" for sc in j["static_configs"] for t in sc["targets"]]
    assert not [t for t in others if t.startswith(LAB_HOST + ":")]
