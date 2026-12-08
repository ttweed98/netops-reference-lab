# Pinned versions

Every image and tool in this lab is pinned to an exact version.
"Pinned" = tested in this lab. "Target" = current release, confirmed
and pinned when its phase starts.

Last reviewed: 2026-12-07

## Host (Intel NUC, WSL2 Ubuntu)

| Tool | Version | Status | Notes |
|---|---|---|---|
| Docker Engine | 29.7.1 | Pinned | |
| containerlab | 0.83.0 | Pinned | Upgraded from 0.77.0 on 2026-12-01 |
| uv | 0.12.21 | Pinned | Python and package manager |
| tacacs_plus (Python, dev) | 2.6 | Pinned | TACACS+ test client used by services/tests/check_tacacs.py |
| Python (project) | 3.13.15 | Pinned | .python-version pins 3.13 (patch updates allowed); system Python  3.10 (EOL) is not used |
| Jinja2 (dev) | 3.1.6 | Pinned | Same as the Nautobot image, so CI renders with Golden Config's engine |
| jsonschema (dev) | 4.26.0 | Pinned | Same as Nautobot; config context validation |
| dnspython (main) | 2.9.2 | Pinned | Signed RFC 2136 updates and keyed zone reads (`orchestrator dns`, docs/02 §5.10) |
| yamllint (dev) | 1.38.0 | Pinned | CI and local |
| pre-commit (dev) | 4.7.0 | Pinned | Runs the gitleaks hook |
| gitleaks | 8.30.1 | Pinned | `tests/gitleaks.sh`; release tarball sha256:551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb |

## Lab images

| Image | Version | Phase | Status | Notes |
|---|---|---|---|---|
| Arista cEOS | ceos:4.34.0F | 1 | Pinned | Not distributed; bring your own (see README) |
| Alpine Linux (hosts) | alpine:3.24.4 | 1 | Pinned | Branch hosts and dc-srv-01; sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf |
| Nautobot | 3.2.10 (`networktocode/nautobot:3.2.10-py3.13`) | 2 | Pinned | sha256:1a3550d0de2c07c20b17c6ea6e1a4cada445ec378fc86ff0d9d9988a5fa1c31c |
| PostgreSQL | 17.12 (`postgres:17.12-alpine`) | 2 | Pinned | sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73 |
| Redis | 7.4.12 (`redis:7.4.12-alpine`) | 2 | Pinned | sha256:7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe |
| TACACS+ (tac_plus-ng) | commit 08019e2 (`tacplus-ng/event-driven-servers` 08019e20898206f6784175f50f2cffa9df58cfa9) | 3 | Pinned | Built from source on alpine:3.24.4; image netops-tacacs:08019e2 |
| NTP server (chrony) | 4.9 (`mlichvar/chrony` tag 4.9, 8df4f1263e206585e6c4e61352d042c2dd12916a) | 3 | Pinned | Built from source with SHA support (Alpine's package is MD5-only); image netops-ntp:4.9 |
| HashiCorp Vault | 2.2.2 | 4 | Pinned | hashicorp/vault:2.2.2@sha256:dfa48c2fa2b0099ccb47681ec5c4804bf5aec9d6879ecfee07ad4b92a5427ad6 |
| Nautobot (lab image) | `netops-nautobot:3.2.10-lab2` | 4 | Pinned | Built locally from the Nautobot image above plus the apps below; `lab1` kept as rollback |
| Syslog receiver (rsyslog) | 8.2610.0-r1 (Alpine v3.24 packages `rsyslog`, `rsyslog-openssl`) | 4 | Pinned | On alpine:3.24.4; image netops-syslog:8.2610.0; TLS (RFC 5425) with the OpenSSL driver (docs/05-syslog-design.md) |
| Syslog reader (Python) | 3.14.10-r2 (Alpine v3.24 package `python3`) | 7 | Pinned | On alpine:3.24.4; image netops-syslog-reader:3.14.10; `services/syslog-reader/reader.py` (stdlib only); no network, the receivers' logs read-only (docs/07 section 17, H4) |
| BIND 9 (name servers) | 9.20.30-r0 (Alpine v3.24 `bind`, `bind-tools`) | 5 | Pinned | On alpine:3.24.4; image netops-bind:9.20.30; ISC extended support version (docs/02 §5.10) |
| Kea DHCPv4 | 3.0.3-r0 (Alpine v3.24 `kea-dhcp4`, `kea-hook-ha`, `kea-hook-lease-cmds`) | 5 | Chosen | ISC's first long-term support line; the image is built in step (d) (docs/02 §5.11). 3.0.4 exists (maintenance, no security fix, not in Alpine v3.24). No `kea-ctrl-agent`: deprecated in 3.0, removed in 3.2 |
| Kea DHCP-DDNS (D2) | 3.0.3-r0 (Alpine v3.24 `kea-dhcp-ddns`), same image `netops-kea:3.0.3` | 5 | Chosen | Step (e) (docs/02 §5.12): one D2 per Kea server, TSIG key from a `secret-file` in tmpfs (Kea 3.1 refuses an inline secret) |
| FreeRADIUS | 3.2.11, built from tag `release_3_2_11` (commit `6f62142bc4bada1fcfe189d8a54855594f4ad68f`) on alpine:3.24.4, image `netops-radius:3.2.11` | 5 | Chosen | Step (h) (docs/02 §5.16, R1): RADIUS/TLS (RFC 6614) and EAP-TLS. Alpine v3.24 ships only 3.0.27, from the branch FreeRADIUS is ending (3.0.28 "likely the last"). The build refuses a tag that no longer points at the commit. Config checked and every EAP-TLS and RADIUS/TLS case run against this build on 2026-12-06 before the image existed |
| wpa_supplicant | 2.11-r4 (Alpine v3.24) | 5 | Chosen | The branch hosts' 802.1X supplicant (wired driver) in image `netops-supplicant:2.11` (`services/supplicant/`), and `eapol_test` (same package) in the RADIUS image for `check_radius.py` |
| gnmic | 0.50.0 (2026-11-20), binary from `ghcr.io/openconfig/gnmic:0.50.0@sha256:b93295aed11b06ff18b1825c9fbc1772a9593b6f7494d0e1244340f09050147c` on alpine:3.24.4 (with Alpine v3.24 `curl`, `jq`), image `netops-gnmic:0.50.0` | 7 | Pinned | `observability/gnmic/` (docs/07 M1, step d). The upstream image is built on `alpine:latest`, so the lab copies the binary onto its pinned base, which also carries the Vault client the entrypoint needs. Host copy for proofs: `ops/install-gnmic.sh`, tarball SHA-256 86b39675…e44319e |
| Prometheus | 3.13.5 (`prom/prometheus:v3.13.5@sha256:aafa9d694e6a883c02db516d9f6e5b84e14195f49a2a6456a4cca815edda72b9`) | 7 | Pinned | 3.13 is the LTS line (supported to 2027-07-31); 3.13.5 (2026-10-21) its newest patch on 2026-12-07. Regular releases (3.16 then) get fixes for about six weeks only |
| Alertmanager | 0.35.0 (`prom/alertmanager:v0.35.0@sha256:e638797febd034838eca8b98cdbd46f951e9bf7f178777aa8669167406a9946c`) | 7 | Pinned | Newest release on 2026-12-07 (2026-11-09); Alertmanager has no LTS line |
| Grafana (OSS) | 13.3.2 (`grafana/grafana:13.3.2@sha256:81556409ba48b2b922e0adb69a2511337d8ba7578f11962eefa6149a2d815101`) | 7 | Pinned | 13.3.2 (2026-11-24) carries the November security fixes; 13.3 gets security fixes to 2027-07-20 |

## Nautobot apps (in `netops-nautobot:3.2.10-lab2`)

All transitive versions are locked in `nautobot/requirements-apps.lock`.

| App | Version |
|---|---|
| nautobot-golden-config | 3.1.0 |
| nautobot-plugin-nornir | 3.4.0 |
| nornir-nautobot | 5.0.1 |
| nautobot-secrets-providers (`hashicorp`) | 4.1.0 (hvac 1.0.2) |
| nautobot-dns-models | 3.0.0 |
| nautobot-bgp-models | 3.1.1 |
| nornir / napalm / netmiko | 3.6.1 / 5.2.0 / 4.8.0 |

## CI (GitHub Actions, pinned by commit SHA)

| Action | Version | Commit |
|---|---|---|
| actions/checkout | v7.0.1 | 3d3c42e5aac5ba805825da76410c181273ba90b1 |
| astral-sh/setup-uv | v10.4.2 | 36300bab3f61b84e19f32b6bd26b7897f3c7e951 |
| Runner | ubuntu-24.04 | |
