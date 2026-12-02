# Pinned versions

Every image and tool in this lab is pinned to an exact version.
"Pinned" = tested in this lab. "Target" = current release, confirmed
and pinned when its phase starts.

Last reviewed: 2026-12-02

## Host (Intel NUC, WSL2 Ubuntu)

| Tool | Version | Status | Notes |
|---|---|---|---|
| Docker Engine | 29.7.1 | Pinned | |
| containerlab | 0.83.0 | Pinned | Upgraded from 0.77.0 on 2026-12-01 |
| uv | 0.12.21 | Pinned | Python and package manager |
| Python (project) | 3.13.15 | Pinned | .python-version pins 3.13 (patch updates allowed); system Python  3.10 (EOL) is not used |

## Lab images

| Image | Version | Phase | Status | Notes |
|---|---|---|---|---|
| Arista cEOS | ceos:4.34.0F | 1 | Pinned | Not distributed; bring your own (see README) |
| Alpine Linux (hosts) | alpine:3.24.4 | 1 | Pinned | Branch hosts and dc-srv-01; sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf |
| Nautobot | 3.2.10 (`networktocode/nautobot:3.2.10-py3.13`) | 2 | Pinned | sha256:1a3550d0de2c07c20b17c6ea6e1a4cada445ec378fc86ff0d9d9988a5fa1c31c |
| PostgreSQL | 17.12 (`postgres:17.12-alpine`) | 2 | Pinned | sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73 |
| Redis | 7.4.12 (`redis:7.4.12-alpine`) | 2 | Pinned | sha256:7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe |
| TACACS+ (tac_plus-ng) | Upstream commit | 3 | Decided | Built from source in services/, pinned to a commit |
| NTP server | - | 3 | Target | |
| gnmic | - | 6 | Target | |
| Prometheus | - | 6 | Target | |
| Grafana | - | 6 | Target | |
