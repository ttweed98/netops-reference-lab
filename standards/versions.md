# Pinned versions

Every image and tool in this lab is pinned to an exact version.
"Pinned" = tested in this lab. "Target" = current release, confirmed
and pinned when its phase starts.

Last reviewed: 2026-12-01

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
| Alpine Linux (hosts) | alpine:3.24.4 | 1 | Pinned | Branch hosts and dc-srv-01 |
| Nautobot | 3.2.10 | 2 | Target | |
| PostgreSQL | 14+ | 2 | Target | Exact tag chosen in Phase 2 |
| Redis | - | 2 | Target | Exact tag chosen in Phase 2 |
| TACACS+ (tac_plus-ng) | Upstream commit | 3 | Decided | Built from source in services/, pinned to a commit |
| NTP server | - | 3 | Target | |
| gnmic | - | 6 | Target | |
| Prometheus | - | 6 | Target | |
| Grafana | - | 6 | Target | |
