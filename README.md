# NetOps Reference Lab

A complete enterprise network automation system you can run on one machine: an
Arista WAN of two data center cores and five branches, every service such a network
depends on, and the automation that configures, verifies, backs up and watches it
all. Every device is configured from a source of truth (Nautobot), every change is
approved, committed with a timer and verified, and every check reports green, red or
grey with its source and the time it was read. Every design and hardening decision
cites the published standard it comes from.

**Live build status:** [devnetauto.com/lab](https://devnetauto.com/lab), read from
[`status.json`](status.json) in this repository.

> **Where v1 stands.** Phases 0 to 6 are done, and Phase 7 (monitoring and evidence)
> is built up to compliance: the topology, the source of truth, config generation
> and deployment, DDI with RADIUS and 802.1X, backups, streaming telemetry, the
> evidence model and per-feature compliance all run and are proven. Still to come:
> alerts, single-feature pushes from approved plans, per-secret hashes in run
> records, then the recorded demo (Phase 8). Details under [Status](#status).

![NetOps Reference Lab v1 topology](docs/img/topology-v1.svg)

## Contents

- [What the lab shows](#what-the-lab-shows)
- [What is included](#what-is-included)
- [How a change is made](#how-a-change-is-made)
- [Evidence: green, red, grey](#evidence-green-red-grey)
- [What runs on its own](#what-runs-on-its-own)
- [Built to published standards](#built-to-published-standards)
- [Status](#status)
- [Repository layout](#repository-layout)
- [Run it](#run-it)
- [Credits and license](#credits-and-license)

## What the lab shows

The lab is organized around the six building blocks of the
[NAF Framework](https://reference.networkautomation.forum/Framework/Framework/)
(Network Automation Forum), and every design decision is tagged with the clause it
meets:

| Block | In this lab |
|---|---|
| **Intent** | Nautobot: sites, devices, IPAM, VLANs, BGP, DNS records, config context, secret *references* (never values) |
| **Executor** | `executor/`: the only code that writes to a device or service: config push, certificates, DNS records, host addresses |
| **Orchestration** | `orchestrator/`: approval, sequencing, commit confirm, verification, rollback decisions, run records, scheduled work. It never opens a device session itself |
| **Collector** | `collector/` and gnmic: read-only accounts that read the routers, Nautobot, DNS, DHCP, Golden Config and Git |
| **Observability** | Prometheus, recording rules that compare state with intent, Golden Config compliance per feature, config history in Git |
| **Presentation** | Nautobot, Grafana dashboards, this README and the status page |

Three rules hold everywhere:

- **Reading the network and changing it are kept apart.** Each reader has its own
  read-only credential; nothing that reads can write.
- **Intent drives everything.** No router has a hand-typed line: every config is
  rendered from Nautobot, and every expected value a check uses comes from Nautobot.
- **Missing data is never healthy data.** Failed, partial or stale collection shows
  as grey, never as green.

The demo (Phase 8) shows the loop in about five minutes: branch 5 is cabled from the
start but not in Nautobot; adding it there renders its config, deploys it, gives its
host a DHCP lease whose name resolves, lands its backup in Git and turns its
dashboard rows green.

## What is included

### The network (containerlab: 15 nodes, 19 links)

| Node | Count | What it is |
|---|---|---|
| `dc-core-01`, `dc-core-02` | 2 | Arista cEOS 4.34.0F data center cores, AS 65000, iBGP between them |
| `br1-rtr-01` to `br5-rtr-01` | 5 | Arista cEOS branch routers, AS 65001-65005, each dual-homed to both cores over eBGP with BFD. br5 boots with the bootstrap config only: it is the demo |
| `br1-host-01` to `br5-host-01` | 5 | Alpine hosts behind each branch: eight VLAN sub-interfaces over an 802.1Q trunk, each with a DHCP lease, behind an 802.1X-authenticated port |
| `dc-srv-01`, `dc-srv-02`, `dc-ns-01` | 3 | Alpine data center servers: the Kea DHCP pair and the data-plane name servers run inside them |

Every device also has an out-of-band management address in a dedicated `MGMT` VRF on
`10.255.0.0/16`. The numbering is a rule, not a list:

| Example | Reads as |
|---|---|
| `10.3.40.10` | Site 3, VLAN 40 (voice), host `.10` |
| `10.3.0.1` | Site 3 router loopback |
| `10.3.1.0/31` | Site 3 WAN link to core 1 |
| `AS 65003` | Site 3 |
| `10.255.3.1` | Site 3 router, out-of-band management |

Full design: [docs/01-topology.md](docs/01-topology.md); BGP:
[docs/03-bgp-design.md](docs/03-bgp-design.md).

### Services (Docker Compose, on the management network)

| Service | Count | Role | Design |
|---|---|---|---|
| **Nautobot 3.2** with Golden Config, BGP Models, DNS Models, Nornir and the Vault secrets provider | 1 (web, worker, scheduler, PostgreSQL, Redis) | Source of truth; renders intended configs; takes backups; runs compliance | [docs/02](docs/02-phase4-5-design.md) |
| **HashiCorp Vault 2.2** | 1 | Every secret and every AppRole; three certificate authorities under an offline lab root: routers and services (`pki_int`), Kea (`pki_kea`), 802.1X (`pki_8021x`) | docs/02 §4.2, §4.13 |
| **TACACS+** (tac_plus-ng, built from source) | 2 | Login and per-command authorization for every router, gNMI calls included | docs/02 §4.8 |
| **NTP** (chrony 4.9, built from source) | 2 | Authenticated time for every router | docs/04 DV-10 |
| **Syslog** (rsyslog) | 2 | Receivers over mutual TLS (RFC 5425), 90 days kept | [docs/05](docs/05-syslog-design.md) |
| **DNS** (BIND 9.20) | 6 | Two planes (management and data), each a hidden primary and two secondaries; authoritative only; records published from Nautobot by signed updates | docs/02 §5.10 |
| **DHCP** (Kea 3.0) with **dynamic DNS** (Kea D2) | 2 + 2 | Hot-standby pair serving 32 relayed branch subnets; reservations from Nautobot; every client named in DNS | docs/02 §5.11-§5.13 |
| **RADIUS** (FreeRADIUS 3.2, built from source) | 2 | 802.1X with EAP-TLS for the branch host ports, reached by the routers over RadSec (RFC 6614) | docs/02 §5.16 |
| **802.1X supplicants** (wpa_supplicant) | 4 | One beside each branch host, holding that host's certificate | docs/02 §5.16 |
| **gnmic, Prometheus, Grafana, Alertmanager** | 4 | Streaming telemetry over gNMI, 90 days of history, dashboards | [docs/07](docs/07-observability-design.md) |

On the lab host itself (systemd): the **collector exporter**, which serves intent from
Nautobot, the check tools' results and the readings gNMI can't give, to Prometheus;
and the timers listed under [What runs on its own](#what-runs-on-its-own).

Three Git repositories hold the lab's state: this one (templates, contexts, rules,
code; public), `netops-lab-intended` (rendered intended configs, secret references
only) and `netops-lab-backups` (router backups and run records; private).

### The automation (Python 3.13, about 750 offline tests in CI)

| Package | Commands | What it does |
|---|---|---|
| `executor/` | `precheck`, `diff`, `certificate`, `hosts`, `kea render`, `dns render`, `radius render`, `supplicants` | The only writer. Loads a full config into an EOS config session, shows the redacted diff, commits with a timer, confirms or rolls back; installs router certificates (key generated on the router); renders service configs from Nautobot |
| `orchestrator/` | `push`, `renew`, `rekey`, `topology`, `hosts`, `dns`, `supplicants`, `backup-schedule`, `compliance-schedule` | Runs each change through the ten steps below, decides confirm or rollback, writes the run record; renews certificates on a schedule under a written standing approval; rotates BGP keys one AS at a time with no session reset |
| `collector/` | `ddi`, `backups`, `compliance`, `targets`, `exporter` | Read-only checks against intent: DNS and DHCP (578 checks), backups (30), compliance (54); gnmic's target list; the Prometheus exporter |
| `labstate/` | `backup`, `restore-test` | The lab's own state: a Vault snapshot and a Nautobot dump, encrypted on the host, kept off site in a locked bucket; a restore test that proves both come back |

Config generation is Jinja: one template per feature (`templates/arista_eos/`), one
GraphQL query per device (`graphql_queries/sotagg.graphql`), settings that Nautobot's
models lack in schema-checked config contexts (`config_contexts/`,
`config_context_schemas/`).

## How a change is made

Every router change is one run with one run ID
([docs/02 §4.7](docs/02-phase4-5-design.md)):

1. Assign a run ID and lock the device.
2. Re-render intent and check it hasn't changed since render.
3. Pre-checks and a snapshot of the running config.
4. Load the full config into an EOS config session and read back the diff; nothing committed.
5. Show the diff with secrets redacted and risky sections first; a person approves by **typing the run ID**.
6. Commit with **commit confirm** (120 s timer).
7. Wait for convergence.
8. Verify three levels: config reads back as intended; BGP and ports; TACACS+ login, NTP sync, a syslog message at both receivers, and the hosts behind the router (lease, name, 802.1X).
9. All green: confirm. Anything red: roll back.
10. Write the run record to Git; back the router up and run compliance on it.

The record names what changed, every check with its raw reply, the timings and the
outcome, and the router's running config is then named by that run ID
(`config_version`) on every graph.

## Evidence: green, red, grey

Prometheus recording rules turn every check into one series, `netops_evidence`, with
the value 0 green (matches intent), 1 red (drift) or 2 grey (unknown or stale), and a
second series with the time it was read. About 815 rows today:

| Check | Rows | Compared |
|---|---|---|
| BGP sessions | 18 | gNMI state against the sessions Nautobot expects (a peer not yet Active is grey, never green) |
| BFD | 16 | eAPI reading for every eBGP session end |
| Ports | 50 | admin and oper state against each port's intended state, Management0 included |
| Cables | 18 | LLDP neighbour against the cable in Nautobot |
| LLDP on Management0 | 6 | must have none (catches a known boot drift) |
| 802.1X ports, supplicants | 4 + 4 | port Authorized, supplicant AUTHENTICATED |
| DNS and DHCP | 578 | every record on both secondaries, serials, Kea HA, reservations, DDNS names |
| Backups | 30 | login, last attempt, freshness, no secret value, in Git |
| Compliance | 54 | 6 routers x 9 features, backup against intended in Golden Config |
| Sources | 37 | every reader itself: answering and fresh |

A reader that stops, a router that can't be reached or a result past its limit turns
its rows grey, never green. That was proven by stopping gnmic, stopping the exporter
and freezing a router. Fault tests turned exactly the expected rows red and green
again: a WAN link down, BFD dropped, and a router restart whose boot drift showed
as one red compliance feature until a push restored it. Two Grafana dashboards,
**Evidence** and **Router (telemetry)**, are provisioned from this repository. Design
and proofs: [docs/07](docs/07-observability-design.md).

## What runs on its own

| When (lab host) | What |
|---|---|
| Daily 01:43 New York | Lab-state backup: Vault snapshot and Nautobot dump, encrypted with age, uploaded to Cloudflare R2 (locked 7 days, kept 30) |
| Daily 07:13 UTC | Golden Config backs up every router to `netops-lab-backups` (Nautobot scheduled job) |
| Daily 07:23 UTC | Golden Config compliance for every router (Nautobot scheduled job) |
| Daily 05:47 New York | Certificate renewal for routers, syslog receivers, Kea, RADIUS and 802.1X hosts, when due, under standing approval [SA-001](approvals/certificate-renewal.yml) |
| Every 15 min | Host clock watch; DNS and DHCP check |
| Hourly | Backup check (minute 23); compliance check (minute 33) |
| Always | Collector exporter (scraped every 15 s); gnmic streaming telemetry |

Anything that ends red or grey also leaves a file in a reports folder on the host.
Unit files: [ops/systemd/](ops/systemd/).

## Built to published standards

Each control is traced to its source in
[docs/00-design-references.md](docs/00-design-references.md). Among them:

- **BGP session protection:** per-neighbor authentication, TTL security, route
  limits and prefix filters (RFC 7454, RFC 8212), with BFD (RFC 5880); keys rotated
  with no session reset.
- **Out-of-band management** in a dedicated VRF (NSA guidance, DISA Arista STIG).
- **VLAN hygiene:** VLAN 1 suspended, a native VLAN that carries nothing else, unused
  ports shut and parked, loop guard (NSA guidance, DISA STIG).
- **AAA** through two TACACS+ servers with per-command authorization, the local
  account for emergencies only, and **one account per role**: executor (writes),
  collector and backup (read only), telemetry (gNMI Get only). Every gNMI call is
  authorized and accounted (Arista Security Advisory 0099).
- **Time** from two authenticated NTP servers (NSA guidance).
- **Logging** to two syslog receivers over mutual TLS (RFC 5425, DISA STIG).
- **Certificates** from the lab's own CAs in Vault: eAPI and gNMI over verified TLS,
  keys generated on the router, renewed before expiry.
- **DNS** for both planes from a hidden primary and two secondaries, authoritative
  only, transfers and updates signed (NIST SP 800-81r3).
- **DHCP** from a Kea hot-standby pair through the branch relays, with DHCP snooping
  and option 82 on the branch gateways, and dynamic DNS (RFC 2136, RFC 4703).
- **802.1X with EAP-TLS** on every branch host port, two RADIUS servers over TLS
  (RFC 5216, RFC 6614, DISA STIG), failing closed.
- **Backups:** every router's config daily and after each change, taken with a
  read-only account (DISA ARST-ND-000820), every secret rewritten to its reference
  name; the lab's own state encrypted off site with a tested restore (NIST SP 800-53
  CP-9). [docs/06](docs/06-backups-design.md).
- **A line-by-line STIG audit** of the rendered config against the DISA Arista EOS
  STIGs, each gap fixed or recorded as a deviation
  ([docs/04-stig-audit.md](docs/04-stig-audit.md)).
- **Addressing:** `/31` point-to-point links (RFC 3021) and private ASNs (RFC 6996).

CI (GitHub Actions) checks on every push: YAML, config-context schemas, that every
router renders with its must-have lines and matches its golden file, that the
compliance rules cover every rendered line exactly once, the offline tests (with the
diagram), the Prometheus rules and their unit tests, and a secret scan of the full
history. Every tool and image is pinned to an exact version, with image digests, in
[standards/versions.md](standards/versions.md).

## Status

| Phase | What | State |
|---|---|---|
| 0 | Repo, design and standards | Done |
| 1 | Topology in containerlab | Done |
| 2 | Nautobot as source of truth | Done |
| 3 | TACACS+ and NTP | Done |
| 4 | Config generation and deploy | Done: every router configured from intent with commit confirm |
| 5 | DDI: DHCP, DNS, IPAM, RADIUS, 802.1X | Done |
| 6 | Backups to Git | Done: router backups, lab-state backups, restore test |
| 7 | Monitoring and evidence | **In progress:** telemetry, evidence, dashboards and compliance done; alerts, single-feature pushes from approved Golden Config plans and per-secret hashes in run records to come |
| 8 | README and recorded demo | Next: "Add branch" for br5, the recording |

Each phase's design doc records what was decided, how it was built and the evidence
that it works. Known limits of the platform are recorded as deviations (docs/03,
docs/04), not hidden: for example, cEOS has no TCP-AO, uRPF, IP source guard or
storm control.

## Repository layout

```
docs/                     design and proof for each phase, standards references, topology diagram
  runbook.md              bring-up order, recovery, health checks, routine operations
topology/                 containerlab topology (15 nodes, 19 links) and the router bootstrap config
nautobot/                 Nautobot image and Compose project
  seed/                   the intent: sites.yaml, and seed.py that loads it
  setup/                  settings for Git repos, Golden Config, compliance, the collector's user
config_contexts/          settings Nautobot's models don't hold (services, BGP, Nornir)
config_context_schemas/   their JSON schemas
graphql_queries/          the one query Golden Config runs per device
templates/                configuration templates, one per feature
compliance/               Golden Config compliance features and rules
backup_rules/             rules that rewrite secrets to references in router backups
approvals/                standing approvals (scheduled certificate renewal)
executor/                 the only code that writes
orchestrator/             approvals, sequencing, verification, rollback, run records, schedules
collector/                read-only checks and the Prometheus exporter
labstate/                 Vault snapshot and Nautobot dump, restore test
services/                 Vault, TACACS+, NTP, syslog, DNS, Kea, RADIUS, supplicants, lab-state backup
observability/            gnmic, Prometheus (rules and their tests), Grafana dashboards, Alertmanager
ops/                      systemd units, install scripts, deploy-key scripts, pinned SSH host key
standards/                pinned versions, STIG rule list tool
tests/                    offline tests, render and golden files, read-only cEOS proof scripts
status.json               build status shown on the project page
```

## Run it

The quick start below brings up the network and the source of truth. The rest of
the lab (Vault and its CAs, every service, the observability stack, the timers) is
built in the order in [docs/runbook.md](docs/runbook.md), which also covers the
daily start order, recovery after a power loss, health checks and routine
operations.

### Requirements

- Linux or WSL2 with Docker and containerlab (versions in
  [standards/versions.md](standards/versions.md)), and
  [uv](https://docs.astral.sh/uv/) for Python.
- About 16 GB of free memory for the lab and its services.
- The management network uses `10.255.0.0/16`. It must not overlap any network
  your machine already uses.

### Keep the host clock right

Every container in the lab, the routers included, runs on your machine's clock.
A container can't set that clock, so the lab's two NTP servers serve it as it is
(stratum 10) and every device agrees with it (deviation DV-10 in
[docs/04-stig-audit.md](docs/04-stig-audit.md)). Lab time is therefore only as
good as the host's. Check it before pushing configuration:

```
sh services/tests/check_host_clock.sh    # PASS when within 0.128 s of pool.ntp.org
```

On **Linux**, keep a time client running on the host (systemd-timesyncd or chrony).

On **WSL2**, the clock comes from Windows, and two Windows defaults let it drift
(found while building this lab, 2026-12-05). In an elevated PowerShell:

```
Set-Service w32time -StartupType Automatic    # the service is trigger-started and can stop
Start-Service w32time
Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Config' -Name MaxAllowedPhaseOffset -Value 0
Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\NtpClient' -Name SpecialPollInterval -Value 900 -Type DWord
w32tm /config /update                         # below 1 s Windows only slews, too slowly to catch up
w32tm /resync /force
```

The third line matters as much as the first two. A stand-alone Windows PC syncs on a
fixed interval (`time.windows.com,0x9`), and this one's was 32768 s (9.1 hours): the NUC
drifted about 0.75 s between syncs (2026-12-06). Windows then reports
`SpecialPollInterval: 1024`: it never polls more often than 2^`MinPollInterval` (10), so the
clock is synced about every 17 minutes, which keeps this NUC within about 15 ms.

To see drift as it happens rather than at the next push, the lab measures the clock every
15 minutes from a systemd timer (`ops/systemd/netops-clock-watch.*`, `ops/clock-watch.sh`):
one journal line per run, and a file in the reports folder when it turns red.

WSL2 follows the Windows clock, but not at once: allow a minute or two, then run
the check again. Avoid stepping the WSL clock by hand with `sudo date -s "@$(…)"`:
the time is worked out before `sudo` asks for the password, so the step lands in
the past. If you must, run `sudo -v` first.

Why it matters: EOS's NTP daemon won't report "synchronised" while its servers
are more than 128 ms from the clock it runs on, and the orchestrator rolls a
push back when NTP isn't synchronised.

### Bring your own cEOS image

Vendor images are never published here. Download **cEOS-lab 4.34.0F** from
[arista.com](https://www.arista.com/en/support/software-download) (a free account
is required) and import it under the tag the topology expects:

```
docker import <downloaded cEOS-lab 4.34.0F .tar.xz file> ceos:4.34.0F
```

### Start the lab, then Nautobot

The routers boot from a bootstrap config that carries the one local account, whose
password comes from Vault, so a fresh build renders it first
([docs/runbook.md](docs/runbook.md), step 2). Then:

```
# 1. The network (prefix with sudo if your user can't run containerlab directly)
containerlab deploy -t topology/lab.clab.yml

# 2. Nautobot: create .env from the example and replace every change-me
cd nautobot
cp .env.example .env
docker compose up -d        # first start takes 3-5 minutes
cd ..

# 3. Load the intent
uv sync
uv run python nautobot/seed/seed.py --plan   # show what will be loaded; changes nothing
uv run python nautobot/seed/seed.py          # load it
```

Nautobot is then at <http://localhost:8080> (log in with the superuser from
`nautobot/.env`). The seed script is safe to run again: a second run reports
`0 created, 0 updated`. Start the lab before Nautobot: Nautobot joins the lab's
management network. Grafana is at <http://localhost:3000> and Prometheus at
<http://localhost:9090> once the observability stack runs; every web interface is
published on 127.0.0.1 only.

### Stop it

```
cd observability && docker compose down && cd ..
cd services && docker compose down && cd ..
cd nautobot && docker compose down && cd ..     # add -v to also delete Nautobot's data
cd services/vault && docker compose down && cd ../..
containerlab destroy -t topology/lab.clab.yml
```

Stop everything on the management network before the lab, so the network is free
to remove. Don't add `--cleanup` to `containerlab destroy` unless you mean to delete
the lab directory, where each router keeps its saved config.

## Credits and license

Built from public documentation and published standards only. The design draws on
Sif Baksh's writing on observability and on collectors and executors, Christian
Adell's *Designing Network Automation at Scale* and *Modern Network Observability*
(with David Flores and Josh VanDeraa), Kirk Byers' Netmiko, NAPALM and Nornir work,
Narbik Kocharians' BGP material, the NAF Framework, NIST, NSA and DISA guidance, and
the RFCs and project documentation cited in each doc. Every source is credited in
[ACKNOWLEDGMENTS.md](ACKNOWLEDGMENTS.md).

[Apache License 2.0](LICENSE). Vendor images are not included and are covered by
their own licenses.
