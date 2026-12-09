# NetOps Reference Lab

**A reference implementation of the
[NAF Framework](https://reference.networkautomation.forum/Framework/Framework/)
(Network Automation Forum) on a working network.** The lab takes the framework's six
building blocks (Intent, Executor, Collector, Observability, Orchestration and
Presentation) and builds each one for real around an Arista enterprise WAN: two data
center cores, five branches, and every service such a network depends on. Every
component exists to meet a NAF clause or a published standard, and the design docs
say which.

## Purpose

The lab exists to show, end to end and in code anyone can read and run, what
network automation built to a framework looks like in practice:

- **Every block of the NAF Framework, built and working together,** with each design
  decision tagged with the NAF clause it meets (MUST, SHOULD or MAY). Where NAF is
  silent (DNS, DHCP, credentials, testing), the decision cites the standard that
  covers it.
- **The source of truth drives everything.** No router has a hand-typed line: every
  config is rendered from Nautobot, and every value a check expects comes from
  Nautobot.
- **Reading the network and changing it are kept apart.** Each reader has its own
  read-only credential; only the executor writes, and only after a person approves.
- **Every change is safe and traceable:** a redacted diff, an approval, a commit that
  rolls itself back unless verified, and a run record in Git.
- **Every result is evidence:** green (matches intent), red (drift) or grey (unknown
  or stale), with its source and the time it was read. **Missing data is never
  healthy data.**
- **Every hardening decision cites a published source** (RFCs, NIST, NSA, DISA STIGs,
  vendor guidance), and every gap is either fixed or recorded as a deviation.

The demo (Phase 8) shows the whole loop in about five minutes: branch 5 is cabled
from the start but not in Nautobot; adding it there renders its config, deploys it,
gives its host a DHCP lease whose name resolves, lands its backup in Git and turns
its dashboard rows green.

**Live build status:** [devnetauto.com/lab](https://devnetauto.com/lab), read from
[`status.json`](status.json) in this repository.

> **Where v1 stands.** Phases 0 to 7 are done: the topology, the source of truth,
> config generation and deployment, DDI with RADIUS and 802.1X, backups, streaming
> telemetry, the evidence model, per-feature compliance, alerts, single-feature pushes
> from approved plans and per-secret hashes in run records all run and are proven.
> Next is Phase 8: adding a branch from Nautobot end to end, and the recorded demo.
> Details under [Status](#status).

![NetOps Reference Lab v1 topology](docs/img/topology-v1.svg)

## Contents

- [Built on the NAF Framework](#built-on-the-naf-framework)
- [What is included, and why](#what-is-included-and-why)
- [Automating a site](#automating-a-site)
- [How a change is made](#how-a-change-is-made)
- [Backups](#backups)
- [How it checks things](#how-it-checks-things)
- [What runs on its own](#what-runs-on-its-own)
- [Built to published standards](#built-to-published-standards)
- [Status](#status)
- [Repository layout](#repository-layout)
- [Run it](#run-it)
- [Credits and license](#credits-and-license)

## Built on the NAF Framework

The NAF Framework divides a network automation system into six building blocks, each
with MUST, SHOULD and MAY requirements; the network itself sits outside them. The lab
is organized the same way: each block is a separate component with its own role,
credentials and code, and they meet only through defined interfaces.

| NAF block | What NAF asks of it (key clauses) | How this lab meets it |
|---|---|---|
| **Intent** | MUST represent every network aspect in structured form (addressing, routing, secrets, policies); MUST support create, read, update, delete; MUST expose a documented API; SHOULD give one consistent view of the desired state | **Nautobot**: sites, devices, IPAM, VLANs, cables, BGP (BGP Models app), DNS records (DNS Models app), schema-checked config contexts, and secret *references* (never values). Loaded from `nautobot/seed/sites.yaml` |
| **Executor** | MUST use the network's write interfaces; input SHOULD come from intended state; SHOULD offer a dry run; SHOULD be transactional and idempotent | **`executor/`** (Nornir, NAPALM over eAPI): the only code that writes. Loads the full intended config into an EOS config session and reads back the diff (dry run), commits with a timer (transactional), confirms or rolls back; also writes DNS records, host addresses, certificates and service configs, all from Nautobot |
| **Collector** | MUST retrieve live data through read interfaces; SHOULD normalize it | **gnmic** (streaming gNMI as `svc-telemetry`), **`collector/`** (eAPI `show` reads as `svc-collector`, DNS and DHCP reads, Nautobot through a read-only token, Git through a read-only key) and **Golden Config backups** (as `svc-backup`). None of them can write |
| **Observability** | MUST keep history with programmatic access; SHOULD have a query language; SHOULD raise events when actual differs from intended; MAY enrich data with intent | **Prometheus** (90 days, PromQL), **recording rules** that join telemetry with intent from Nautobot into green, red or grey evidence, **Golden Config compliance** per feature, config history in Git; **alerts** on red or stale evidence, each tested with promtool |
| **Orchestration** | MUST coordinate the other blocks and MUST NOT touch the network; SHOULD support rollback, dry run, scheduling, logging and traceability | **`orchestrator/`**: the ten-step change workflow, approval by typed run ID, the rollback decision, a run record per change in Git, scheduled work under a written standing approval. It never opens a device session |
| **Presentation** | MUST provide robust authentication and authorization | **Nautobot** and **Grafana** (signed in, published on 127.0.0.1 only, dashboards provisioned from Git), the [status page](https://devnetauto.com/lab) |
| *All blocks* | SHOULD use version control and CI/CD | Everything in Git; GitHub Actions checks every push (see [Built to published standards](#built-to-published-standards)) |

The services the blocks depend on (Vault, TACACS+, NTP, syslog, DNS, DHCP, RADIUS) are
infrastructure, not NAF blocks; NAF is silent on them, so each follows the standard
that covers it. The full mapping, with the clause each decision meets:
[docs/02 §3](docs/02-phase4-5-design.md) and [docs/07 §1](docs/07-observability-design.md).

The design also follows Sif Baksh's *Collector vs Executor* and *Observability Is
Not Monitoring* (read and write paths apart; state plus intent, change and history;
three states) and Christian Adell's *Designing Network Automation at Scale*.

## What is included, and why

### The network (containerlab: 15 nodes, 19 links)

| Component | Count | Why it is in the design |
|---|---|---|
| Data center cores `dc-core-01/02` (Arista cEOS), AS 65000, iBGP between them | 2 | The hub of a hub-and-spoke enterprise WAN; two of them, so every branch and server has a redundant path |
| Branch routers `br1-rtr-01` to `br5-rtr-01`, AS 65001-65005, eBGP to both cores with BFD | 5 | Dual-homed branches, the most common enterprise WAN shape. br5 boots with the bootstrap config only: adding it in Nautobot is the demo |
| Branch hosts `br1-host-01` to `br5-host-01` (Alpine Linux) | 5 | Real endpoints: eight VLANs each over an 802.1Q trunk, each with a DHCP lease and a DNS name, behind an 802.1X-authenticated port. Without them DHCP, DNS, snooping and 802.1X would be untested |
| DC servers `dc-srv-01`, `dc-srv-02`, `dc-ns-01` (Alpine Linux) | 3 | Hosts for the Kea DHCP pair and the data-plane name servers, on server VLANs behind each core |
| Out-of-band management network `10.255.0.0/16`, `MGMT` VRF on every router | 1 | Management traffic never shares a path with user traffic (NSA out-of-band guidance, DISA STIG); every tool reaches devices only through it |

The numbering is a rule, not a list: the site number is the second octet, the AS
number and the management third octet.

| Example | Reads as |
|---|---|
| `10.3.40.10` | Site 3, VLAN 40 (voice), host `.10` |
| `10.3.0.1` | Site 3 router loopback |
| `10.3.1.0/31` | Site 3 WAN link to core 1 |
| `AS 65003` | Site 3 |
| `10.255.3.1` | Site 3 router, out-of-band management |

Design: [docs/00](docs/00-design-references.md) (sources),
[docs/01](docs/01-topology.md) (topology), [docs/03](docs/03-bgp-design.md) (BGP).

### The tools, what each does here, and why

Every tool is pinned to an exact version (image digests in
[standards/versions.md](standards/versions.md)).

**Lab platform**

| Tool | What it does in the lab | Why it is in the design |
|---|---|---|
| **containerlab** 0.83 | Builds the network from `topology/lab.clab.yml`: 15 nodes, 19 links, the management network; adds a node to the running lab one at a time (`orchestrator topology`) | The whole network as code on one machine, rebuildable in minutes |
| **Arista cEOS** 4.34.0F | The seven routers: BGP, BFD, VLANs, DHCP relay and snooping, 802.1X, eAPI and gNMI | A real network OS with the APIs automation needs; Cisco and Juniper come in v2 |
| **Alpine Linux** 3.24 | Branch hosts and DC servers; the base of every image the lab builds | Small, pinned, with the packages the services need |
| **Docker Compose** | Runs every service as its own project: Nautobot, Vault, `services/`, `observability/` | Each service declared, versioned and restartable |
| **Python 3.13** with **uv** | Runs all the lab's own code with exactly the locked dependencies | Reproducible: `uv sync --locked` gives everyone the same versions |

**Source of truth and automation**

| Tool | What it does in the lab | Why it is in the design |
|---|---|---|
| **Nautobot** 3.2 | Holds every site, device, interface, cable, IP address, prefix, VLAN, BGP session, DNS record and config context, plus the *names* of secrets; loaded from `nautobot/seed/sites.yaml` | NAF Intent: the single source of what the network should be. It never pushes config itself |
| **Golden Config** (Nautobot app) | Renders each router's full intended config from Jinja templates; takes the backups; compares backup with intended per feature (compliance) | Config generation, backup and drift detection from one model, each feature checked on its own |
| **BGP Models**, **DNS Models** (Nautobot apps) | Give BGP sessions and DNS records a real data model | Each value has one owner in intent |
| **Jinja2** templates, one per feature (`templates/arista_eos/`) | Turn intent into config in EOS's own order, each block citing its source | Nine features (platform, logging, dns, aaa, mgmt, login, ntp, interfaces, routing): the same split compliance uses |
| **Nornir**, **NAPALM**, eAPI | The executor's transport: load into an EOS config session, diff, commit with a timer, confirm or roll back | Kirk Byers' libraries; transactional changes (NAF Executor SHOULD) |
| **The lab's own code**: `executor/`, `orchestrator/`, `collector/`, `labstate/` | The writer, the coordinator, the readers and the lab-state backup (see [Automating a site](#automating-a-site)) | The six NAF blocks as separate code, each with its own credentials |
| **Git** and **GitHub Actions** | Hold intent code, templates, rules, intended configs, backups and run records; check every push | NAF: all components SHOULD use version control and CI/CD |

**Secrets and access**

| Tool | What it does in the lab | Why it is in the design |
|---|---|---|
| **HashiCorp Vault** 2.2 | Holds every password and key; one AppRole per consumer, bound to its address; three CAs under an offline lab root: routers and services (`pki_int`), Kea (`pki_kea`), 802.1X (`pki_8021x`); audit log on; manual unseal (2 of 3 keys) | Nothing secret in Git, Nautobot or a log; verified TLS everywhere; router keys generated on the router and never leaving it |
| **TACACS+** (tac_plus-ng, built from source), 2 servers | Every login and every command on every router is authorized and accounted, gNMI calls included; one account per role (below) | Central AAA with the local account for emergencies only (NSA, DISA STIG) |
| **FreeRADIUS** 3.2 (built from source), 2 servers, over RadSec | Checks each branch host's certificate before its switch port opens (802.1X, EAP-TLS); fails closed | Port access control on every branch host port (RFC 5216, RFC 6614, DISA STIG) |
| **wpa_supplicant**, one beside each branch host | Presents the host's own certificate to its router | A real 802.1X client for every port |

**Network services**

| Tool | What it does in the lab | Why it is in the design |
|---|---|---|
| **NTP** (chrony 4.9, built from source), 2 servers | Authenticated time for every router | Logs, certificates and commit timers all depend on it (NSA) |
| **Syslog** (rsyslog), 2 receivers, and a **reader** | Every router logs to both over mutual TLS; files kept 90 days. A small reader with no network and the logs mounted read-only counts maximum-routes, failed-login and BGP notification messages for the alerts | Logs leave the device authenticated and encrypted (RFC 5425, DISA STIG); syslog becomes evidence (NAF Observability) |
| **DNS** (BIND 9.20), 6 servers | Two planes (management and data), each a hidden primary and two secondaries; every record published from Nautobot by signed updates | Authoritative only, transfers and updates signed (NIST SP 800-81r3) |
| **DHCP** (Kea 3.0), hot-standby pair | Serves the 32 branch subnets through the routers' relays; every reservation comes from Nautobot; the standby takes over in about a minute | Addresses from intent that survive a server loss; snooping and option 82 on the gateways |
| **Dynamic DNS** (Kea D2), one per DHCP server | Names every DHCP client in DNS, forward and reverse | Every lease is findable by name (RFC 2136, RFC 4703) |

**Monitoring and evidence**

| Tool | What it does in the lab | Why it is in the design |
|---|---|---|
| **gnmic** 0.50 | Streams port, BGP, LLDP, counters, CPU and memory from every router over gNMI and verified TLS, as a Get-only account | NAF Collector: live state, pushed as it changes |
| **Collector exporter** (the lab's own, on the host) | Serves Nautobot's intent, the check tools' results, the readings gNMI can't give (BFD, 802.1X, snooping counters) and each router's `config_version` | Puts intent next to state in one place |
| **Prometheus** 3.13 | Scrapes every source every 15 s, keeps 90 days, and its recording rules (tested with promtool in CI) turn each check into green, red or grey | NAF Observability: history, a query language, intent against actual |
| **Grafana** 13.3 | Two dashboards provisioned from Git: **Evidence** (every check, red and grey first) and **Router** (one router's telemetry and checks); every change is an annotation | NAF Presentation: signed in, local only |
| **Alertmanager** 0.35 | Sends every alert to the lab's receiver on the host, which leaves one file per alert and router (firing, then resolved) | NAF Observability SHOULD: events when actual differs from intended, tested as code |

**Backups**

| Tool | What it does in the lab | Why it is in the design |
|---|---|---|
| **Golden Config backups** to the private `netops-lab-backups` repository | Every router's running config, daily and after every change, with every secret rewritten to its reference name | Config history and recovery with no secret stored (DISA ARST-ND-000820) |
| **age**, **rclone**, **Cloudflare R2** | Encrypt the Vault snapshot and Nautobot dump on the host and copy them to a locked bucket | The lab's own state off site, restorable (NIST SP 800-53 CP-9) |
| **systemd timers** | Run every scheduled job on the host (see [What runs on its own](#what-runs-on-its-own)) | Unattended, logged, and reporting anything not green |

### Accounts: one per role

| Account | Can do | Why |
|---|---|---|
| `svc-executor` | configure (TACACS+); gNMI Get only | The single writer; every automated change is attributable to it |
| `svc-collector` | `show` commands only; read-only Nautobot token; read-only Git key | The read path can never change anything |
| `svc-backup` | read the config only | Golden Config backups (DISA ARST-ND-000820) |
| `svc-telemetry` | gNMI Get and Subscribe only; Set refused by the router | Streaming telemetry; every gNMI call authorized and accounted (Arista Security Advisory 0099) |
| `netops` | configure, for people (no account may run a gNMI Set) | Human access, authorized and accounted per command |
| `breakglass` (local) | full, local only | Bootstrap and last resort when both TACACS+ servers are down |

## Automating a site

A site is described once, in Nautobot, and everything else is derived from it. Each
step below is a lab command that reads Nautobot, does one job and proves it, and each
change waits for a person to approve it by typing its run ID:

1. **Intent.** The site, its router and host, interfaces, cables, VLANs and prefixes,
   BGP sessions, DNS names and reservations go into Nautobot (`sites.yaml` and the
   seed).
2. **Config.** Golden Config renders the router's full config from the templates; CI
   has already proven every template renders with its must-have lines.
3. **Deploy.** `orchestrator push` installs the router's certificate (key made on the
   router, signed by Vault), loads the config, shows the diff, commits with a 120 s
   timer, verifies and confirms (see [How a change is made](#how-a-change-is-made)).
   The router moves from Staged to Active in Nautobot.
4. **Addresses.** `orchestrator hosts` gives each server its address and each branch
   host a DHCP client per VLAN.
5. **DNS.** `orchestrator dns` publishes Nautobot's records to both planes by signed
   updates.
6. **DHCP.** `executor kea render` builds both Kea servers' config, reservations
   included, from Nautobot; Kea's dynamic DNS names each client as it gets its lease.
7. **802.1X.** `executor radius render` adds the router as a RADIUS client;
   `orchestrator supplicants` gives the host its certificate; the router's port opens
   only for it.
8. **Backup.** The confirmed push asks Golden Config to back the router up and run
   compliance on it; both are recorded in the run record.
9. **Watch.** `collector targets` adds the router to telemetry; from then on its BGP,
   BFD, ports, cables, 802.1X, DNS, DHCP, backups and compliance show green, red or
   grey on the Evidence dashboard.

Phase 8 ties these steps into one "Add branch" job for branch 5, the demo.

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
(`config_version`) on every graph. The record also holds a SHA-256 of every secret the
change sent, never the secret itself, so each key line in a diff is named: EOS
re-encoding a key it stores reversibly ("re-encoded, same secret") or a real change. A
push whose diff holds nothing but re-encoded keys on an unchanged router ends "no
change" and commits nothing.

**One feature at a time.** A change can also come from a Golden Config **config
plan** for one feature: Nautobot works out the lines that bring the feature back to
intent (including the `no` lines that remove what shouldn't be there), a person reads
and approves the plan in Nautobot, and `orchestrator push <router> --plan <id>` merges
it in a config session. Before anything is committed, two checks run on the loaded
session: nothing outside that feature may change, and the feature must then equal
intent; either failing refuses the run. The same commit confirm, verification and
rollback follow, and the plan is marked Completed or Failed in Nautobot. Golden
Config's own deploy stays off: Nautobot never changes the network
([docs/07 §19](docs/07-observability-design.md)).

## Backups

- **Router configs:** Golden Config logs in with the read-only `svc-backup` account
  over verified TLS, takes each router's running config daily (07:13 UTC) and after
  every confirmed change, rewrites every key and password to its reference name
  (`backup_rules/`), and commits it to the private `netops-lab-backups` repository,
  one file per router. The backup check (`collector backups`, hourly) proves for each
  router: the login works, the last attempt succeeded, the backup is under 26 hours
  old, no secret value is in it, and it is in Git.
- **Run records:** every change and scheduled renewal writes a record (what changed,
  each check with its raw reply, timings, outcome) to the same repository, pushed with
  the orchestrator's own deploy key, which has write access to that one repository only.
- **The lab's own state:** every night (01:43 New York) a Vault snapshot and a
  Nautobot database dump are checked, encrypted with age on the host, and uploaded to a
  Cloudflare R2 bucket that refuses deletion for 7 days and keeps 30. A restore test
  (`labstate restore-test`) brings both back in throwaway containers and compares them
  with the live ones.

Design and proof: [docs/06](docs/06-backups-design.md).

## How it checks things

Checking happens at five points, and every result is green (matches intent), red
(drift) or grey (unknown or stale), never green by default:

1. **Before a change, in CI:** every template renders for every router, with its
   must-have lines, matching its golden file; the compliance rules cover every line
   exactly once; config contexts match their schemas; about 860 offline tests; the
   Prometheus rules pass their unit tests; no secret anywhere in Git history.
2. **During a change:** the diff is read before anything commits, and after the
   commit the orchestrator verifies three levels (config reads back as intended; BGP
   and ports; TACACS+ login, NTP sync, a syslog message at both receivers, and every
   host behind the router: lease, name, 802.1X) before it confirms. Anything red rolls
   it back.
3. **All the time, against intent:** Prometheus recording rules join telemetry and
   readings with intent from Nautobot into one series per check, `netops_evidence`
   (0 green, 1 red, 2 grey), with the time it was read:

   | Check | Rows | Green when |
   |---|---|---|
   | BGP sessions | 18 | Established, for every session Nautobot expects (a peer not yet Active is grey) |
   | BFD | 16 | up on every eBGP session end |
   | Ports | 50 | admin and oper state as intended, Management0 included |
   | Cables | 18 | the LLDP neighbour is the cabled device and port |
   | LLDP on Management0 | 6 | no neighbour (catches a known boot drift) |
   | 802.1X ports, supplicants | 4 + 4 | port Authorized, host AUTHENTICATED |
   | DNS and DHCP (`collector ddi`, every 15 min) | 578 | every record on both secondaries, serials equal, Kea HA, reservations held, DDNS names |
   | Backups (`collector backups`, hourly) | 30 | login, attempt, under 26 h, no secret, in Git |
   | Compliance (`collector compliance`, hourly) | 54 | each of 9 features matches intended, on all 6 routers |
   | Sources | 38 | every reader answering and fresh |

4. **By proof:** each phase closes against written done criteria with evidence.
   Stopping gnmic or the exporter, or freezing a router, turned its rows grey and
   never green. A WAN link down and a BFD failure turned exactly the expected rows
   red, and green again after. A router restart's boot drift showed as one red
   compliance feature until a push restored it, and then until an approved
   single-feature plan restored it. Each alert fired on its own fault, left its file
   and cleared.
5. **Alerts:** 14 alerts read the same evidence (a red row raises the alert for its
   check, a grey row only "no fresh reading", never a false "down"), each with a wait
   measured from real faults so a router restart doesn't page, each tested as code in
   CI. Alertmanager sends them to a small receiver on the host that leaves one file
   per alert and router, firing and then resolved.

Design and proofs: [docs/07](docs/07-observability-design.md).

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
| 7 | Monitoring and evidence | Done: telemetry, evidence, dashboards, compliance, alerts, single-feature pushes from approved Golden Config plans, per-secret hashes in run records |
| 8 | README and recorded demo | **In progress:** "Add branch" for br5, the recording |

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

The services (TACACS+, NTP, syslog, DNS, Kea, RADIUS) and the observability stack
(gnmic, Prometheus, Grafana, Alertmanager) start after Vault and Nautobot, each with
its own secrets from Vault; [docs/runbook.md](docs/runbook.md) sections 2 and 3 give
the full order and every command, and section 4 the recovery after the host restarts.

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
