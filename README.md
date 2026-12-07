# NetOps Reference Lab

A data center and five branch sites, built so that the source of truth drives
everything: add a site in Nautobot, and the configuration, the deployment, the
backup and the monitoring follow. Every design and hardening decision cites a
published standard.

**Live build status:** [devnetauto.com/lab](https://devnetauto.com/lab), read from
[`status.json`](status.json) in this repository.

> **v1 is in progress.** The topology, the source of truth, config generation
> with deployment, DDI (DNS, DHCP, IPAM, plus RADIUS and 802.1X) and backups are
> built and verified: every router is configured from Nautobot by the lab's own
> executor and orchestrator, backed up daily and after every change with no secret
> stored, and a read-only collector checks DNS, DHCP and the backups against
> Nautobot. Telemetry and evidence follow. See the status page for where the build
> is today.

![NetOps Reference Lab v1 topology](docs/img/topology-v1.svg)

## What it is

An enterprise WAN in hub-and-spoke form, running on [containerlab](https://containerlab.dev):

- **2 data center cores** and **5 branch routers** (Arista cEOS), every branch
  dual-homed to both cores over eBGP.
- **One Linux host per branch** (eight VLANs, each with a DHCP lease and an
  802.1X-authenticated port) and **three DC servers** running Kea DHCP (an HA pair
  with dynamic DNS) and BIND (a hidden primary and two secondaries), so there is
  real traffic and real endpoints to observe.
- **Out-of-band management** for every device, in a dedicated management VRF.
- **Nautobot** as the source of truth. Nornir renders and pushes configuration from
  it; Nautobot itself never touches the network.

Branch 5 is cabled from the start but is **not** in the source of truth: adding it
in Nautobot and watching it come up is the demo.

### The loop it demonstrates

```
Intent (Nautobot) -> collect current state -> validate -> approve
   -> deploy (Nornir) -> collect again -> evidence (Git, dashboard)
```

Reading the network and changing it are kept separate. Collection runs before a
change, to record the starting state, and after it, to verify the result. Data
that is missing, failed or stale is shown as unknown, never as healthy.

## Read an address, know where you are

The numbering is a rule, not a list. The site number appears in the address, the
AS number and the management address.

| Example | Reads as |
|---|---|
| `10.3.40.10` | Site 3, VLAN 40 (voice), host `.10` |
| `10.3.0.1` | Site 3 router loopback |
| `10.3.1.0/31` | Site 3 WAN link to core 1 |
| `AS 65003` | Site 3 |
| `10.255.3.1` | Site 3 router, out-of-band management |

Full design: [docs/01-topology.md](docs/01-topology.md).

## Built to published standards

Each control is traced to its source in
[docs/00-design-references.md](docs/00-design-references.md). Among them:

- **BGP session protection:** per-neighbor authentication, TTL security, route
  limits and prefix filters (RFC 7454), with BFD for fast failover (RFC 5880).
- **Out-of-band management** in a dedicated VRF (NSA guidance, DISA Arista STIG).
- **VLAN hygiene:** VLAN 1 unused, a native VLAN that carries nothing else, unused
  ports shut and parked (NSA Network Infrastructure Security Guidance).
- **AAA** through two TACACS+ servers, with the local account for emergencies only,
  and **time** from two authenticated NTP servers (NSA guidance).
- **Logging** to two syslog receivers over mutual TLS (RFC 5425, NSA guidance,
  DISA STIG), with certificates from the lab's own CA in Vault.
- **DNS** for both planes from a hidden primary and two secondaries, authoritative
  only, zone transfers signed (NIST SP 800-81r3), with every record from Nautobot.
- **DHCP** from a Kea hot-standby pair through the branch relays, with DHCP
  snooping and option 82 on the branch gateways, and each client's name published
  by dynamic DNS (RFC 2136, RFC 4703).
- **802.1X with EAP-TLS** on every branch host port, checked by two RADIUS
  servers over TLS (RFC 6614, DISA STIG), with certificates from dedicated CAs.
- **Backups:** every router's configuration is taken daily and after each change by
  Nautobot's Golden Config with a read-only account (DISA ARST-ND-000820), every key
  and password rewritten to its reference name so no secret is stored, in a private
  repository. The lab's own secrets store and database are backed up daily, encrypted
  on the host before they leave, to a locked off-site bucket, with a tested restore
  (NIST SP 800-53 CP-9). Design: [docs/06-backups-design.md](docs/06-backups-design.md).
- **A line-by-line STIG audit** of the rendered config against the DISA Arista EOS
  STIGs, with every gap fixed or recorded as a deviation
  ([docs/04-stig-audit.md](docs/04-stig-audit.md)).
- **Addressing:** `/31` point-to-point links (RFC 3021) and private ASNs (RFC 6996).

Every tool and image is pinned to an exact version, with image digests, in
[standards/versions.md](standards/versions.md).

## Repository layout

```
docs/               design, standards references, topology diagram
topology/           containerlab topology (15 nodes, 19 links)
nautobot/           Nautobot in Docker Compose
  seed/             the intent: sites.yaml, and seed.py that loads it
standards/          pinned versions
status.json         build status shown on the project page
services/           TACACS+ and NTP (Phase 3); Vault, syslog receivers (Phase 4);
                    BIND, Kea, RADIUS, 802.1X supplicants (Phase 5)
executor/           the only code that writes: config push, DNS, DHCP, certificates
orchestrator/       approvals, sequencing, verification, rollback, run records
collector/          read-only checks against intent (DDI check, Phase 5; backup check, Phase 6)
labstate/           the lab's own state: Vault snapshot and Nautobot dump, restore test (Phase 6)
backup_rules/       rules that keep secrets out of router backups (Phase 6)
templates/          configuration templates (Phase 4)
observability/      gNMI telemetry, Prometheus, Grafana (Phase 7)
```

## Run it

These steps bring up the topology and the source of truth. The services built on
them (Vault, TACACS+, NTP, syslog, DNS, DHCP, RADIUS, backups) each have their design,
and how each was built and proven, in [docs/](docs/).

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
one journal line per run, and a file in Downloads when it turns red.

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
`0 created, 0 updated`.

Start the lab before Nautobot: Nautobot joins the lab's management network.

### Stop it

```
cd nautobot && docker compose down && cd ..     # add -v to also delete Nautobot's data
containerlab destroy -t topology/lab.clab.yml
```

Stop Nautobot first, so the lab's management network is free to remove.

## License

[Apache License 2.0](LICENSE). Vendor images are not included and are covered by
their own licenses.
