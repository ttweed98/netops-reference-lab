# 01 — Topology and addressing (v1)

**Status:** Draft for review · 2026-12-01 · design standards A–G approved (see [00-design-references.md](00-design-references.md))
**Scope:** NetOps Reference Lab v1 (all Arista cEOS). Replaces the draft IPAM in the handover.

## Why this design

This lab models an **enterprise WAN**: one data center and the branch sites that connect back to it. Traffic flows branch → DC, so the design is hub-and-spoke with every branch dual-homed to two DC cores. A data center spine/leaf fabric solves a different problem (server-to-server traffic inside one DC) and is on the v2 list, behind the cores.

Everything is numbered so that **an address tells you where you are without looking it up.**

## Topology

![NetOps Reference Lab v1 topology](img/topology-v1.svg)

Dashed = cabled from the start, bootstrap config only. br5 is configured live from Nautobot in the demo.

### Nodes

| Node | Role | Image |
|---|---|---|
| dc-core-01, dc-core-02 | DC core / WAN edge | `ceos:4.34.0F` |
| br1-rtr-01 … br5-rtr-01 | Branch router (L3 + VLANs) | `ceos:4.34.0F` |
| dc-srv-01 | DC server (traffic target; Kea DHCP and a DNS secondary from Phase 5) | Alpine Linux |
| dc-srv-02 | DC server on VLAN 31 (Kea DHCP HA partner and a DNS secondary, Phase 5) | Alpine Linux |
| dc-ns-01 | DC hidden primary DNS for the data plane (Phase 5) | Alpine Linux |
| br1-host-01 … br5-host-01 | Branch endpoints (one VLAN sub-interface per VLAN) | Alpine Linux |

7 cEOS + 6 Linux containers (8 from Phase 5), plus services (Nautobot, 2× TACACS+, 2× NTP, gnmic, Prometheus, Grafana). Estimated total: ~16–20 GB of the NUC's 28 GB available.

## The numbering rule

**Site number = second octet = last digit of the AS = third octet of the mgmt address.**

| Site | Number | Block | AS | Mgmt range |
|---|---|---|---|---|
| Data center | 0 | `10.0.0.0/16` | 65000 | `10.255.0.x` |
| Branch 1 | 1 | `10.1.0.0/16` | 65001 | `10.255.1.x` |
| Branch 2 | 2 | `10.2.0.0/16` | 65002 | `10.255.2.x` |
| Branch 3 | 3 | `10.3.0.0/16` | 65003 | `10.255.3.x` |
| Branch 4 | 4 | `10.4.0.0/16` | 65004 | `10.255.4.x` |
| Branch 5 (demo) | 5 | `10.5.0.0/16` | 65005 | `10.255.5.x` |

Each site is a `/16`, so a whole site can be summarized as one route.

### Third octet = purpose

| Third octet | Use |
|---|---|
| `0` | Loopbacks (`/32`), also the BGP router ID |
| `1` | WAN point-to-point links (`/31`) |
| `2`–`9` | Reserved for future infrastructure |
| `10` and up | **VLAN ID.** Each VLAN is `10.<site>.<vlan>.0/24`, gateway `.1` |

### VLANs (same at every branch)

| VLAN | Name | Subnet at site N | Spares in its block |
|---|---|---|---|
| 10 | DATA | `10.N.10.0/24` | 11–19 (e.g. 11 DATA2) |
| 20 | PRINTERS | `10.N.20.0/24` | 21–29 |
| 30 | SERVERS | `10.N.30.0/24` | 31–39 |
| 40 | VOICE | `10.N.40.0/24` | 41–49 |
| 50 | WIRELESS_USERS | `10.N.50.0/24` | 51–59 |
| 60 | WIRELESS_APS | `10.N.60.0/24` | 61–69 |
| 100 | SECURITY | `10.N.100.0/24` | 101–109 |
| 200 | NETWORK_MGT | `10.N.200.0/24` | 201–209 |

- Gateway (SVI on the branch router) is always `.1`; the branch host's address in each VLAN is `.10`.
- VLAN 1 is not used, and is suspended on every router (DISA ARST-RT-000260, Phase 5).
- **VLAN 200 NETWORK_MGT** is in-band management inside a site (local switches, APs). It is separate from the lab's out-of-band network `10.255.0.0/16`.
- **Only VLANs 10–255 can be routed** (have an SVI and a subnet), because the VLAN ID is the third octet. VLANs above 255 are Layer 2 only.
- The DC uses two server VLANs, one per core: **VLAN 30 SERVERS** `10.0.30.0/24`, gateway `10.0.30.1` on dc-core-01, dc-srv-01 at `10.0.30.10` and dc-ns-01 at `10.0.30.12`; **VLAN 31 SERVERS2** `10.0.31.0/24` (Phase 5), gateway `10.0.31.1` on dc-core-02, dc-srv-02 at `10.0.31.11`. A DC server's data-plane address ends in the same number as its management address.

### Layer-2-only VLANs (no SVI, no subnet)

| VLAN | Name | Use | Source |
|---|---|---|---|
| 998 | PARKING | Every unused port: shut down and placed here | NSA §9.4 |
| 999 | NATIVE | Native VLAN on every trunk, carries nothing else | NSA §9.3; Cisco Campus guide, *Native VLAN Best Practices* |

Trunks allow **only the VLANs in use** and are set to trunk mode explicitly; access ports are set to access mode explicitly (no dynamic trunking). Sources: NSA §9.1, §9.3; Cisco Campus guide, *Trunk VLAN Best Practices*.

### Loopbacks

| Device | Loopback0 |
|---|---|
| dc-core-01 | `10.0.0.1/32` |
| dc-core-02 | `10.0.0.2/32` |
| brN-rtr-01 | `10.N.0.1/32` |

### Out-of-band management (`10.255.0.0/16`)

Every router's `Management0` sits in a dedicated VRF named **`MGMT`**, so management traffic never touches the data plane (Arista AVD reference design; DISA Arista STIG ARST-L2-000200; NSA *Performing Out-of-Band Network Management*).

| Device | Mgmt IP |
|---|---|
| dc-core-01 / dc-core-02 | `10.255.0.1` / `10.255.0.2` |
| dc-srv-01 / dc-srv-02 / dc-ns-01 | `10.255.0.10` / `10.255.0.11` / `10.255.0.12` |
| brN-rtr-01 | `10.255.N.1` |
| brN-host-01 | `10.255.N.10` |
| Nautobot | `10.255.100.10` |
| TACACS+ servers (two, per NSA §4.1) | `10.255.100.21`, `10.255.100.22` |
| NTP servers (two, per NSA §6.4) | `10.255.100.31`, `10.255.100.32` |
| gnmic / Prometheus / Grafana | `10.255.100.41` / `.42` / `.43` |
| Docker bridge gateway | `10.255.255.254` (moved off `.1` so dc-core-01 can have it) |

## Cabling

Rule: on a core, **the port number is the branch number.** On a branch, `eth1` goes to core-01, `eth2` to core-02, `eth3` to the LAN.

| Device | eth1 | eth2 | eth3 | eth4 | eth5 | eth6 | eth7 | eth8 |
|---|---|---|---|---|---|---|---|---|
| dc-core-01 | br1 | br2 | br3 | br4 | br5 | dc-core-02 | dc-srv-01 | dc-ns-01 (Phase 5) |
| dc-core-02 | br1 | br2 | br3 | br4 | br5 | dc-core-01 | dc-srv-02 (Phase 5) | (empty) |
| brN-rtr-01 | dc-core-01 | dc-core-02 | brN-host-01 (trunk) | | | | | |

### Point-to-point links

**The core takes the even address and the branch takes the odd one.**

| Link | Subnet | A side | B side |
|---|---|---|---|
| dc-core-01 eth6 ↔ dc-core-02 eth6 | `10.0.1.0/31` | core-01 `.0` | core-02 `.1` |
| dc-core-01 ethN ↔ brN-rtr-01 eth1 | `10.N.1.0/31` | core-01 `.0` | brN `.1` |
| dc-core-02 ethN ↔ brN-rtr-01 eth2 | `10.N.1.2/31` | core-02 `.2` | brN `.3` |

Example, branch 3: `10.3.1.0/31` (core-01 `.0`, br3 `.1`) and `10.3.1.2/31` (core-02 `.2`, br3 `.3`).

11 links in total: 5 branches × 2 + 1 between the cores.

### LAN segments

| Link | Mode |
|---|---|
| brN-rtr-01 eth3 ↔ brN-host-01 eth1 | 802.1Q trunk, all 8 VLANs; host has one sub-interface per VLAN |
| dc-core-01 eth7 ↔ dc-srv-01 eth1 | Access port, VLAN 30 |
| dc-core-01 eth8 ↔ dc-ns-01 eth1 | Access port, VLAN 30 (Phase 5) |
| dc-core-02 eth7 ↔ dc-srv-02 eth1 | Access port, VLAN 31 (Phase 5) |

## Routing

- **eBGP** from each branch to both cores, on the `/31` link addresses.
- **iBGP** between the two cores on `10.0.1.0/31`. No IGP in v1, so the cores need `next-hop-self` toward each other (otherwise each core learns branch routes with a next hop it can't reach).
- Branches advertise their loopback and VLAN subnets. Whether they advertise the individual prefixes or the site aggregate `10.N.0.0/16` is decided in Phase 4.

### BGP session hardening (every WAN session)

| Control | Source |
|---|---|
| Authentication with a unique key per neighbor (MD5; TCP-AO where the platform supports it) | NSA §8.3; RFC 7454 §5.1 |
| GTSM / TTL security on directly connected eBGP peers | RFC 7454 §5.2; DISA Arista STIG ARST-RT-000600 |
| Maximum-routes limit on every peer | RFC 7454 §8; DISA Arista STIG ARST-RT-000560 |
| Prefix filters: branch N announces only `10.N.0.0/16` space; the cores accept from branch N only `10.N.0.0/16` up to `/32` | RFC 7454 §6.3 |
| Control-plane ACL: TCP 179 only from configured neighbors | RFC 7454 §4 |
| BFD on every WAN BGP session, for sub-second failover | RFC 5880; Arista AVD reference design |

Exact EOS syntax is verified on cEOS 4.34.0F in Phase 4 before it goes into a template.

### Management network and the host LAN

The out-of-band network is 10.255.0.0/16 on the Docker bridge `netops-mgmt`
(gateway 10.255.255.254). All lab services attach to it.

The lab host's own LAN is 10.0.0.0/24, which overlaps the DC site block
(10.0.0.0/16). This is safe only because the data plane has no path to the host.

**Rule:** never add a route from the host or any service into the lab's
10.0.x data plane. Services reach devices only through 10.255.0.0/16.

## Management-plane standards (every device)

| Standard | Source |
|---|---|
| AAA through two TACACS+ servers; local account used only when both are unreachable | NSA §4.1, §4.2, §5.4 |
| SSH v2 only; management access limited to admin sources; exec timeout ≤ 5 min | NSA §7.4, §7.11.1 |
| No more than three failed login attempts | NSA §4.6 |
| Login banner | NSA §10.1 |
| NTP from both lab NTP servers, with authentication; timestamps in UTC | NSA §6.3, §6.4 |
| SNMP v1/v2c disabled (telemetry uses gNMI) | NSA §7.1 |

## Quick read

`10.3.40.10` → branch 3, VLAN 40 VOICE, the branch host. AS 65003. Router managed at `10.255.3.1`.

## Deferred to v2

DC spine/leaf fabric behind the cores · dc-srv-01 dual-homed to both cores · **inter-VLAN filtering (NSA §2.2)** · remote syslog / Loki (NSA §6.1–6.2) · Cisco and Juniper branches · everything else on the handover's v2 list.
