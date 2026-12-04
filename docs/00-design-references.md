# 00 — Design references and consensus

**Status:** Approved 2026-12-01 — A–G adopted for v1; H deferred to v2
**Purpose:** Every design decision in this lab points to a published source. This file holds the sources, what each one says, where our v1 design already matches, and the changes the sources call for.

## How the sources are weighted

| Tier | Sources | Why they count |
|---|---|---|
| 1. Standards | IETF RFCs / BCPs (RFC 3021, 6996, 7454) | The protocol rules themselves |
| 2. Government hardening | NSA *Network Infrastructure Security Guidance* (Mar 2022), NSA *Performing Out-of-Band Network Management* (Sep 2020), DISA STIGs for Arista EOS and Cisco IOS XE | Prescriptive, audited, vendor-neutral |
| 3. Vendor design | Cisco *Enterprise Campus Infrastructure Best Practices Guide* (2014), Cisco *Unified Branch Design Guide* (CVD, updated Jun 2026), Arista AVD reference designs | How the vendors build it |
| 4. Practitioner | ipSpace.net (Ivan Pepelnjak, co-author of RFC 7454) | Real-world design reasoning |

When sources disagree, the higher tier wins, and the disagreement is written down (see "Where sources conflict").

**A caveat on Cisco:** Cisco's current branch CVD is built on SD-WAN / Meraki Auto VPN, not hand-configured BGP. So for WAN routing, this lab leans on the RFCs, the STIGs and Arista's reference designs, and uses Cisco for campus, VLAN and addressing practice.

---

## Part 1 — Where the v1 design already matches

| # | Our decision | What the sources say | Source |
|---|---|---|---|
| 1 | Structured addressing: one summarizable `/16` per site, third octet = purpose/VLAN | Design "structured IP subnet plans for easy expansion"; aggregate a block's networks into one summary toward the core | Cisco Enterprise Campus Infrastructure Best Practices Guide, *EIGRP Route Summarization Best Practices* |
| 2 | Collapsed design (cores do DC core + WAN edge; one router per branch) | In smaller networks the hierarchical layers can collapse into fewer devices, but the functions remain | Cisco Press, chapter on the hierarchical network model and the Cisco Enterprise Architecture model |
| 3 | Private ASNs 65000–65005 | 64512–65534 is reserved for private use | RFC 6996; IANA special-purpose AS registry |
| 4 | eBGP from branches to the hub, one ASN per branch | Use EBGP in a hub-and-spoke access network, with private AS numbers on the spokes | ipSpace.net, *BGP Routing in DMVPN Access Network* |
| 5 | Shared ASN on the two cores, unique ASN per downstream site | Arista's reference design gives all spines one ASN and each leaf pair its own private ASN | Arista AVD, *Single DC L3LS* example |
| 6 | `/31` on every point-to-point link | Standards-track use of 31-bit masks on point-to-point links; both addresses are host addresses | RFC 3021 |
| 7 | Loopback0 `/32` as the BGP router ID | Use loopback-based router IDs | Cisco Campus guide (*Stability*); Arista AVD (Loopback0 = router ID) |
| 8 | Dual-homed branches, two cores | Build redundant physical connections at every tier; define more than one hub | Cisco Campus guide (*Layer 3 links*); Cisco Unified Branch Design Guide (hub redundancy) |
| 9 | Out-of-band management network for every device | Isolate management traffic from operational traffic over an alternate path | NSA, *Performing Out-of-Band Network Management*; CISA, *Securing Network Infrastructure Devices* |
| 10 | Separate VLANs per function (data, printers, servers, voice, wireless, security) | Use VLANs to separate workstations, servers, printers, telecom systems and other peripherals | NSA Network Infrastructure Security Guidance §2.2 |
| 11 | VLAN 1 not used | Move management and operational traffic off the default VLAN | NSA §9.3; Arista STIG ARST-L2-000200 |
| 12 | TACACS+ on every device, local account as fallback | Centralized AAA first; local accounts only when every AAA server is unreachable | NSA §4.2, §5.4 |
| 13 | Hostnames lowercase, `site-role-number` (`br3-rtr-01`) | Arista's reference designs use lowercase `site-role-number` names (`dc1-spine1`, `dc1-leaf1a`) | Arista AVD |

## Part 2 — Changes the sources call for

Each item is a proposal. Nothing goes into `01-topology.md` until it's approved.

### A. Management VRF (APPROVED for v1)
Put `Management1` in a dedicated management VRF named `MGMT`, so management traffic can never route through the data plane.
- Arista AVD: out-of-band management on `Management1` in VRF `MGMT`.
- DISA Arista STIG ARST-L2-000200: management goes through a dedicated management VRF, not the default VLAN.

### B. Native VLAN and unused ports (APPROVED for v1)
- Trunks get a **unique native VLAN used only for trunking**, and allow **only the VLANs actually used** (NSA §9.3; Cisco Campus guide, *Native VLAN Best Practices* and *Trunk VLAN Best Practices*).
- Unused ports are **shut down** and placed in an **unused, disabled, non-default VLAN** (NSA §9.4).
- Trunk and access modes are set explicitly, with no dynamic trunking (NSA §9.1).

Proposed numbers: **VLAN 999 NATIVE** (trunk native only, no SVI) and **VLAN 998 PARKING** (unused ports, no SVI). These only exist at Layer 2, so they don't need a subnet.

**This adds a rule to the addressing plan:** the third octet only goes to 255, so **only VLANs 10–255 can be routed (have an SVI)**. VLANs above 255 are Layer-2 only. All eight of your VLANs fit (the highest is 200).

### C. BGP session hardening (APPROVED for v1, in the Phase 4 templates)

| Control | Source |
|---|---|
| Authentication on every peer, with a **unique key per neighbor** (MD5; TCP-AO is preferred where the platform supports it) | NSA §8.3; RFC 7454 §5.1; DISA Arista RTR STIG AMLS-L3-000220 (older Arista STIG) |
| **GTSM / TTL security** on directly connected eBGP peers | RFC 7454 §5.2; DISA Arista STIG ARST-RT-000600 |
| **Maximum-routes limit** on every peer | RFC 7454 §8; DISA Arista STIG ARST-RT-000560 |
| **Prefix filters both ways:** a branch announces only its own `10.N.0.0/16` space; the cores accept from branch N only `10.N.0.0/16`, up to `/32` | RFC 7454 §6.3 (leaf networks) |
| **Control-plane ACL:** TCP 179 only from configured neighbors | RFC 7454 §4 |

The exact EOS syntax gets checked on cEOS 4.34.0F in Phase 4 before it goes into a template.

### D. BFD on the WAN BGP sessions (APPROVED for v1)
BFD detects a link failure in well under a second; plain BGP waits for its hold timer. That makes the dual-homed failover visible in the demo. Arista's reference design applies BFD (300 ms, multiplier 3) to its BGP overlay sessions.
- Arista AVD, *Single DC L3LS* example (BFD 300/300/3)
- RFC 5880 (BFD)

### E. Two TACACS+ servers instead of one (APPROVED for v1)
NSA §4.1: deploy **at least two** AAA servers, each with a unique key. In containers, the second one costs almost nothing, and it lets the demo show AAA surviving a server failure. Proposed addresses: `10.255.100.21` and `10.255.100.22`.

### F. Login and management-plane hardening (APPROVED for v1, in the base template)
- SSH v2 only, VTY/management ACL to admin sources only, exec timeout ≤ 5 min (NSA §7.11.1, §7.4)
- No more than three failed logins (NSA §4.6)
- Login banner (NSA §10.1)
- SNMP v1/v2c off. This lab uses gNMI; if SNMP is ever added, it's SNMPv3 with auth + privacy only (NSA §7.1, §7.11.3).

### G. NTP and syslog — DECIDED: minimal NTP (two servers) in v1; syslog/Loki stays in v2
NSA §6 asks for remote syslog to two servers and NTP from two sources, with authentication. The handover has **NTP/syslog/Loki in v2**. Two options:
- **Keep it in v2** and record it as a known gap in the README.
- **Bring minimal NTP into v1** (two NTP containers on `10.255.100.x`). Correct timestamps matter for the backups, the telemetry and the demo. Syslog/Loki stays in v2.

**Superseded 2026-12-04 for syslog:** the STIG audit (`docs/04-stig-audit.md`, ARST-ND-000850, CAT I) brought syslog into v1: two rsyslog receivers with mutual TLS, designed in `docs/05-syslog-design.md`. Loki stays a v2 decision.

### H. Inter-VLAN filtering — DECIDED: v2
NSA §2.2 recommends ACLs to restrict traffic between VLANs (for example, SECURITY cameras shouldn't reach DATA). That's a policy layer on top of the topology, so it fits v2.

## Where sources conflict

| Topic | Conflict | Our choice |
|---|---|---|
| VLAN 1 as native VLAN | Cisco's Unified Branch CVD keeps VLAN 1 as the native VLAN, and says automation constraints drove some of its choices. NSA §9.3 and the Cisco Campus guide say use a unique, unused native VLAN. | Follow NSA and the Campus guide (Tier 2 over Tier 3, and no automation constraint applies here) |
| Management | Cisco's Unified Branch uses an in-band management VLAN (999). NSA prefers out-of-band. | Out-of-band (`10.255.0.0/16`) for the lab devices; VLAN 200 stays as the in-band example for site devices |

## Sources

**Standards**
- RFC 3021, *Using 31-Bit Prefixes on IPv4 Point-to-Point Links* — https://www.rfc-editor.org/rfc/rfc3021
- RFC 6996 / BCP 6, *Autonomous System (AS) Reservation for Private Use* — https://www.rfc-editor.org/rfc/rfc6996
- IANA, *Special-Purpose AS Numbers* — https://www.iana.org/assignments/iana-as-numbers-special-registry
- RFC 7454 / BCP 194, *BGP Operations and Security* — https://www.rfc-editor.org/rfc/rfc7454
- RFC 5880, *Bidirectional Forwarding Detection* — https://www.rfc-editor.org/rfc/rfc5880

**Government hardening**
- NSA, *Network Infrastructure Security Guidance* (PP-22-0266, v1.0, Mar 2022), the version read for this doc — https://www.aha.org/system/files/media/file/2022/03/nsa-network-infrastructure-security-guidance-for-network-administrators-march-2022.pdf (NSA has since republished the guide; section numbers here refer to v1.0. NSA announcement: https://www.nsa.gov/Press-Room/News-Highlights/Article/Article/2949885)
- NSA, *Performing Out-of-Band Network Management* (Sep 2020) — https://media.defense.gov/2020/Sep/17/2002499616/-1/-1/0/PERFORMING_OUT_OF_BAND_NETWORK_MANAGEMENT20200911.PDF
- CISA, *Securing Network Infrastructure Devices* (ST18-001) — https://cisa.gov/tips/st18-001
- DISA, *Arista MLS EOS 4.x Router STIG* (ARST-RT-000560 max prefixes, ARST-RT-000600 GTSM) and *L2S STIG* (ARST-L2-000200 management VRF) — rule text viewable at https://stigviewer.com/stig/arista_mls_eos_4.2x_router/2023-01-17/finding/V-256039

**Vendor design**
- Cisco, *Enterprise Campus Infrastructure Best Practices Guide* (Dec 2014) — https://www.cisco.com/c/dam/global/shared/assets/pdf/en-04/cisco_enterprise_campus_infrastructure_design_guide_1.pdf
- Cisco, *Unified Branch Design Guide* (CVD) — https://www.cisco.com/c/en/us/td/docs/solutions/CVD/Campus/cisco_unified_branch_design_guide.html
- Cisco Press, chapter on the hierarchical network model and Cisco Enterprise Architecture model — https://www.ciscopress.com/articles/article.asp?p=2698000
- Arista AVD, *Single DC L3LS* reference example — https://avd.arista.com/5.7/ansible_collections/arista/avd/examples/single-dc-l3ls/index.html

**Practitioner**
- Ivan Pepelnjak, *BGP Routing in DMVPN Access Network* (ipSpace.net) — https://www.ipspace.net/BGP_Routing_in_DMVPN_Access_Network
