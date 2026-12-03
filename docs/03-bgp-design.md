# BGP Design — NetOps Reference Lab v1

Status: **APPROVED 2026-12-03** (decisions D1–D4 below were made by the lab owner).
Scope: eBGP between the DC and five branches, plus iBGP between the two DC cores, on cEOS 4.34.0F.
NAF tags: `[INTENT]` `[EXECUTOR]` `[COLLECTOR]` `[OBSERVABILITY]` mark which NAF block owns each item.
Requirement tags: **MUST / SHOULD** follow the cited source's own wording.

---

## 1. Owner decisions

| # | Decision | Chosen |
|---|---|---|
| D1 | Where BGP intent lives | **Nautobot BGP Models app** (NTC). It replaces the ASN custom field on Location. |
| D2 | What the cores send to branches | **Default route only** |
| D3 | MD5 instead of TCP-AO / FIPS 198-1 MAC | **Accepted v1 risk**, recorded below. TCP-AO is planned for v2. |
| D4 | How maximum-routes is set | **Rendered from intent** (expected × 2, warning at 75 %) |

## 2. AS plan `[INTENT]`

AS numbers follow the site number, matching the readable addressing (management is 10.255.&lt;site&gt;.x; site 0 is the DC).

| Site | Devices | ASN |
|---|---|---|
| 0 — DC | dc-core-01, dc-core-02 | 65000 (iBGP between the cores) |
| 1–5 — branches | br1-rtr-01 … br5-rtr-01 | 65001 … 65005 |

- All of these are private ASNs (RFC 6996: 64512–65534).
- Each site has its own AS, so no `allowas-in` or `as-override` is needed anywhere. The AS-path loop check is never overridden (RFC 7454 §9). This follows ipSpace's guidance against defeating loop prevention in hub-and-spoke designs.
- `router-id` is Loopback0.
- `no bgp default ipv4-unicast` is rendered, and address families are activated explicitly.

## 3. Sessions

| Session | Type | Transport | Notes |
|---|---|---|---|
| core-0x ↔ br-n | eBGP | directly connected link | Each branch peers with **both** cores |
| core-01 ↔ core-02 | iBGP | Loopback0 ↔ Loopback0 | `update-source Loopback0`, `next-hop-self`, `send-community` (STIG SV-256048) |

**OPEN (confirm from the topology before templating):** how the cores reach each other's Loopback0. The options are a static /32 over the core-to-core link, or a small IGP. Pick the simplest one the topology supports. Do not add an IGP just to have one.

## 4. Route policy `[INTENT → EXECUTOR]`

All of these lines are rendered per neighbor from Nautobot. None is hand-written.

| Direction | Policy | Source |
|---|---|---|
| Branch → core | Permit **only the branch's own /16 aggregate**. Everything else is denied: no transit, and no P2P or loopback prefixes. | RFC 7454 §6.3, §9; STIG SV-255991, SV-256020; NSA 2.4/2.5 |
| Core ← branch | Prefix list allows **only that branch's /16, `le 24`**. The route-map then **sets** (replaces) community `65000:<site>`. | STIG SV-255988 (adapted, see DV-2), SV-255989, SV-256036; RFC 7454 §11 |
| Core → branch | **Default only**: `default-originate`, and the outbound route-map permits only 0.0.0.0/0. | RFC 7454 §6.1.6 (a defined setup); D2 |
| Everywhere | `bgp missing-policy direction in action deny` and `… direction out action deny` | RFC 8212 (EOS is non-compliant by default; these lines emulate it) |
| Everywhere | `bgp enforce-first-as` (EOS default; verify it, and render it only if it is not the default) | STIG SV-255992 |

Notes:

- The community uses `set` without `additive`, so any communities a branch sends are scrubbed on entry (RFC 7454 §11). The community gives monitoring a per-site label.
- The STIG's sample bogon list denies 10.0.0.0/8. Our whole data plane is 10.x, so that list is **not** used. A per-neighbor allow-list rejects bogons by construction (DV-2).

## 5. Session protection

| Control | Setting | Source |
|---|---|---|
| Authentication | MD5, **unique key per peer AS**. Key path in Vault: `secret/lab/bgp/as650NN`. Nautobot Secrets Group `lab-bgp-as650NN`. Golden Config postprocessing resolves it (same path as TACACS/NTP). | STIG SV-256010 (partial, DV-1), SV-256027; NSA 2.6 |
| GTSM | `neighbor X ttl maximum-hops 1` on every eBGP neighbor, **both ends** | RFC 5082; RFC 7454 §5.2 (SHOULD); STIG SV-256039; NSA 2.7 |
| Max prefixes | `maximum-routes` = max(10, expected × 2), warning at 75 %, all from intent | STIG SV-256035; RFC 7454 §8; NSA 2.3 (NSA's example values are explicitly not recommendations) |
| TCP/179 | The control-plane ACL permits BGP only from configured neighbor addresses, in both directions (dst port 179 and src port 179) | RFC 7454 §4; STIG SV-256016; NSA 2.1 |
| BFD | On eBGP sessions, 300 ms × 3 (software BFD on cEOS, so it is not tuned aggressively) | RFC 5880 |
| Neighbor logging | Up/down events go to syslog. Render the line only if `show running-config all` shows it is not the EOS default. | NSA 2.8 |
| Graceful restart | **Not enabled in v1.** BFD-driven failover between the two cores is the intended behaviour. | Design choice |

**Control-plane ACL caution:**

- A custom control-plane ACL **replaces** `default-control-plane-acl`.
- So the replacement must re-permit everything the router needs:
  - BGP: TCP/179, both directions.
  - BFD: UDP 3784/3785.
  - ICMP.
  - Return traffic for NTP and TACACS+.
  - SSH, eAPI and gNMI from the management sources in config context.
- The cEOS syntax check and CI must prove each of these entries is present.

## 6. Deviation register

| ID | Deviation | Why | Compensating control | Fix in |
|---|---|---|---|---|
| DV-1 | MD5, not TCP-AO / FIPS 198-1 MAC (RFC 7454 §5.1, STIG SV-256010) | Arista documents EOS BGP auth as TCP MD5, and TCP-AO does not work on the cEOS container because it uses the Linux TCP stack (netlab BGP lab notes). | GTSM + CP-ACL + unique per-AS keys held in Vault | v2 (full EOS VMs or other vendors) |
| DV-2 | The STIG sample bogon list is not used verbatim | It denies 10/8, our own address space | A strict per-neighbor allow-list (a stronger control) | n/a |
| DV-3 | No hardware CoPP (NSA 2.2) | cEOS forwards in software | The CP-ACL does the restricting | n/a |
| DV-4 | No RPKI/ROV | Private ASNs and internal prefixes; there are no ROAs to validate against | Allow-list filtering | n/a |

## 7. Where each part lives (NAF)

- `[INTENT]` Nautobot BGP Models holds ASNs, routing instances, peer groups, peer endpoints and peerings. Anything the app does not model (maximum-routes expectations, GTSM, BFD timers, community values) goes in config context, keyed by peering role and validated by the JSON Schema in CI. *Check this split against the app's models at install time.*
- `[EXECUTOR]` Golden Config renders the config from GraphQL plus config context, resolves secrets in postprocessing, and Nornir pushes it with commit-confirm.
- `[COLLECTOR]/[OBSERVABILITY]` Neighbor-change syslog, plus the checks in §8, turned into telemetry assertions in Phase 7.

## 8. Verification (each check is also a fault scenario for the demo)

| Test | Expected |
|---|---|
| All sessions | Established: 10 eBGP + 1 iBGP |
| Branch RIB | Exactly one BGP route, 0.0.0.0/0, from both cores |
| Core RIB | Exactly one /16 per branch, carrying community 65000:&lt;site&gt; |
| Leak test: a branch advertises another site's /24 | Rejected at the core; nothing reaches other branches |
| Remove a neighbor's route-map | missing-policy denies; no routes move |
| Wrong MD5 key on one end | That session drops; the other core keeps carrying the branch |
| Exceed maximum-routes | Warning at 75 %, session tear-down at the limit |
| Fail core-01 link | BFD detects it; the branch converges on core-02 in under a second |
| TCP/179 from a non-neighbor | Dropped by the CP-ACL |

## 9. Lines to add to the cEOS syntax check before templating

1. TCP-AO profile form: confirm whether 4.34.0F cEOS accepts it (expected: rejected, or accepted but non-functional).
2. `bgp missing-policy direction in|out action deny`
3. `neighbor X maximum-routes N warning-limit 75 percent` (the exact keyword is unverified)
4. `default-originate` combined with an outbound route-map that permits only 0/0. Confirm the default is still sent.
5. A custom CP-ACL with the BGP, BFD, ICMP, NTP, TACACS+ and management entries
6. `show running-config all | include log-neighbor-changes|enforce-first-as` to read the EOS defaults

## 10. Sources and credit

- RFC 7454 — BGP Operations and Security (Durand, Pepelnjak, Doering)
- RFC 8212 — Default EBGP Route Propagation Behavior without Policies; the `bgp/rfc8212` vendor-compliance list
- RFC 5082 — GTSM · RFC 5880 — BFD · RFC 6996 — Private ASNs · RFC 1997 — Communities · RFC 4271 — BGP-4
- DISA Arista MLS EOS 4.x Router STIG V2R2
- NSA Cybersecurity Report *A Guide to Border Gateway Protocol (BGP) Best Practices* (U/OO/202911-18)
- Arista EOS User Manual (BGP chapter) and Arista TOIs (missing-policy, TCP MD5)
- Ivan Pepelnjak / ipSpace.net — *BGP Routing in DMVPN Access Network*, hub-and-spoke VPN posts, and the netlab BGP labs (TCP-AO on containers)
- Narbik Kocharians — *CCIE Enterprise Infrastructure Foundation*, BGP chapter (Cisco Press), and his BGP best-path video series. These are the method reference for prefix-list/route-map filtering and for the path-selection test between core-01 and core-02.
- Network to Code — Nautobot BGP Models app
- NAF — Network Automation Framework (block placement)
