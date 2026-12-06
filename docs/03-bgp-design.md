# BGP Design — NetOps Reference Lab v1

Status: **APPROVED 2026-12-03** (decisions D1–D4 below were made by the lab owner). **Amended 2026-12-03** with the cEOS syntax-check results (§9) and decisions D5–D7.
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
| D5 | Policy on the iBGP session between the cores | **Route-map in both directions**: permits the branch /16s (`le 24`) and the DC LAN prefixes; no default route over iBGP |
| D6 | How each site originates its own prefixes | **Static route to Null0 plus a `network` statement** (branch /16). Not `aggregate-address`, which advertises only when a more specific route is already in BGP |
| D7 | TCP-AO, now that the cEOS parser accepts it | **Keep MD5 for v1** (D3 stands), and test TCP-AO on one live session once BGP is up (§8). A pass closes DV-1 early |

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
| core-01 ↔ core-02 | iBGP | Loopback0 ↔ Loopback0 | `update-source Loopback0`, `next-hop-self`, `send-community` (STIG SV-256048); route-map in and out (D5) |

**Loopback0 reachability between the cores (settled 2026-12-03 from `topology/lab.clab.yml`):** the cores share exactly one link, `dc-core-01:eth6` ↔ `dc-core-02:eth6` (`10.0.1.0/31`). With one path there is nothing for an IGP to choose between, so each core gets **one static /32 to the other core's Loopback0, next hop the other end of the Ethernet6 /31**. Addresses come from Nautobot, not the template. No IGP.

*Known v1 limitation:* if Ethernet6 fails, the iBGP session drops with it. Branches stay dual-homed and still reach both cores, but each core loses the routes only the other core holds, such as the other core's server VLAN. A second core-to-core link (or a port-channel) is the fix and is listed for v2 alongside the DC spine/leaf. Fault scenario in §8.

*Detection time (measured 2026-12-05, `bgp_fault_check.py ibgplink`):* a session between loopbacks over a static route does not end when the link dies; it ends when its hold timer runs out. With EOS's default 180 s hold time, iBGP went down **179 s** after Ethernet6 failed. Decision (Tony, 2026-12-05): **keepalive 3 s, hold 9 s** on the iBGP session (config context `lab-bgp`, role `bgp-core-ibgp`; keepalive one third of the hold time, RFC 4271 §4.4 and §10), rendered as `neighbor … timers 3 9` on both cores. Measured after the change: **7.4 s**. The eBGP sessions keep EOS's default timers, because BFD covers them (§5). The second core link stays the real fix, in v2.

## 4. Route policy `[INTENT → EXECUTOR]`

All of these lines are rendered per neighbor from Nautobot. None is hand-written.

| Direction | Policy | Source |
|---|---|---|
| Branch → core | Permit **only the branch's own /16 aggregate**, originated as `ip route 10.N.0.0/16 Null0` plus `network 10.N.0.0/16` (D6). Everything else is denied: no transit, and no P2P or loopback prefixes. | RFC 7454 §6.3, §9; STIG SV-255991, SV-256020; NSA 2.4/2.5 |
| Core ← branch | Prefix list allows **only that branch's /16, `le 24`**. The route-map then **sets** (replaces) community `65000:<site>`. | STIG SV-255988 (adapted, see DV-2), SV-255989, SV-256036; RFC 7454 §11 |
| Core → branch | **Default only**: `default-originate`, and the outbound route-map permits only 0.0.0.0/0. | RFC 7454 §6.1.6 (a defined setup); D2 |
| Core ↔ core (iBGP) | One route-map, used **in and out**, permits the branch /16s (`10.1.0.0/16` … `10.5.0.0/16`, each `le 24`) and the DC LAN prefixes (`10.0.0.0/16 ge 24 le 24`, which leaves out the /32 loopbacks and /31 links). No default route. Each core originates its own server VLAN with a `network` statement (VLAN 30 on core-01, VLAN 31 on core-02), so each learns the other's, plus the branch routes the other core learned while a WAN link is down. | RFC 8212 (missing-policy covers iBGP too); D5 |
| Everywhere | `bgp missing-policy direction in action deny` and `… direction out action deny` | RFC 8212 (EOS is non-compliant by default; these lines emulate it) |
| Everywhere | `bgp enforce-first-as`: **EOS default, so not rendered** (syntax check 2026-12-03: accepted, absent from the diff). Re-checked with `show running-config all` after the first push | STIG SV-255992 |

Notes:

- The community uses `set` without `additive`, so any communities a branch sends are scrubbed on entry (RFC 7454 §11). The community gives monitoring a per-site label.
- **Line order.** EOS writes neighbor lines in this order, and the template follows it so compliance shows only real drift: `remote-as`, `next-hop-self`, `update-source`, `bfd`, `description`, `ttl maximum-hops`, `route-map … in`, `route-map … out`, `password`, `send-community`, `default-originate`, `maximum-routes`. `timers` (iBGP only) comes after `description` and before `route-map … in`, proven identical on both cores by `tests/ceos/candidate_check.py` (2026-12-05). The iBGP neighbor has no `ttl maximum-hops`, so where `timers` falls relative to that line is not yet seen. `network` statements go under `address-family ipv4`.
- The STIG's sample bogon list denies 10.0.0.0/8. Our whole data plane is 10.x, so that list is **not** used. A per-neighbor allow-list rejects bogons by construction (DV-2).

## 5. Session protection

| Control | Setting | Source |
|---|---|---|
| Authentication | MD5, **unique key per peer AS**. Key path in Vault: `secret/lab/bgp/as650NN`. Nautobot **Secret** `lab-bgp-as650NN` (provider HashiCorp Vault), set on each peer endpoint through BGP Models' `secret` field, and held in a **Secrets Group of the same name** (Generic/password). Golden Config's `render_secrets` resolves secrets only by group (`get_secret_by_secret_group_name`), so the template takes the group name from the endpoint's Secret. Same path as TACACS+/NTP. **Rotated 2026-12-06** (all five live keys, one AS per run, `orchestrator rekey`, no session reset: docs/02 §5.15). | STIG SV-256010 (partial, DV-1), SV-256027; NSA 2.6 |
| GTSM | `neighbor X ttl maximum-hops 1` on every eBGP neighbor, **both ends** | RFC 5082; RFC 7454 §5.2 (SHOULD); STIG SV-256039; NSA 2.7 |
| Max prefixes | `maximum-routes` = max(10, expected × 2), warning at 75 %, all from intent. **At the limit EOS sends a Cease and puts the peer into Idle "forever"** (§8, 2026-12-05): it does not restart by itself, so a person must fix the cause and clear the session. Phase 7 alerts on `%BGP-5-IF_MAXROUTESLIMIT` | STIG SV-256035; RFC 7454 §8; NSA 2.3 (NSA's example values are explicitly not recommendations) |
| TCP/179 | The control-plane ACL permits BGP only from configured neighbor addresses, in both directions (dst port 179 and src port 179). **On cEOS there are two layers** (§8, 2026-12-05): EOS compiles the CP-ACL into Linux iptables (chain `EOS_INPUT`, entry for entry), and builds a second filter from the neighbor list (chain `EOS_BGP`: each neighbor accepted, GTSM's TTL check for each eBGP neighbor, then `DROP`). Either layer alone stops a non-neighbor | RFC 7454 §4; STIG SV-256016; NSA 2.1 |
| BFD | On eBGP sessions, 300 ms × 3 (software BFD on cEOS, so it is not tuned aggressively). Measured: BFD alone ended a session in **0.78 s** with both links up (§8). EOS then lets BGP re-establish while BFD is still down (no strict mode configured), so the session runs unprotected; Phase 7 shows "BGP up, BFD down" as red | RFC 5880 |
| Timers | EOS default (60 s keepalive, 180 s hold) on eBGP, where BFD detects failure. **3 s / 9 s on iBGP**, which has no BFD (§3) | RFC 4271 §4.4, §10 |
| Neighbor logging | Up/down events go to syslog. `bgp log-neighbor-changes` is the **EOS default, so not rendered** (syntax check 2026-12-03). Re-checked after the first push. | NSA 2.8 |
| Graceful restart | **Not enabled in v1.** BFD-driven failover between the two cores is the intended behaviour. | Design choice |

**Control-plane ACL caution:**

- A custom control-plane ACL **replaces** `default-control-plane-acl`.
- So the replacement must re-permit everything the router needs:
  - BGP: TCP/179, both directions.
  - BFD: UDP 3784/3785.
  - ICMP.
  - Return traffic for NTP and TACACS+.
  - SSH, eAPI and gNMI from the management sources in config context. EOS writes gNMI's port 6030 as `eq gnmi`, so the template renders that.
  - DHCP relay: UDP bootps/bootpc. The `dhcp-relay` template needs the CPU to receive client broadcasts and server replies (Arista's default ACL permits them; ours must too).
- The cEOS syntax check and CI must prove each of these entries is present.
- IPv6: `default-control-plane-acl` stays applied for IPv6. v1 has no IPv6 addressing, so this is recorded, not changed.

## 6. Deviation register

| ID | Deviation | Why | Compensating control | Fix in |
|---|---|---|---|---|
| DV-1 | MD5, not TCP-AO / FIPS 198-1 MAC (RFC 7454 §5.1, STIG SV-256010) | **TCP-AO does not work in this lab (D7 trial, 2026-12-05, `bgp_fault_check.py tcpao`):** the parser accepts it, but on commit EOS logs `%TCPAO-3-NOT_SUPPORTED_ERROR: … the kernel lacks TCP AO support`, the session stays Idle (`UnsupportedTcpAuthConfig`), and br1's BGP agent terminated and was restarted, bouncing its other session for about 2 s. cEOS runs on the host's kernel: here the WSL2 kernel 6.18.58.1-microsoft-standard-WSL2, built with `CONFIG_TCP_AO` not set (`CONFIG_TCP_MD5SIG=y`). **TCP MD5 is proven enforced** (§8 "Wrong MD5 key"). | GTSM + CP-ACL (two layers) + unique per-AS keys held in Vault | v2. A host kernel built with `CONFIG_TCP_AO=y` (Linux 6.7 or later) might be enough; that is unproven, as is whether EOS then works. Otherwise full EOS VMs or other vendors |
| DV-2 | The STIG sample bogon list is not used verbatim | It denies 10/8, our own address space | A strict per-neighbor allow-list (a stronger control) | n/a |
| DV-3 | No hardware CoPP (NSA 2.2) | cEOS forwards in software | The CP-ACL does the restricting | n/a |
| DV-4 | No RPKI/ROV | Private ASNs and internal prefixes; there are no ROAs to validate against | Allow-list filtering | n/a |

## 7. Where each part lives (NAF)

- `[INTENT]` Split checked against BGP Models 3.1.1 at install time (2026-12-03):
  - **BGP Models** (loaded by `nautobot/seed/seed.py`): autonomous systems, one routing instance per router (router-id = Loopback0), an `ipv4_unicast` address family on each, one peering per session with two peer endpoints (source IP; `Loopback0` as source interface for iBGP), an endpoint **role** (`bgp-branch-uplink`, `bgp-core-downlink`, `bgp-core-ibgp`), the route-map names as each endpoint's import/export policy, and the MD5 key as each endpoint's `secret`. No peer groups in v1: the template renders per-neighbor lines (§4).
  - **Config context `lab-bgp`** (`config_contexts/lab-bgp.yml`, schema `config_context_schemas/lab-bgp.yml`): what the app has no field for, keyed by endpoint role: expected routes for maximum-routes, GTSM hops, BFD on/off and timers, send-community, default-originate, the site community. CI validates it with Nautobot's own Draft 7 call, because a Git sync does not.
  - The Location's native `asn` field is left empty: BGP Models is the one owner of each ASN (Adell ch. 5). The Phase 2 `bgp_asn` custom field was deleted 2026-12-03 after its values were confirmed in BGP Models.
- `[EXECUTOR]` Golden Config renders the config from GraphQL plus config context, resolves secrets in postprocessing, and Nornir pushes it with commit-confirm.
- `[COLLECTOR]/[OBSERVABILITY]` Neighbor-change syslog, plus the checks in §8, turned into telemetry assertions in Phase 7.

## 8. Verification (each check is also a fault scenario for the demo)

**Where the faults go:** every test after `link` takes its fault on dc-core-02 or a branch, never dc-core-01: aborting a timed commit on dc-core-01 drops `no lldp transmit/receive` from its Management0 (docs/02 §4.11).

**Phase 4 results (2026-12-05), after every router was pushed:** all 9 sessions Established (2 of 2 on each branch, 5 of 5 on each core); each branch holds exactly one BGP route, `0.0.0.0/0`, installed through one core (no `maximum-paths`; the other core's path waits as backup); each core holds one `/16` per branch with its site's community and a backup copy over iBGP; neither core has a default in BGP; dc-core-02 learns VLAN 30 over iBGP. Fault tests run with `tests/ceos/bgp_fault_check.py`: each fault is an EOS timed commit that is aborted, after which all 9 sessions and every router's config hash are checked.

| Test | Expected |
|---|---|
| All sessions | Established once both ends are pushed (until then a session to a Planned or Staged peer is expected down, grey, never green; docs/02 §4.7): **8 eBGP + 1 iBGP** in Phase 4 (br1–br4 to both cores, the 9 peerings seeded in BGP Models); **10 eBGP + 1 iBGP** once br5 joins in the demo (Phase 8) |
| Branch RIB | Exactly one BGP route, 0.0.0.0/0, from both cores |
| Core RIB | Exactly one /16 per branch, carrying community 65000:&lt;site&gt; |
| Leak test: a branch advertises another site's /24 | Rejected at the core; nothing reaches other branches. **Passed 2026-12-05** (`tests/ceos/bgp_fault_check.py leak`): br1 advertised `10.2.10.0/24` to both cores within 0.1 s; both cores' tables lacked it 5 s later and still held `10.1.0.0/16` |
| Remove a neighbor's route-map | missing-policy denies; no routes move. **Passed 2026-12-05** (`… policy`, dc-core-02's br1 neighbor, both route-maps removed): br1's path left dc-core-02's table in 0.04 s (the summary's accepted count lagged, reaching 0 after 2.1 s); br1 received nothing from dc-core-02, the `default-originate` route included; the session stayed Established; dc-core-02 kept br1's /16 over iBGP; br1's path was back 0.04 s after the abort |
| Wrong MD5 key on one end | That session drops; the other core keeps carrying the branch. **Passed 2026-12-05** (`… md5`): EOS keeps an established session when its key changes (it would end only at the 180 s hold timer), so the test resets it; with the wrong key both ends stayed in `Connect` for 30 s (TCP MD5 enforced on cEOS), br1 kept its default via dc-core-02, and the session returned 4.7 s after the right key was restored |
| Exceed maximum-routes | Warning at 75 %, session tear-down at the limit. **Passed 2026-12-05** (`… maxroutes`, dc-core-02's iBGP limit lowered from 16 to 4; dc-core-01 sends 5): `IF_MAXROUTESEARLYWARNING` at 3, then `IF_MAXROUTESLIMIT` ("put into idle state forever") and a Cease notification within 0.05 s; all 8 eBGP sessions stayed up. iBGP did not come back by itself after the limit was restored; `clear ip bgp` did (§5) |
| Fail core-01 link | BFD detects it; the branch converges on core-02 in under a second. **2026-12-05** (`… link`): br1 moved to dc-core-02 0.04 s after dc-core-01 shut its Ethernet1, but because cEOS carries an admin shutdown across the virtual link (br1's Ethernet1 went `notconnect`), the link failure, not BFD, ended the session. **BFD with both interfaces up, passed 2026-12-05** (`… bfd`): dc-core-02's CP-ACL dropped BFD from br1 while every link stayed `connected/up`; BFD ended the session in **0.78 s**, br1 kept its default through dc-core-01. 10 s later the BGP session was Established again with BFD still blocked (§5) |
| TCP/179 from a non-neighbor | Dropped by the CP-ACL. **Passed 2026-12-05** (`… tcp179`, `tcp179-control`, `tcp179-diag`): br1's Loopback0 (not a neighbor) gets no answer from dc-core-02, at TTL 64 and at TTL 255. With the CP-ACL opened for that source, the probe is still dropped: packet counters show the SYNs pass the CP-ACL permit (`EOS_INPUT`) and are dropped by EOS's own BGP filter (`EOS_BGP`, final `DROP`). Two independent layers (§5). The CP-ACL's `deny … log` writes to the kernel log, not to `show logging` |
| Fail the core-to-core link (Ethernet6) | iBGP goes down; branch sessions stay up on both cores; the documented v1 limitation is visible (each core loses the other's server VLAN) and recovers when the link returns. **Passed 2026-12-05** (`… ibgplink`, dc-core-02 shuts Ethernet6): all 8 eBGP sessions up, both cores kept every branch /16, dc-core-02 lost VLAN 30, all back 0.25 s after the abort. iBGP ended only at its hold timer: **179 s** with EOS's defaults, **7.4 s** after the change to 3/9 (§3) |
| Core-to-core (iBGP) | core-02 has core-01's VLAN 30 and core-01 has core-02's VLAN 31; no 0.0.0.0/0 crosses iBGP (D5). VLAN 31 arrives with dc-srv-02 in Phase 5, so Phase 4 checks VLAN 30 and the no-default half; **VLAN 31 half passed 2026-12-05** after the pushes `R20261205T172846Z` (dc-core-02) and `R20261205T173556Z` (dc-core-01): core-01 has `10.0.31.0/24` from `10.0.0.2` and core-02 has `10.0.30.0/24` from `10.0.0.1`, each internal and best |
| br1–core-01 link down | core-01 still reaches br1's /16, learned over iBGP from core-02 (D5). **Passed 2026-12-05** (`… link`): next hop `10.0.0.2`; all 9 sessions back 2.5 s after the link returned |
| BGP defaults | `show running-config all section router bgp` shows `bgp enforce-first-as` and `bgp log-neighbor-changes` on. **Passed 2026-12-05** (`… defaults`) on dc-core-02 and br1 (eAPI refuses `section`, so the script reads the whole `show running-config all`) |
| TCP-AO on one session (D7) | br1↔core-02 moved to a TCP-AO profile (core-02, not core-01: see above). Establishes: DV-1 closes in v1. Does not: DV-1 stands, with the result recorded as evidence. Restore MD5 afterwards either way. **Run 2026-12-05 (`… tcpao`): not established; DV-1 stands.** EOS: `the kernel lacks TCP AO support`; br1's BGP agent terminated and restarted (§6, DV-1). MD5 back, all 9 sessions up 2.5 s after the abort |
| Change an MD5 key on both ends (rotation, docs/02 §5.15) | EOS has no MD5 key overlap (its key lifetimes are TCP-AO's shared-secret profiles, DV-1), so a key changes on both ends back to back and the live session must carry on without a reset. **Passed 2026-12-06** (`… rekey`, br1↔dc-core-02, a new random key on both ends as two timed commits **0.247 s** apart, no reset): the session stayed Established for **202 s** (past the 180 s hold time) with the same up/down time over 21 reads, and each end received 4 more messages under the new key; the abort moved both ends back to the real key **0.623 s** apart, with the same result (202 s, +4 each way), which is the rotation's rollback path; br1's session to dc-core-01 untouched; all 9 up, every config hash unchanged. A first run the same day failed on the script, not the lab: EOS reports the up/down time as a float that moved by 1 µs between reads (now compared within 1 s) |

## 9. cEOS syntax check results (2026-12-03, br1-rtr-01 and dc-core-01)

All checks ran in aborted configuration sessions (`tests/ceos/syntax_check.sh`); the running-config hash was identical before and after on both devices.

| # | Line | Result |
|---|---|---|
| 1 | TCP-AO: `management security` / `session shared-secret profile …` and `neighbor X password shared-secret profile … algorithm aes-128-cmac-96` | **Accepted** by the parser. Function on cEOS unproven → D7, DV-1 |
| 2 | `bgp missing-policy direction in\|out action deny` | Accepted |
| 3 | `neighbor X maximum-routes N warning-limit 75 percent` | Accepted (the absolute form `warning-limit N` is also accepted) |
| 4 | `default-originate` with an outbound route-map permitting only 0/0 | Accepted. Whether the default is sent is the §8 "Branch RIB" test |
| 5 | Custom CP-ACL applied to the default VRF and VRF MGMT | Accepted. Port 6030 is written `gnmi`. DHCP relay entry added after comparing with the default ACL |
| 6 | `bgp enforce-first-as`, `bgp log-neighbor-changes` | Accepted and absent from the diff, so both are EOS defaults and are not rendered |
| — | Origination: `ip route 10.N.0.0/16 Null0` + `network`, and `aggregate-address … summary-only` | Both accepted; D6 picks the static route. Live (2026-12-05): a `network` statement backed by a static route is shown as "redistributed (Static)" with origin **INCOMPLETE** (`?`); one backed by a connected interface (dc-core-01's VLAN 30) has origin IGP. No policy here uses origin, so nothing changes |
| — | iBGP neighbor on Loopback0 with `update-source`, `next-hop-self`, `send-community`, MD5 | Accepted |

`?` help probes do not work through `Cli -c` (each returns "Invalid input"), so the script no longer uses them.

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
