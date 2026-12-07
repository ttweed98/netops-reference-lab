# STIG audit of the v1 router configuration

**Audited:** 2026-12-04, against the rendered intended config of every router (`tests/expected/*.cfg`), with `br1-rtr-01` read line by line.
**Benchmarks:** DISA *Arista MLS EOS 4.X* STIGs: NDM (device management, V2R2, 21 rules), Router (V2R2), L2S (V2R3). NDM and Router read from stigviewer.com's export of the DISA XCCDF and Tenable's audit item lists; L2S read in full from DISA's zip (below). NSA *Network Infrastructure Security Guidance* (Mar 2022) where `docs/00-design-references.md` already cites it.
**Device proof:** `tests/ceos/audit_check.sh` on cEOS 4.34.0F (2026-12-04, two runs). Each proposed line was entered in an aborted config session. The running config hash was the same before and after (`7152ad97…`), and no session was left open.

The DoD-specific parts of these STIGs (DoD banner wording, DODIN backbone, CAC) don't apply to a lab. Everything else is either met, fixed in this change, planned for a named phase, or recorded below as a deviation with its compensating control.

## How to read the status column

| Status | Meaning |
|---|---|
| **Met** | The rendered config already does it |
| **Met (EOS default)** | EOS does it by default; proven on cEOS by "accepted, but absent from the session diff". Nothing is rendered (template rule 1) |
| **Fixed** | Added by this audit (templates, config context `lab-services`, golden files) |
| **Phase N** | Planned for that phase |
| **DV-n** | Deviation, in the register at the end |
| **N/A** | The rule's subject doesn't exist in this lab |

## NDM: device management (21 rules)

| Rule | Requirement | Status | How |
|---|---|---|---|
| ARST-ND-000010 | Limit concurrent management sessions | **Fixed** | `management ssh` `connection limit 5` (EOS default 50) |
| ARST-ND-000110 | Management access only from approved sources | Met | `MGMT-ACCESS` on SSH and gNMI; CP-ACL on SSH/HTTPS/gNMI. **Fixed:** both ACLs now end with a logged deny |
| ARST-ND-000120 | Lock out after 3 failures for 15 minutes | Met | `aaa authentication policy lockout failure 3 duration 900` |
| ARST-ND-000130 | Banner before login | Met | Lab banner; DoD wording N/A |
| ARST-ND-000150 | Audit all administrator activity | **Fixed** | `aaa authentication policy on-success log` / `on-failure log`; exec, **system** and command accounting to TACACS+ **and** syslog |
| ARST-ND-000340 | Disable unneeded or non-secure services | Met / **DV-5** | Telnet, plain HTTP, SNMP, NETCONF off. eAPI stays on: it is the executor's transport |
| ARST-ND-000350 | Only one local account, of last resort | Met | `breakglass`; `no username admin` |
| ARST-ND-000380 | 15-character password minimum | **Fixed** | `management security` `password minimum length 15` (the Vault password is 32) |
| ARST-ND-000470 | FIPS-approved algorithms for authentication | **Fixed** | `fips restrictions`; `entropy source haveged` (cEOS: "hardware" not supported; the STIG fix text allows haveged) |
| ARST-ND-000490 | End idle sessions after 10 minutes | Met | 5 minutes on SSH and console (standard F) |
| ARST-ND-000550 | Role-based access control | Met (**gNMI fixed 2026-12-07**) | TACACS+ command authorization: `svc-collector` and `svc-backup` limited to `show`/`terminal`. **gNMI gap found and closed 2026-12-07 (docs/07 §10, §12):** without `authorization requests` EOS authorized only the gNMI login, so a read-only account could run a gNMI Set. Now every gNMI call is authorized and accounted per call: `svc-telemetry` may read (`OpenConfig.Get`), no account may Set, the read-only accounts get no gNMI (`gnmi_role_check.py`, 48 of 48 on six routers) |
| ARST-ND-000600 | Redundant authenticated time sources | Met / **DV-10** | Two NTP servers, key 1, `ntp authenticate`; they serve the host clock, which syncs from time.windows.com |
| ARST-ND-000660 | SNMP authenticated with FIPS HMAC | N/A | SNMP is off (EOS default) |
| ARST-ND-000690 | FIPS HMAC for remote sessions | **Fixed** | `mac` SHA-2 only (the default also offers `hmac-sha1`) |
| ARST-ND-000700 | FIPS encryption for remote sessions | Met (EOS default) | Default ciphers are AES-GCM and AES-CTR only |
| — (same family) | FIPS key exchange | **Fixed** | `key-exchange` ECDH NIST P-521/384/256 (the default also offers SHA-1 DH group 14, and curve25519, which FIPS mode disables); `hostkey server ecdsa-nistp521 rsa` (FIPS mode disables ed25519) |
| ARST-ND-000790 | Capture auditable events | **Fixed** | `logging buffered 32000 informational` (default 32 messages) |
| ARST-ND-000810 | Authenticate administrators through a server | Met | Two TACACS+ servers, local only when both are down |
| ARST-ND-000820 | Back up configuration when it changes | Phase 4 / 6 | A pre-change snapshot in every run record (design doc §4.10); scheduled Golden Config backups in Phase 6 |
| ARST-ND-000840 | Certificates from an approved provider | Met at first push | Lab CA in Vault, key generated on the router (design doc §4.2, §4.13) |
| ARST-ND-000850 | Send logs to a central server | **Fixed** | `logging vrf MGMT host` ×2 over mutual TLS, source Management0, to the two rsyslog receivers (`docs/05-syslog-design.md`); each push's verification proves a test message arrives at both |
| ARST-ND-000860 | Vendor-supported release | **DV-7** | cEOS 4.34.0F, pinned; the container image reports itself as an engineering build |

## Router

Rules for multicast (PIM, MSDP, IGMP), MPLS/LDP/RSVP, L3VPN (VRF route targets and distinguishers), PE QoS, IPv6 router advertisements, and the perimeter, alternate-gateway and OOBM-gateway roles are **N/A**: v1 runs none of them and has no Internet edge.

| Rule | Requirement | Status | How |
|---|---|---|---|
| ARST-RT-000020 / 000030 / 000040 / 000050 | Reject bogon, own-AS and unallocated prefixes; advertise only own prefixes | Met | Per-neighbor allow-lists, both directions (docs/03 §4; DV-2 for the STIG's sample bogon list) |
| ARST-RT-000060 | Enforce first AS | Met (EOS default) | Proven in session 5 |
| ARST-RT-000150 | Disable inactive interfaces | Met | Unused ports shut, parked in VLAN 998 |
| ARST-RT-000230 | Log where ACL drops happen | **Fixed** | `deny ip any any log` ends CP-ACL; `deny any log` ends MGMT-ACCESS |
| ARST-RT-000260 | Disable non-essential services | Met / **Phase 5** | Telnet, HTTP, SNMP, NETCONF off; zero-touch disabled. VLAN 1 carries no port; **decided 2026-12-05: suspend it** (`state suspend` accepted on cEOS, `tests/ceos/phase5_check.sh`) |
| ARST-RT-000280 | FIPS 198-1 routing-protocol authentication | DV-1 | MD5; TCP-AO trial on one session (docs/03 D7) |
| ARST-RT-000340 | Restrict traffic to the router itself | Met | CP-ACL replaces Arista's permissive default |
| ARST-RT-000350 | Drop fragments aimed at the router | **Fixed** | CP-ACL `5 deny ip any any fragments` |
| ARST-RT-000450 | Stop spoofed source addresses (uRPF or egress filter) | **DV-6** | cEOS supports neither uRPF nor an ACL on a VLAN interface |
| ARST-RT-000470 | Unique key per eBGP peer AS | Met | One Vault key per AS |
| ARST-RT-000490 | Zero-touch disabled | Met | `show zerotouch`: Disabled |
| ARST-RT-000520 | No directed broadcast | Met (EOS default) | Proven 2026-12-04 |
| ARST-RT-000560 / 000570 | Maximum prefixes; nothing longer than /24 | Met | `maximum-routes` from intent; `le 24` |
| ARST-RT-000600 | GTSM on eBGP | Met | `ttl maximum-hops 1` (stricter than the STIG's example of 2) |
| ARST-RT-000630 | LLDP off on external interfaces | N/A / Met | No external interfaces; LLDP off on Management0. cEOS 4.34.0F drops those two lines when it boots (docs/02 §4.11): `executor diff` shows it and a push restores it |
| ARST-RT-000640 | Proxy ARP off | Met (EOS default) | Proven 2026-12-04 |
| ARST-RT-000690 | iBGP sourced from the loopback | Met | `update-source Loopback0` between the cores |
| ARST-RT-000510 / 000530 / 000540 / 000550 | Gratuitous ARP, ICMP unreachables, mask replies, redirects on **external** interfaces | N/A | No external interfaces in v1 |

## L2S: layer-2 switch (all 18 rules, V2R3)

Read in full from DISA's own zip on 2026-12-05: `U_Arista_MLS_EOS_4-X_Y25M07_STIG.zip`, SHA-256 `e6e2c54b7312178b291a3c1a1aad6c4b02a855ec97488c83e4f040181b1bed65`, benchmark *Arista MLS EOS 4.X L2S*, Release 3, 02 Jul 2025, 18 rules, listed with `standards/stig_rules.py`. The download address is the one the NIST National Checklist Program lists for this release. Every line proposed below was entered on cEOS 4.34.0F in an aborted config session (`tests/ceos/phase5_check.sh`, two runs on br4; running-config hash `1248209b…` before and after, no session left open).

The v1 routers have one kind of layer-2 port that matters: the port to a host (each branch's trunk to its Alpine host, and the DC cores' access ports to dc-srv-01/02 and dc-ns-01). There is no layer 2 between network devices.

| Rule | Requirement | Status | How |
|---|---|---|---|
| ARST-L2-000020 (CAT I) | 802.1X on endpoint ports ("non-data center access ports") | Phase 5 | On the four branch host ports. The DC server ports are data-center ports, outside the rule's scope, and stay without 802.1X (so a RADIUS outage can't reach Kea or DNS). RADIUS over mutual TLS, EAP-TLS with a lab certificate per host, `wpa_supplicant` on the Alpine hosts (docs/02 §5.8). The STIG's own lines are accepted on cEOS: `logging level DOT1X informational`, `dot1x reauthentication`, `host-mode single-host`, `timeout quiet-period 10`. **Proven live on br3 (2026-12-06, docs/02 §5.16 h5):** cEOS enforces it: an authorised host passes on all 8 VLANs, a logged-off or vanished host is blocked; each RADIUS server alone is enough; both down fails closed at the next re-authentication (default period, R11). **In force on br1-br4 since 2026-12-06** (docs/02 §5.16 h6; every push verified the host authenticated and its port authorised) |
| ARST-L2-000030 | Storm control on Ethernet ports | **DV-11** | cEOS refuses `storm-control` in pps and in percent, and `show storm-control` ("not supported on this hardware platform") |
| ARST-L2-000050 (CAT III) | Root guard on ports to hosts | **Fixed** | `spanning-tree guard root` on host edge ports |
| ARST-L2-000060 | BPDU guard on ports to hosts | **Fixed** | `spanning-tree portfast edge` (EOS's form), `spanning-tree bpduguard enable` |
| ARST-L2-000070 | Loop guard (globally or on non-designated ports) | Phase 5 | No switch-to-switch links, but the STIG's global form costs one line and guards against a mis-cabled loop: `spanning-tree guard loop default` (accepted) |
| ARST-L2-000090 | DHCP snooping with option 82 on user VLANs | Phase 5 | Accepted with `information option` (without it, the STIG notes, snooping isn't operational); on the branch gateways, proven live with Kea (docs/02 §5.8) |
| ARST-L2-000100 | IP source guard on user-facing ports | **DV-11** | Refused: "not supported on this hardware platform" |
| ARST-L2-000110 | Dynamic ARP inspection on user VLANs | **DV-11** | Refused, the same way |
| ARST-L2-000130 (CAT III) | IGMP or MLD snooping on all VLANs | Met (EOS default) | `show ip igmp snooping`: enabled globally and per VLAN; nothing rendered |
| ARST-L2-000140 | MSTP or Rapid STP where VLANs span switches | N/A | No VLAN spans two switches; `spanning-tree mode mstp` is rendered anyway (EOS's platform line) |
| ARST-L2-000160 | Trunks static, members only | Met | `switchport mode trunk`, `allowed vlan` = VLANs in use, no negotiation |
| ARST-L2-000170 | Disabled ports shut, in an unused VLAN, that VLAN on no trunk | Met | VLAN 998 PARKING; no trunk allows it |
| ARST-L2-000180 | Default VLAN on no host-facing port | Met | `show vlan 1`: no ports |
| ARST-L2-000190 | VLAN 1 suspended and pruned from trunks | Phase 5 | Pruned already (trunks list their VLANs); `vlan 1` `state suspend` accepted, rendered in Phase 5 (ARST-RT-000260) |
| ARST-L2-000200 | Management not on the default VLAN | Met | Out-of-band Management0 in VRF MGMT |
| ARST-L2-000210 | User-facing ports are access ports | **DV-12** | Each branch host is a trunk by design (below) |
| ARST-L2-000220 | Native VLAN not VLAN 1 on trunks | Met | `switchport trunk native vlan 999` |
| ARST-L2-000230 (CAT III) | No access port in the native VLAN | Met | VLAN 999 is used only as the native VLAN |

## Deviation register (continues docs/03's DV-1 to DV-4)

| ID | Deviation | Compensating control | Fix in |
|---|---|---|---|
| DV-5 | eAPI stays on (ARST-ND-000340 lists shutting it down) | HTTPS only, TLS 1.2/1.3 with the lab CA's certificate checked by the executor; CP-ACL limits HTTPS to the management sources; TACACS+ command authorization and accounting on every call | None planned: the executor needs it |
| DV-6 | No anti-spoofing on LAN gateways (ARST-RT-000450, CAT I). cEOS rejects both `ip verify unicast source` and an inbound ACL on a VLAN interface ("not supported on this hardware platform") | Hosts are lab containers on fixed links; branch prefix allow-lists stop a spoofed prefix from being advertised | v2 on platforms with uRPF (BCP 38 / RFC 2827) |
| DV-7 | The cEOS image reports an engineering build (ARST-ND-000860) | Version pinned and recorded (`standards/versions.md`); images never published | Not applicable to a container lab |
| DV-8 | Before its first push, a Staged router presents EOS's self-signed certificate, so the executor's bootstrap eAPI session cannot verify it (NIST SP 800-52r2) | Staged routers only; management network is out-of-band; the certificate is installed and verified in the same run, and every later session verifies it | Closed per router at its first push (design doc §4.13) |
| DV-10 | The two NTP servers serve the host's clock at stratum 10 instead of an upstream reference (decided 2026-12-05). Every lab container shares the host kernel clock and none may set it, so an upstream reference made routers refuse to sync whenever the host drifted over 128 ms | The host syncs from time.windows.com about every 17 minutes (Windows Time, `SpecialPollInterval` 900, which Windows raises to its 1024 s minimum poll interval; steps on resync); `services/tests/check_host_clock.sh` measures it against the public pool before each wave and every 15 minutes from a systemd timer (`ops/clock-watch.sh`, green under 0.128 s); both servers stay authenticated and redundant, and all devices share one consistent time for log correlation | v2 on hardware or VMs with their own clocks: servers disciplined from an upstream reference |
| DV-11 | No IP source guard, no dynamic ARP inspection and no storm control on host ports (ARST-L2-000100, -000110, -000030). cEOS 4.34.0F refuses `ip verify source`, `ip arp inspection` and `storm-control` ("not supported on this hardware platform"), as it refuses uRPF (DV-6): all are hardware data-plane features | 802.1X with EAP-TLS on every branch host port (only a host holding a lab certificate gets on the network), DHCP snooping, one host per port on fixed lab links, branch prefix allow-lists | v2 on a platform that supports them |
| DV-12 | Branch host ports are 802.1Q trunks, not access ports (ARST-L2-000210). Each Alpine host stands in for a whole branch LAN and carries every site VLAN on sub-interfaces, so one container per branch can exercise every VLAN, relay and DHCP scope | 802.1X with EAP-TLS on the trunk; `allowed vlan` lists only the VLANs in use; native VLAN 999 carries nothing; BPDU guard, root guard and edge port; trunks static (ARST-L2-000160). Decided 2026-12-05 over one access port per VLAN (8 cables per branch and a different host build) | v2: access ports with one host per VLAN, or a real access switch per site |

## Changes made by this audit

- **Config context `lab-services`:** new `logging`, `management.security`, `login.ssh` and `layer2` values, each with schema rules. The validator now also rejects SHA-1 MACs, SHA-1 key exchange, SSH without FIPS restrictions, a password minimum under 15, and a single syslog server.
- **Templates:** new `logging.j2`; `aaa`, `mgmt`, `login`, `interfaces` and `base` extended. Each new block cites its STIG rule.
- **SoTAgg query:** each cabled peer's device role, so host edge ports are found from Nautobot data.
- **Golden files:** all six routers regenerated; the on-device candidate check must show EOS's version identical to ours before the change is accepted.

## Open from this audit

1. ~~Build the two syslog receivers (Phase 4, before the first push).~~ Done in session 8 (`docs/05-syslog-design.md`); every push since has proven a test message at both.
2. ~~Finish the L2S rule list from DISA's XCCDF (before Phase 5).~~ Done 2026-12-05: all 18 rules above, from DISA's zip (SHA-256 above).
3. ~~Decide on suspending VLAN 1 (ARST-RT-000260).~~ Decided 2026-12-05: suspend it (Phase 5 template).
4. ~~Prove 802.1X, DHCP snooping, IP source guard and ARP inspection on cEOS (Phase 5).~~ Syntax proven 2026-12-05 (`tests/ceos/phase5_check.sh`): 802.1X and DHCP snooping accepted (live proof in Phase 5); IP source guard and ARP inspection refused (DV-11); run 2: storm control refused (DV-11), loop guard and the STIG's 802.1X lines accepted.
5. ~~**gNMI role-based access (ARST-ND-000550), found 2026-12-07.**~~ Closed the same day: every router authorizes and accounts each gNMI call (docs/07 §12). EOS 4.34.0F is also in the affected ranges of Arista Security Advisories 0163 and 0170; neither applies to this configuration (no trusted certificate on `LAB-MGMT`, username and password logins), docs/07 §10.
