# Phase 7: Monitoring and evidence (design)

Status: **Phase 7 done, 2026-12-09 (session 30); every done criterion with its evidence in section 20.**
Design approved in session 23 (2026-12-07): decisions M1-M12 taken by Tony, all as
recommended; the build steps (section 9) follow in order, each proven before the next. **Steps a, b
and c done** (sections 10-12): the paths cEOS serves, the gNMI call names, a gap in the routers found
and closed (every gNMI call now authorized per call through TACACS+). **Step d done** (section 13):
the observability stack runs, all six routers stream over verified TLS, and missing telemetry is
grey (proven by stopping gnmic). **Step e done** (section 14): the collector exporter serves intent
from Nautobot, the check tools' latest results, the eAPI readings gNMI can't give and
`config_version`; the tools run on timers; a stopped exporter or a stale result is grey. **Step f done**
(section 15): recording rules make every check green, red or grey with its source and read time; the
Evidence dashboard; the link (`brlink`) and `bfd` faults turned exactly their rows red, a paused router
turned grey and never green. **Step g done** (section 16): Golden Config compliance per router and
feature from `compliance/arista_eos.yml`, 54 of 54 green, joins the evidence; a br4 restart turned
only its `interfaces` feature red among the compliance rows, and a push turned it green. **Run
records under systemd** (section 14, W1-W5): every run record is pushed with the orchestrator's own
write deploy key, so a scheduled renewal's record reaches GitHub without VS Code's login. **Step h done**
(section 17): 14 alerts on the evidence and the syslog counts, each tested in promtool, routed by
Alertmanager to a receiver that leaves a file per alert in Downloads; the four live proofs passed
(max routes, BFD, a br4 restart, a stopped exporter), and the br4 restart found a false alarm that is
now fixed (finding 8). **Step i done** (section 18): every push and
rekey records the SHA-256 of each secret it sends, never the value, and names each redacted key line
("re-encoded, same secret", "secret changed", "no earlier hash"); a re-push of br1 with only re-encoded
keys ended `no change` with nothing committed. **Step j done** (section 19): a single-feature push from a
Golden Config plan a person approved in Nautobot, merged in an EOS session and refused if it changes
anything outside its feature or leaves the feature short of intent; on br4 a remediation plan for
`interfaces` was pushed and completed, and a plan that also touched `ntp` was refused with nothing committed.

Phase 7 compares what the network **is** with what Nautobot says it **should be**, and shows every
result as evidence: **green** (matches intent), **red** (drift), **grey** (unknown or stale). Every
result carries its source and the time it was read. **Unknown or stale is never green.**

It brings together:
1. **Streaming telemetry:** gnmic subscribes to every router over gNMI; Prometheus stores it;
   Grafana shows it.
2. **Intent next to state:** expected BGP sessions, port states, cables and LLDP neighbours from
   Nautobot, compared with telemetry by recording rules.
3. **The check tools as evidence sources:** the DDI check (Phase 5), the backup check (Phase 6) and
   Golden Config compliance per feature (`compliance/arista_eos.yml`, designed in docs/02 §4.14).
4. **Change on the graphs:** each router's running config named by the run ID that put it there.
5. **Alerts** for the conditions found since Phase 4, each rule tested as code.
6. **Single-feature pushes** from approved Golden Config remediation plans (docs/02 §4.14), closing
   the loop: drift seen → plan → approval → push → green.

## 1. Where this sits in the framework

| NAF block | Role in Phase 7 | Clause met |
|---|---|---|
| Collector | gnmic reads the routers over gNMI with a read-only account; `collector` runs the check tools and serves intent and results | Collector: "MUST include capabilities for retrieving live data from the network using read interfaces"; "SHOULD normalize data" |
| Observability | Prometheus keeps the history; recording rules compare state with intent; alerting rules raise events | Observability: "MUST support historical data persistence" with programmatic access; "SHOULD have a query language"; "SHOULD raise events when actual ≠ intended"; "MAY enrich with intent" |
| Intent | Every expected value comes from Nautobot; nothing is typed per router | Intent: "SHOULD provide a consistent and unified view of the desired state" |
| Presentation | Grafana, signed in, dashboards provisioned from Git | Presentation: "MUST provide robust authentication and authorization" |
| Orchestration | Single-feature pushes from approved plans; run ID as `config_version` | Orchestration: "SHOULD support rollback", "SHOULD provide traceability" |
| Executor | Unchanged role: the only writer. Gains the plan merge with a scope check (M12) | Executor: "SHOULD be transactional" |

The read and write paths stay separate (docs/02 §1): every Phase 7 reader has its own read-only
credential and none can change a router.

Sources of the evidence model: Sif Baksh, *Observability Is Not Monitoring* (state plus intent,
change, history and impact; source, freshness and collection status; three states); Flores, Adell
and VanDeraa, *Modern Network Observability* (gNMI collection with gnmic, Prometheus, enrichment with
source-of-truth data, alerting rules as code, Grafana provisioning); Adell, *Designing Network
Automation at Scale* ch. 16 (missing data is a failure, not a pass).

## 2. Decisions (Tony, session 23)

| # | Decision |
|---|---|
| M1 | **Stack and placement.** Compose project `netops-observability` in `observability/`, on `netops-mgmt`: gnmic `10.255.100.41`, Prometheus `.42`, Grafana `.43`, Alertmanager `.44` (M9). Every image pinned by digest. **gnmic v0.50.0** (2026-11-20); **Prometheus 3.13 LTS** (supported to 2027-07-31; regular releases are supported about six weeks), Alertmanager at the release Prometheus 3.13 documents; **Grafana 13.3** (security fixes to 2027-07-20). Every address declared once in `sites.yaml` `services` (CI) and drawn in `docs/img/topology.py` (CI) |
| M2 | **gNMI login: a dedicated account `svc-telemetry`** (as B3: rotated or revoked alone; accounting names the system). Password in Vault `secret/lab/aaa/accounts/svc-telemetry`; a Vault policy and AppRole `telemetry` bound to `10.255.100.41` read it when gnmic starts. gnmic verifies each router's certificate against the lab root (no `skip-verify`) |
| M3 | **gNMI stays read-only, enforced by the router.** Render `authorization requests` and `accounting requests` under `management api gnmi` / `transport grpc default`: EOS then authorizes and accounts every gNMI call through AAA as a command named after the call (for example `OpenConfig.Set`). A new tac_plus-ng profile `telemetry` for `svc-telemetry` permits only the read calls (Get, Subscribe, Capabilities) and denies everything else; no account is authorized for `OpenConfig.Set` (Arista's own workaround for CVE-2024-27892, Security Advisory 0099). The call names EOS actually sends are taken from accounting in a proof before the profile is written. **Proven (step a, br3):** EOS authorizes every gNMI call under two names only: `OpenConfig.Get` (Capabilities, Get and Subscribe) and `OpenConfig.Set`. The `telemetry` profile permits `OpenConfig.Get` and nothing else; the `admin` profile denies `OpenConfig.Set` (nothing in the lab writes over gNMI). Also checked before the build: Security Advisories 0163 and 0170 (2026: gRPC authorization using the wrong privilege level). **4.34.0F is in both affected ranges, but neither applies here** (section 10) |
| M4 | **What gnmic subscribes to.** On change: interface admin and oper state; BGP neighbour session state and prefixes received; BFD session state; LLDP neighbours. Sampled every 30 s: interface counters, CPU and memory. `eos_native` paths where OpenConfig has no model (802.1X port state, DHCP snooping counters). **Every path proven with `gnmic get` on br1** (read-only) before the subscription file is written; a path cEOS doesn't serve is recorded and its check comes from another source. **Proven (step a):** BFD, 802.1X port state and DHCP snooping counters are not available over gNMI to a read-only account (section 10); they come from the collector's eAPI `show` reads as `svc-collector`, no `enable` (proven in Phase 6, docs/06 §2 case A) |
| M5 | **Intent meets telemetry in Prometheus.** `python -m collector exporter` runs on the lab host as a systemd service, listening on the host's `netops-mgmt` address `10.255.255.254` only. It serves (a) **intent from Nautobot**: expected BGP sessions with the peer's status, every port's intended enabled/disabled state, cables and the LLDP neighbour each cable implies, no LLDP neighbour on Management0; (b) **the latest result of every check tool** with its read time. Prometheus **recording rules** join telemetry and intent into one state metric per check (`green`/`red`/`grey`); missing or stale data is grey by rule (`absent()`, a freshness limit per source). Rules live in the repo |
| M6 | **Check tools on a schedule.** `collector ddi` every 15 minutes, `collector backups` hourly, compliance after every backup (M7), each from a systemd timer like the others. A result older than twice its interval is grey |
| M7 | **Golden Config compliance per feature.** A setup script applies `compliance/arista_eos.yml` (features, rules, ordered, a hier-config RemediationSetting for `arista_eos`). Compliance runs after the daily backup and after each post-push backup. Per router and feature: compliant **green**; non-compliant **red**; backup older than 26 h, or intended config older than the last template commit, **grey**. **Live red proof: the known boot drift** (docs/02 §4.15, decision A): restarting br4 drops Management0's `no lldp` lines, which must turn br4's `interfaces` feature red and nothing else; a push turns it green |
| M8 | **Run ID as `config_version`.** The exporter reads each router's newest confirmed run record from `netops-lab-backups` and serves `netops_config_version_info{device, run_id}` (docs/02 §4.10, MNO ch. 7). Every run is a Grafana annotation, so a change is visible on every graph it affects |
| M9 | **Alerts.** Prometheus alerting rules in the repo, each with a `promtool test rules` unit test in CI, grey cases included. **Alertmanager** routes every alert to a small webhook receiver on the lab host that leaves `alert-<time>-<name>-FIRING.txt` (and `-RESOLVED.txt`) in Downloads, the same way the timers report anything not green. No outside notification service |
| M10 | **Syslog as an evidence source (no Loki in v1).** A collector reader counts chosen messages in the receivers' files (`IF_MAXROUTESLIMIT`, `IF_MAXROUTESEARLYWARNING`, `AAA-4-LOGIN_FAILED`, BGP notifications) per router and serves the counts. It reads only; the receivers' files stay as they are |
| M11 | **B11: per-secret SHA-256 in run records.** The executor records the SHA-256 of each secret it renders, keyed by Secrets Group and field, never the value. A push whose only diff lines are re-encoded type-7 keys with unchanged hashes reports them as "re-encoded, same secret" |
| M12 | **Single-feature pushes from approved plans, as the last build step of Phase 7.** As designed in docs/02 §4.14: Golden Config's "Generate Config Plans" job makes a remediation plan; a person sets it Approved in Nautobot (§4.7 step 5); `orchestrator push <router> --plan <id>` cuts the full postprocessed config to that feature, checks it against the plan apart from secret values, has the executor merge it in an EOS config session, aborts if the session diff touches any other feature (scope check), commits with commit confirm, verifies, then sets the plan Completed or Failed. The plan's Change Control ID is the run ID. Golden Config's own deploy stays off |

## 3. Telemetry (M1-M4)

- **gnmic** runs one subscription per router target from a config file generated from Nautobot
  (routers with platform `arista_eos` and status Active; address = management IP; TLS server name
  `<router>.mgmt.netops.internal`). Output: gnmic's Prometheus endpoint, scraped by Prometheus.
  gnmic's own target metrics (connected, last update) feed the freshness rules: a target that drops
  turns every check on that router grey, never green.
- **Prometheus** scrapes gnmic, the collector exporter (M5) and itself; retention **90 days** (the
  same reasoning as syslog: the lab may run a long time before it is shown). Its web interface is
  published on `127.0.0.1` only, as Nautobot's is.
- **Grafana:** admin password from Vault (section 13, D3), anonymous access off, sign-up off,
  published on `127.0.0.1` only. Data source, dashboards and alert annotations are **provisioned from the repo**
  (`observability/grafana/`), so nothing in Grafana needs a backup.
- **Router side (rendered from intent, two-step commit as in the handover runbook):** `authorization
  requests` and `accounting requests` under the gNMI transport (M3). The control-plane ACL and
  `MGMT-ACCESS` already allow gNMI from `10.255.100.0/24` only.

## 4. Evidence: the three states (M5, M6)

Every check, whatever its source, ends as one metric with the same labels:

```
netops_evidence_state{check="bgp_session", device="br1-rtr-01", item="10.1.1.0", source="gnmi", state="green"} 1
netops_evidence_read_time_seconds{check="bgp_session", device="br1-rtr-01", item="10.1.1.0", source="gnmi"} 1.7653e9
```

| Check | Source | Green | Red | Grey |
|---|---|---|---|---|
| BGP session (each of 9 today) | gNMI + intent | Established, peer Active | not Established, peer Active | peer Planned/Staged (expected down, §4.7 rule); no data |
| BFD with BGP | gNMI (BGP) + collector eAPI `show bfd peers` | BFD up while BGP up | BGP Established and BFD down | no data |
| Port state (physical ports and Management0) | gNMI + intent | enabled: admin and oper up; disabled: admin down (absent cEOS ports report no oper state) | otherwise | no data |
| Cable / LLDP | gNMI + intent | LLDP neighbour = the cabled device and port | wrong or missing neighbour | no data |
| LLDP on Management0 | gNMI + intent | no neighbour | any neighbour (boot drift) | no data |
| Compliance, per feature | Golden Config | compliant | non-compliant | stale backup or intended; no result |
| Backups | `collector backups` | as docs/06 §5 | as docs/06 §5 | as docs/06 §5, or result stale |
| DDI | `collector ddi` | as docs/02 §5.5 | as docs/02 §5.5 | as docs/02 §5.5, or result stale |
| 802.1X port, supplicant | collector eAPI `show dot1x` + supplicant read | Authorized, supplicant AUTHENTICATED | not | no data |
| Max routes | syslog reader + BGP state | no limit message since the session came up | limit message, session idle | reader stale |

The **evidence dashboard** lists every check with its state, source and read time; any red or grey
sorts to the top. A router's row also shows its `config_version` (M8).

The 802.1X and supplicant checks move from `executor supplicants --check` to the collector, so the
read path never uses the executor's credential (as I4 in docs/02 §5.5).

## 5. Alerts (M9, M10)

| Alert | Fires when | Found |
|---|---|---|
| `BgpSessionDown` | an expected session (peer Active) not Established for 2 min (section 17, H2) | Phase 4 |
| `BgpMaxRoutesLimit` | `IF_MAXROUTESLIMIT` seen; the session needs `clear ip bgp` (it never recovers by itself) | session 12 |
| `BgpUpBfdDown` | BGP Established, its BFD session down | session 12 |
| `BootDriftManagement0` | an LLDP neighbour on Management0, or compliance `interfaces` red after a restart | sessions 11, 13, 18 |
| `ComplianceDrift` | any feature non-compliant | Phase 7 |
| `EvidenceStale` | any check grey for more than its freshness limit | Phase 7 |
| `KeaHaNotHotStandby`, `DdnsNameMissing` | from the DDI result | Phase 5 |
| `Dot1xPortUnauthorized`, `SupplicantNotAuthenticated` | from the collector and gNMI (`RadiusUnhealthy` not in v1: section 17, H3) | session 19 |
| `SnoopingDrops` | snooping drop counters rising (threshold set from measured traffic) | session 18 |
| `BackupNotGreen` | from the backup result | Phase 6 |

The docs/03 §8 BGP tests become alert proofs: `bgp_fault_check.py bfd`, `link` and `maxroutes` must
each fire exactly the expected alert, and clear after.

## 6. Run records (M8, M11)

- `config_version`: the newest record with outcome `confirmed` per router; a router with no record
  since its last restart shows its last record and is not treated as drift by itself (compliance is).
- Per-secret SHA-256 (M11): `secrets: {"lab-tacacs/key": "<sha256>", ...}`. Never a value; the record
  stays in the private repo as today.

## 7. Single-feature pushes (M12)

As built: section 19 (the plan's own text is merged; J4 amends the cut described below).

Built last, on the compliance results of step g. Golden Config 3.1.0 behaviour as read from source in
session 9 (docs/02 §4.14): plans are created only by its job, can be read and have their status set
through the API, and carry `change_control_id`. The executor merges (NAPALM `replace=False`) inside a
named EOS config session, so the session diff is read before the timed commit; the scope check runs on
that diff with the same `section_config` rules as compliance. Removals come from the remediation plan
(hier-config `no` lines). A first push of a router is still a full replace.

## 8. Done when

1. gnmic streams from all six routers as `svc-telemetry` over TLS verified against the lab root. A
   stopped gnmic, or a router that can't be reached, turns its checks **grey** within the freshness
   limit, never green.
2. `svc-telemetry` can't run a gNMI Set or any configure command (`check_tacacs.py` and a live
   refusal on a router), and accounting records its calls at both TACACS+ servers.
3. Intent against observed, all green: every expected BGP session, every port, every cable against
   LLDP. The `link` and `bfd` fault tests turn exactly the expected checks red, and green after.
4. Compliance: six routers × nine features green. The br4 boot-drift proof turns only br4's
   `interfaces` feature red; a push turns it green.
5. One evidence dashboard shows DDI, backups, compliance and telemetry checks, each with source, read
   time and state; a check tool stopped past its limit shows grey.
6. `config_version` per router equals its newest confirmed run; runs appear as annotations.
7. Every alert in section 5 has a rule with a `promtool` unit test in CI; `BgpMaxRoutesLimit`,
   `BgpUpBfdDown` and `BootDriftManagement0` are proven live and leave their file in Downloads.
8. A remediation plan for one feature, approved in Nautobot, is pushed with commit confirm and the
   feature turns green; a plan whose session diff touches another feature is refused.
9. Run records carry per-secret hashes; a re-push of an unchanged router reports "re-encoded, same
   secret".
10. Docs, README, ACKNOWLEDGMENTS (if a new source), the diagram and `status.json` phase 7 done, in the
    same push.

## 9. Build order

| Step | What |
|---|---|
| a | br1 proofs, read-only first: gnmic `capabilities` and `get` for every path in M4; then one timed commit adding `authorization requests` and `accounting requests` (aborted), reading accounting for the call names; the advisory check (M3) |
| b | `svc-telemetry`: tac_plus-ng profile `telemetry`, password into Vault, Vault policy and AppRole `telemetry` (root ceremony), `check_tacacs.py` and `check_vault.py` cases |
| c | Template: the two gNMI lines; fixtures, goldens, candidate check on all six; push round; live refusal of Set |
| d | `observability/`: gnmic, Prometheus, Grafana, Alertmanager; `sites.yaml` services; diagram; telemetry flowing, grey proof (gnmic stopped) |
| e | `collector exporter`: intent from Nautobot, check results, `config_version`; timers for the check tools (done, section 14) |
| f | Recording rules, the three states, the evidence dashboard; `link` and `bfd` red proofs (done, section 15) |
| g | Compliance in Golden Config; 54 of 54 green; br4 boot-drift proof (done, section 16) |
| h | Alerting rules and their tests; the webhook receiver; syslog reader; the live alert proofs (done, section 17) |
| i | M11 per-secret hashes (done, section 18) |
| j | M12 single-feature pushes (done, section 19) |
| k | Close: done criteria with evidence, docs, README, `status.json` (done, section 20) |

## 10. Step a: proven (2026-12-07)

**Part 1, read-only** (`tests/ceos/gnmi_paths_check.py` on br1 as `svc-collector`, gnmic 0.50.0 from
`ops/install-gnmic.sh`; second run 18:22:56Z, PASS): a session verified against the lab root answers
(gNMI 0.7.0; JSON, JSON_IETF, ASCII; 246 models, every OpenConfig model M4 names listed); with the
system trust store only, refused (`x509: certificate signed by unknown authority`).

| Path | Result |
|---|---|
| Port admin and oper state | Served for Ethernet1-7 and Management0. Ports the container lacks (Ethernet4-7 on a branch) report admin `DOWN` and no oper state |
| Counters, CPU, memory | Served |
| BGP session state; prefixes per neighbour (IPv4 unicast) | Served; Subscribe ONCE served too |
| LLDP neighbours | Served (system name, port, management address); none on Management0, as intended |
| Loopback0, Vlan10 by name | Empty: not in the OpenConfig interface list. The SVI's `routed-vlan` branch is served (address, ARP entries). Loopbacks are covered by the cores' iBGP, SVIs by the host and DDI checks |
| BFD | The model is listed, but `/bfd` is empty: no BFD state over OpenConfig |
| origin `eos_native` | `FailedPrecondition: Octa server is not running` (needs `provider eos-native`; not added) |
| origin `cli` (show commands) | Refused for a read-only account: EOS sends `enable` first, and the read-only profile denies it (the same behaviour as pyeapi's default, docs/06 §2) |

**Part 2, one timed commit aborted** (`tests/ceos/gnmi_authz_check.py` on br3, 18:26:15Z, PASS: running
and startup config hashes the same before and after, nothing pending, gNMI back in 0.1 s):

| Case | As | Without `authorization requests` (today) | With it |
|---|---|---|---|
| Capabilities | svc-collector | answered | refused, `PermissionDenied` |
| Get | svc-collector | answered | refused |
| Subscribe ONCE | svc-collector | answered (part 1) | refused |
| Set, a no-op (Ethernet1's description to its own value) | svc-collector | **accepted** | refused |
| Get | svc-executor | answered | answered |

- **The gap, today:** without `authorization requests`, EOS asks TACACS+ only for the login (`shell`,
  permit), never for the gNMI call. Any account that can log in may Set, so the read-only accounts
  (`svc-collector`, `svc-backup`) can write over gNMI. Reaching gNMI needs `MGMT-ACCESS` (the services
  subnet and the lab host) and a valid login. Recorded in docs/04 (ARST-ND-000550); closed by steps b
  and c, which come next.
- **Call names** (tacacs-01's authorization log): `OpenConfig.Get` for Capabilities, Get and Subscribe;
  `OpenConfig.Set` for Set. Accounting records the RPC and the request path
  (`OpenConfig.Get addr=… rpc=/gnmi.gNMI/Get request={"path":…}`).
- **Advisories 0163 and 0170** (EOS 4.34.0F is in both affected ranges, fixed in 4.34.8M): 0163 needs
  mutual TLS, a trusted certificate on the gNMI SSL profile; `LAB-MGMT` has none (only `LAB-SYSLOG`
  and `LAB-RADIUS` do), so it does not apply. 0170's mitigations are username and password instead of
  mutual TLS (already so) and ending gNMI subscriptions after an AAA policy change: runbook rule,
  **restart gnmic after any change to the TACACS+ profiles**. Rule kept: never add a trusted
  certificate to `LAB-MGMT`.

## 11. Step b: as built (2026-12-07)

- **TACACS+** (`services/tacacs/`): profile `telemetry` permits `OpenConfig.Get` and denies everything
  else; user `svc-telemetry` has it. Profile `admin` now denies `OpenConfig.Set`, so no account may
  run a gNMI Set. Both servers rebuilt one at a time (tacacs-02, proven, then tacacs-01).
  `check_tacacs.py`: 34 of 34 on each server, every gNMI case asked as EOS sends it (`OpenConfig.Get
  <cr>`) and bare: telemetry Get yes and Set, show, configure, enable no; executor Get yes, Set no;
  netops Set no; collector and backup no gNMI at all.
- **Vault**: `secret/lab/aaa/accounts/svc-telemetry` (version 1); policy `telemetry` reads only that;
  AppRole `telemetry` bound to `10.255.100.41/32`, 15-minute tokens (credentials issued with the stack,
  step d). `setup-telemetry-vault.sh` read-back passed, and a 2-minute token read its own login and was
  refused svc-collector, svc-executor, svc-backup, the TACACS+ key and a policy write.
  `check_vault.py` all passed: executor and collector cannot read svc-telemetry.
- These take effect on the routers only with step c, when they authorize each gNMI call.

## 12. Step c: as built (2026-12-07)

- **Template** (`templates/arista_eos/mgmt.j2`): `authorization requests` and `accounting requests`
  under the gNMI transport, after `ip access-group`; two CI must-haves fail the build if either is
  dropped. Candidate check on all six: 0 differences from EOS's own version, every hash unchanged.
  Golden Config intended 6 of 6 identical.
- **Push round** (one router at a time, commit confirm 120 s, each backed up green after):
  br3 `R20261207T220536Z-br3-rtr-01-f04e`, br1 `R20261207T221156Z-br1-rtr-01-56f9`,
  br2 `R20261207T221233Z-br2-rtr-01-e923`, br4 `R20261207T221401Z-br4-rtr-01-0fb4`,
  dc-core-02 `R20261207T221446Z-dc-core-02-9c2e`, dc-core-01 `R20261207T221524Z-dc-core-01-6b6a`.
  Each diff: the two gNMI lines plus the known type-7 re-encoding of the TACACS+ and NTP keys (M11).
- **Proof** (`tests/ceos/gnmi_role_check.py`, 22:17:04Z, 48 of 48 on six routers): svc-telemetry Get
  served and Set refused; svc-collector and svc-backup refused any gNMI; svc-executor Get served and
  Set refused (`PermissionDenied`); every running config unchanged; TACACS+ accounted each
  svc-telemetry Get with its RPC. The gap of section 10 is closed (docs/04 ARST-ND-000550).
- Found: tac_plus-ng separates log fields with tabs (the first role check missed the accounting
  record for that reason, fixed before the round); `executor diff` prints the section
  `management api gnmi` as `anagement api gnmi` (cosmetic, carried).

## 13. Step d: as built and proven (2026-12-07)

**What runs** (`observability/compose.yaml`, project `netops-observability`, on `netops-mgmt`):

| Service | Address | Image | Published |
|---|---|---|---|
| gnmic | 10.255.100.41 | `netops-gnmic:0.50.0`: the 0.50.0 binary from `ghcr.io/openconfig/gnmic` (by digest) on the lab's pinned alpine:3.24.4 with curl and jq | no |
| Prometheus | .42 | `prom/prometheus:v3.13.5` (LTS line), by digest | `127.0.0.1:9090` |
| Grafana | .43 | `grafana/grafana:13.3.2`, by digest | `127.0.0.1:3000` |
| Alertmanager | .44 | `prom/alertmanager:v0.35.0`, by digest | no |

Every address is declared once in `nautobot/seed/sites.yaml` `services` (so the seed gives each
an A and PTR record in `mgmt.netops.internal`), and `tests/observability/test_stack.py` fails CI if
the stack uses another, publishes anything else, or loses a digest. The diagram draws the four as
built. Versions and digests: `standards/versions.md`.

**gnmic.** The entrypoint logs in to Vault with AppRole `telemetry` (credentials in the
git-ignored `observability/.env`, written by `services/vault/issue-telemetry-approle.sh`), reads
`secret/lab/aaa/accounts/svc-telemetry`, revokes the token and hands the login to gnmic in
`GNMIC_USERNAME` / `GNMIC_PASSWORD` only; it refuses to start if Vault returns another account.
gnmic runs as a non-root user, never in debug mode, and its API hides target passwords
(`expose-target-secrets: false`). Every router is reached at its management address on port 6030
over TLS verified against the lab root, server name `<router>.mgmt.netops.internal` (no
`skip-verify`, no `insecure`, TLS 1.2 minimum). Targets come from
`observability/gnmic/targets.yaml`, generated from Nautobot by `uv run python -m collector
targets` (Active `arista_eos` routers only; `--check` compares, and `tests/collector/test_targets.py`
renders it from the fixtures in CI). gnmic rereads it every minute.

**Subscriptions (M4 as proven in section 10):** on change, port admin and oper state and BGP
session state; sampled every 30 s, interface counters, BGP IPv4 prefixes, CPU and memory, and
LLDP neighbours (D2). Three Prometheus endpoints on gnmic: 9804 (on change), 9805 (sampled), 9806
(LLDP), plus gnmic's own metrics on 7890 (`gnmic_target_up`, `gnmic_target_connection_state`, per
router). Every series carries `source` = the router's name.

**Prometheus** scrapes every 15 s: gnmic's four endpoints, itself, Grafana and Alertmanager;
keeps 90 days. Rules come in steps f and h (`observability/prometheus/rules/`, empty now).
**Alertmanager** runs with one receiver that delivers nothing (no rule exists yet; the webhook
receiver is step h). **Grafana** provisions its data source and a first per-router dashboard
("Router (telemetry)") from `observability/grafana/`; the evidence dashboard is step f.

### Decisions taken in the build (approved by Tony, session 24)

| # | Decision | Why |
|---|---|---|
| D1 | **Two kinds of telemetry endpoint.** On-change values never expire in gnmic (a value that hasn't changed is still true); sampled values expire after 90 s (three missed samples). States become numbers (IF-MIB numbering for ports, 1 up; BGP4-MIB for BGP, 6 Established), so each state is one series whose value changes | gnmic's Prometheus output drops a value after `expiration` (default 60 s) unless it is sent again; an on-change value is sent only when it changes, so a default expiry would turn a steady port grey after a minute. A state kept as a label would leave the old label's series behind after a change. Freshness of on-change data comes from gnmic's own `gnmic_target_up` and Prometheus' scrape: a stopped gnmic or an unreachable router turns the checks grey (section 3) |
| D2 | **LLDP sampled every 30 s, not on change** (amends M4 and Z.6's list) | A neighbour's names (system, port) are strings: they become labels. On change, a neighbour that went away would stay listed for ever (nothing expires on-change data, D1); sampled, it is gone within 90 s. LLDP neighbours change rarely, so 30 s costs nothing that matters |
| D3 | **Grafana's admin password: Vault is the source, rendered to a file** (option 2, Tony, session 24). `services/vault/load-grafana-admin.sh` (admin login) creates `secret/lab/observability/grafana-admin` once (random, 48 hex characters, never printed; an existing one is kept) and writes it to `observability/secrets/grafana-admin` (folder 700, file 644; git-ignored), which Compose hands to Grafana as a secret file (`GF_SECURITY_ADMIN_PASSWORD__FILE`) | No AppRole for Grafana: Grafana reads the password only when it creates its database, so a login at every start would add moving parts and buy nothing. A file, not an environment variable, so the password never shows in `docker inspect`. The file is 644 because Grafana runs as uid 472 and Compose bind-mounts the file itself; the 700 folder keeps every other user on the NUC out |
| D4 | **The target generator is a `collector` command** (`python -m collector targets`) | It only reads Nautobot; the read path builds what reads |
| D5 | **gnmic image built locally** from the upstream binary on the lab's pinned Alpine | The upstream image is built on `alpine:latest` (unpinned) and has no Vault client |

Changing Grafana's admin password later (never on a command line): write a new version of
`secret/lab/observability/grafana-admin` from the Vault container, run `load-grafana-admin.sh`
(it keeps the secret and re-renders the file), then have Grafana take the password from that file:
`docker exec netops-observability-grafana-1 sh -c 'grafana cli admin reset-admin-password --password-from-stdin < /run/secrets/grafana_admin'`.

### Proof (section 8 criterion 1, first half)

`uv run python observability/tests/check_telemetry.py --grey`:
1. every router in `targets.yaml` has its gNMI session up in gnmic's own metrics, and Prometheus
   scrapes all four gnmic endpoints;
2. per router, fresh (newest sample at most 60 s old): every BGP session Nautobot expects,
   Established; port admin and oper state; a sampled value (CPU);
3. gnmic stopped: past the limit every router check is grey and none green; started again: all
   green again.

Results (`telemetry-check-20261207T232216Z`, then `-232308Z` with `--grey`; both PASS):

| Part | Result |
|---|---|
| 1-2 telemetry flowing | 46 of 46 green: 4 gnmic endpoints scraped; per router the gNMI session up, every expected BGP session Established (18 session ends: 2 per branch, 5 per core) and fresh, port admin and oper state and CPU streaming |
| 3a gnmic stopped 80 s | 46 of 46 grey, 0 green, 0 red: every endpoint unscraped (`up` 0), every router "no fresh" data |
| 3b gnmic started again | all 46 green after 20 s |

Also seen on the first start (23:17Z): gnmic read svc-telemetry's login from Vault (the password
appears in no log), added all six targets with `insecure=false` and `skip-verify=false`, and
Prometheus showed all 7 jobs up. Ports the branch containers lack (Ethernet4-7) stream admin down
and no oper state, as step a found. cEOS reports the host's CPUs and memory (about 20 CPUs, 32 GiB:
the container shares the host kernel, as with the clock, DV-10).

Before it: the seed added the four addresses with an A and a PTR record each (12 created, rerun
`0 created, 0 updated, 922 unchanged`); `orchestrator dns mgmt` published them
(`R20261207T225621Z-dns-mgmt-0995`, both secondaries answering, serials equal);
`issue-telemetry-approle.sh` and `load-grafana-admin.sh` wrote `observability/.env` and
`observability/secrets/grafana-admin` (Vault version 1); `collector targets --check` matched
Nautobot. Found at the first build: an `ARG` used in a `FROM` line must come before the first
`FROM` (the gnmic Dockerfile had it between the two; fixed). Criterion 1's second half (an
unreachable router, rather than a stopped gnmic) is proven with the `link` and `bfd` red proofs in
step f, where the recording rules turn a target's `gnmic_target_up` 0 into grey checks.

### Runbook

- **Start order:** lab → Vault (unseal) → Nautobot → services → **observability**
  (`cd observability && docker compose up -d`). gnmic needs Vault unsealed at start.
- **After a power-loss redeploy:** the observability stack comes up last, after the DDI recovery
  list; nothing in it needs recreating (it joins `netops-mgmt` by address, not a node's namespace).
- **Restart gnmic after any change to the TACACS+ profiles** (advisory 0170):
  `cd observability && docker compose restart gnmic`.
- **A router becomes Active** (Phase 8's br5): `uv run python -m collector targets`, commit the
  file; gnmic picks it up within a minute.
- **gnmic's AppRole secret ID** has no expiry (as executor, collector and snapshot). A new one:
  admin login, `sh services/vault/issue-telemetry-approle.sh`, `docker compose up -d gnmic`.

## 14. Step e: as built and proven (2026-12-08)

**What runs** (all on the lab host, all read-only):

| Unit | What | When |
|---|---|---|
| `netops-collector-exporter.service` | `python -m collector exporter` on `10.255.255.254:9810` (the `netops-mgmt` gateway), Prometheus job `collector` | always; `Restart=on-failure` (the lab's first restart policy) |
| `netops-collector-ddi.timer` | `collector ddi --timer` | every 15 min, minutes 02/17/32/47 |
| `netops-collector-backups.timer` | `collector backups --timer` | hourly, minute 23 |

**The exporter** (`collector/exporter.py`) serves inputs, never a verdict on telemetry; step f's
recording rules join them with gnmic's series. Three loops fill its state; a scrape only renders it:
- **intent, every 5 min:** Golden Config's SoTAgg query per `arista_eos` router (Secret names
  removed), keeping the last good copy if Nautobot fails: routers and status, expected BGP sessions
  with the peer's status, every physical and management port's intended state, cables (the LLDP
  neighbour each port should see; none on Management0), the ports where the router enforces 802.1X
  and the host behind each, the DHCP snooping gateways;
- **eAPI, every 30 s:** on each Active router as `svc-collector` (lab certificate verified, no
  `enable`): `show bfd peers`; `show dot1x interface <port> details` where 802.1X is enforced;
  `show ip dhcp snooping counters` on the relay gateways; and `wpa_cli status` in each host's
  sidecar. Each reading carries its read time; a failed reading is dropped and only the time of its
  last success remains, so it can never look green;
- **run records, every 5 min:** `config_version` = each router's newest record with outcome
  `confirmed` that changed it (a `push` of that router, or a `rekey` listing it) on `origin/main` of
  `netops-lab-backups` (M8).

The check tools leave their latest result in `~/.local/state/netops-lab/evidence/<tool>.json`,
replaced whole (`collector/evidence.py`); by hand they still write to Downloads, under a timer only
when the status changes to red or grey. A timer run that completes exits 0 (its verdict is in the
result); only a crash fails the unit. Metric names and labels: the exporter's docstring.

### Decisions (Tony, session 25; all as recommended unless noted)

| # | Decision |
|---|---|
| E1 | Timers run the tools; the exporter only reads their result files |
| E2 | Raw inputs (intent, tool results as numbers 0 green / 1 red / 2 grey, readings); the evidence metric is made by step f's rules, which promtool can test |
| E3 | eAPI readings inside the exporter, every 30 s. **Proven first** (`tests/ceos/collector_eapi_check.py`): svc-collector may run all three commands, every one answers in JSON on all six routers. The 802.1X state is read from `portAuthorizationState` (the short form of the command lacks it). The supplicant checks move from the executor to the collector (§4) |
| E4 | Intent read live every 5 min, last good copy kept; `check_telemetry.py`'s fixtures stay for CI |
| E5 | **The collector reads Nautobot with its own token, never the superuser's.** User `svc-collector`: no password, one view-only permission on dcim, ipam, the DNS and BGP Models, Golden Config, config contexts, statuses, roles and tags; token `write_enabled` off, in `collector.env` (git-ignored, 600); `executor/inventory.py` gives a process in the collector role only that token. **Found:** Golden Config's postprocessing answers any caller who can view Golden Config and the device, and resolves each secret only for a caller who can view that secret's Secrets Group (3.1.0, `get_secret_by_secret_group_name`); otherwise the value becomes "You have no permission to read this secret …". **Option A (Tony):** a second permission, view on Secrets Groups constrained to `name = lab-backup`, because Nautobot hides a linked object the caller can't view and `collector backups` must see each router's group name. Proven by `nautobot/setup/collector_user.py`, 18 of 18: br1's postprocessed config came back with 5 of 5 secrets hidden and none resolved |
| E5b | **The collector fetches `netops-lab-backups` with its own read-only deploy key** (Tony, option 1). Found at install: Git on the NUC has no saved GitHub login; every fetch and push took it from VS Code's terminal (`GIT_ASKPASS`), so a systemd unit had none. Key `~/.config/netops-lab/backups-read` (Ed25519, 600), on that one repository, write access off; GitHub's Ed25519 host key pinned in `ops/ssh/github_known_hosts` from GitHub's published fingerprint (no other host key accepted); the clone's own remote is unchanged (`collector/gitread.py`). `ops/backups-read-key.sh check` 6 of 6, GitHub refusing the key for writing ("marked as read only") |
| E6 | `netops_config_version_info{device, run_id}` from the run records; Grafana annotations in step f |
| E7 | `10.255.255.254:9810`, plain HTTP (serves nothing secret); the host firewall accepts it (`INPUT ACCEPT`, ufw inactive; Prometheus' container reached the host before the build). `test_stack.py` allows the gateway, read from `topology/lab.clab.yml` |
| E8 | The three units above; stale = older than twice the interval (DDI 30 min, backups 2 h), applied by step f's rules |
| E9 | `pki_kea/roles/kea-collector` `no_store=true` (root ceremony): Vault no longer keeps the DDI check's 1-hour client certificates (about 35,000 a year at 15 minutes) |

### Proof (`observability/tests/check_collector.py`, 2026-12-08)

Expected values come from the committed fixtures, so the exporter's live intent is compared with
something it did not produce. 45 checks: the exporter scraped; intent read within 2 cycles, the same
6 routers and 18 expected BGP session ends, every peer Active; both tool results present, fresh and
green (DDI 578, backups 30 checks); BFD up on all 16 eBGP session ends (none on iBGP, docs/03),
802.1X authorized on br1-br4 Ethernet3 and all four supplicants AUTHENTICATED, snooping counters
from the four gateways, each read within 90 s; one `config_version` per router: step c's runs.

| Run | Result |
|---|---|
| `collector-check-20261208T113133Z` | 45 of 45 green |
| `-113145Z --grey`: exporter stopped 80 s | 45 of 45 grey, 0 green, 0 red; all green 10 s after it started |
| `-113315Z --stale`: DDI limit 120 s for the proof | the DDI result at 140 s grey, the other 44 green; one run of `netops-collector-ddi.service`: 45 green |

Also seen: Prometheus scrapes 1,600 collector series; DDI now has 578 checks (562 in session 20; the
four observability names add 16). Turning a stopped exporter or a stale result into grey *evidence*
is step f's rules; step e proves the inputs carry what they need (`up`, read times, read_ok).

### Runbook

- **Start order:** unchanged; the exporter starts with the host and keeps trying (Restart) until
  Docker's `netops-mgmt` network exists. Health: `uv run python observability/tests/check_collector.py`.
- **Units:** `sudo cp ops/systemd/netops-collector-*.service ops/systemd/netops-collector-*.timer /etc/systemd/system/`,
  `sudo systemctl daemon-reload`, `sudo systemctl enable --now netops-collector-exporter.service netops-collector-ddi.timer netops-collector-backups.timer`.
  After a change to `collector/`: `sudo systemctl restart netops-collector-exporter`.
- **Prometheus config changes** need `docker compose up -d --force-recreate prometheus` (the file is
  bind-mounted on its own: an edited file is a new inode the running container never sees).
- **Nautobot token rotation:** `uv run python nautobot/setup/collector_user.py --new-token`, then restart the exporter.
- **Deploy key rotation:** delete the key file and the GitHub deploy key, `sh ops/backups-read-key.sh create`,
  add the new one (write access off), `sh ops/backups-read-key.sh check`.
- **Write deploy key rotation:** delete `~/.config/netops-lab/backups-write*` and the GitHub deploy
  key "netops-lab orchestrator run records", `sh ops/backups-write-key.sh create`, add the new
  one (write access **on**), `sh ops/backups-write-key.sh check`. No restart needed: every save reads
  the key afresh. Until a new key exists, saves fall back to the clone's origin (VS Code only).

### Run records under systemd (W1-W5, Tony, session 26)

Found while reading the code for the dated item above: under systemd, `runrecord.save()` committed
the record and then failed at `git pull` ("could not read Username"), so the record stayed a local
commit, and **silently**: the scheduled run set each item's status from the renewal's outcome
alone, so the summary was green, no file went to Downloads, and only `pushed=False` in the journal
showed it. The first scheduled record falls due about 2026-12-24 (syslog-02 and br1's router
certificate).

| # | Decision |
|---|---|
| W1 | **A second deploy key, write access on, on `netops-lab-backups` only:** `~/.config/netops-lab/backups-write` (Ed25519, 600, folder 700), made by `ops/backups-write-key.sh`. SSH URL, GitHub's host key pinned (`ops/ssh/github_known_hosts`), environment stripped of VS Code's login (`orchestrator/gitwrite.py`). No expiry: rotate on any suspicion. Commits keep the operator's Git identity; the key only carries the push. Chosen over a fine-grained token (expires; would need a Vault path, policy and root ceremony) and over no credential |
| W2 | **Every run-record save uses it,** by hand and on timers: fetch `main`, rebase the new commit(s) onto it, push, move the clone's `origin/main`. The clone's own HTTPS remote is left alone. Before the key exists, the old way (VS Code's login through origin) is kept |
| W3 | **A record not on GitHub turns the scheduled run grey:** one line, `run records`, naming each run and the first error; a `scheduled-renewal-…-GREY.txt` in Downloads. The renewal itself stands, and the order of the run is unchanged (a receiver renewed with its record left behind does not stop the second receiver) |
| W4 | Records left behind need nothing new: the next save that pushes carries every local commit |
| W5 | Proof: `ops/backups-write-key.sh check` in an `env -i` environment (7 checks: modes; GitHub names it a deploy key of this repo; not the read key; GitHub offers to take a push; the orchestrator's fetch; `git push --dry-run` accepted; pinned host key), then one real record pushed from `env -i` (`orchestrator dns mgmt`, `no change`, no approval asked) |

**The read path keeps its rule by code, not by file permission:** the collector and the orchestrator
both run as the same Unix user, so the collector *could* open the write key; it never does (it loads
only `collector/gitread.py`'s read key, and a test fails if any collector module names the write
key). Enforcing it at the operating-system level would take a separate user for the collector; not
done in v1.

**Proof (2026-12-08, all from the lab host):**

| Part | Result |
|---|---|
| `backups-write-key-check-20261208T132925Z` (`env -i`, as under systemd) | PASS, 7 of 7: key 600, folder 700; GitHub names it a deploy key of `ttweed98/netops-lab-backups`; not the read key (`SHA256:RYA/duQIq/gIT66WKVZQGTT6ApFfffUKHRfMFuDE8Ko`, the fingerprint GitHub lists as Read/write); GitHub offers to take a push; the orchestrator's fetch succeeds (`origin/main` `f34ad928fdca`); `git push --dry-run` accepted, "Everything up-to-date"; only the pinned host key |
| `write-path-proof-dns.txt`: `env -i … orchestrator dns mgmt` | `R20261208T133006Z-dns-mgmt-d77c`, `no change`, no approval asked; `pushed=True`, no error: a record reached GitHub with no VS Code login in the environment |
| Offline | 682 tests (665 before): the real-Git tests rebase a record onto a newer `main` and push it to a local bare repository; a failed push keeps the commit and a clean clone, and the next save pushes both; a scheduled run with records left behind is grey with both receivers still renewed |

Also: the exporter's unit gains `SuccessExitStatus=143` (a stop's SIGTERM, which uv answers with 143,
was logged as `Failed`; a crash still counts).

## 15. Step f: the evidence (built and proven 2026-12-08)

**What it is.** Prometheus recording rules (`observability/prometheus/rules/evidence.yml`) join
gnmic's telemetry, the exporter's intent and readings, and the tools' results into one metric:

```
netops_evidence{check, device, item, source}                    0 green, 1 red, 2 grey
netops_evidence_read_time_seconds{check, device, item, source}  when the reading was taken (green and red rows)
```

The **Evidence** dashboard (`observability/grafana/dashboards/evidence.json`) shows the counts, every
row with grey and red first, the age of each reading, and each router's `config_version`; every run is
an annotation, on this dashboard and on "Router (telemetry)", whose queries now name metrics exactly
(no regex on `__name__`) and which gains its router's evidence table.

### Decisions (Tony, session 26; all as recommended)

| # | Decision |
|---|---|
| F1 | One series per check, the state as its value (0/1/2), plus a read-time series with the same labels. Amends section 4's sketch, which had the state as a label (D1: a state label leaves the old series behind) |
| F2 | Every row comes from intent: an intended item without a fresh reading is grey, never missing. Rows are intent as served in the last hour (`last_over_time`), so a stopped exporter leaves grey rows, not an empty table. Source rows (`check="source"`: each scrape, gnmic per router, eAPI per router and command, each supplicant, intent, each tool, run records) are always there. Limits: telemetry 90 s (below), eAPI and supplicants 90 s, intent and run records 660 s, DDI 1800 s, backups 7200 s |
| F3 | Checks: `bgp_session`, `bfd`, `port` (Management0 included), `cable`, `mgmt_lldp`, `dot1x_port`, `supplicant`, `ddi` and `backups` (each tool check passed through with its own source; item = "group: check"), and the source rows. Compliance joins in step g, max routes in step h |
| F4 | BFD: one row per eBGP session end (16); up green; down or not listed red while the peer is Active; grey otherwise. The cores' iBGP has no BFD (docs/03) and no row |
| F5 | No `cable` row for a cable to an Alpine host or server: they send no LLDP. Their side is covered by `ddi`, `dot1x_port` and `supplicant` |
| F6 | `promtool test rules` unit tests (`observability/prometheus/tests/evidence_test.yml`: all green; each fault red, alone; not live, stale or expected down grey; the exporter stopped) **in CI now**, from the pinned Prometheus image; on the NUC `observability/tests/check_rules.sh`. Rules load on a SIGHUP (`--reload`) |
| F7 | The Evidence dashboard as above; "Router (telemetry)" moved onto exact names and the rules (closes AA.10's regex item) |
| F8 | Red proofs: `brlink 4` (not `link`, which faults dc-core-01) and `bfd 4`, each held with `bgp_fault_check.py --hold`, watched by `observability/tests/check_evidence.py --watch` |
| F9 | An unreachable router: `docker pause` br4, watched the same way |

**A live source without a reading for an intended item is red; a source that is not live is grey.**
A router is live for telemetry while gnmic's session is up **and** its sampled CPU series exists now
and has for at least 45 s of the last minute: on-change values never expire in gnmic (D1), so a paused
router would otherwise keep looking Established; sampled values expire 90 s after the last sample, which
is the telemetry limit; and a router just back is grey for a minute, until its LLDP samples (every 30 s)
have arrived. An eAPI or supplicant source is answering only while its **last read succeeded** and the
last success is under 90 s old: a failed read drops its values, and must never read as "answered, item
missing" (red). EOS names
LLDP neighbours by their full name (`dc-core-01.mgmt.netops.internal`); the rules compare the name before
the first dot. The supplicant reading carries only its host; it joins its router through the 802.1X intent.

**Expected rows from the fixtures** (`check_evidence.py`, offline test): 18 BGP session ends, 16 BFD,
50 ports, 18 router-to-router cable ends, 6 Management0 rows, 4 802.1X ports, 4 supplicants; plus the
DDI and backup checks as the tools report them, and the source rows.

### The proofs and what each must show (section 8 criteria 1 and 3)

| Proof | Must | May also (true elsewhere) | Then |
|---|---|---|---|
| `brlink 4` held 150 s | exactly 8 red: br4 Et1 and dc-core-01 Et4 ports, both BGP ends, both BFD ends, both cable rows of that link | nothing | all green |
| `bfd 4` held 150 s | exactly 2 red: the BFD ends of br4 <-> dc-core-02 | that session's two BGP ends red (BFD ends it; EOS brings BGP back while BFD stays down) | all green |
| `docker pause` br4, 150 s | every live check of br4 grey, none green (its BGP, BFD, ports, cables, Management0 LLDP, 802.1X port, gnmi and eAPI sources) | the cores' BGP, BFD and cable rows for br4 red; br4's host supplicant red | all green |

Nothing else may turn red or grey during a proof. Tool results (DDI, backups) keep their verdict until
their next run, within their limit; neither tool reads a router (DDI reads the name and DHCP servers, the
backup check reads Nautobot and Git), so a paused router does not change them.

### What the proofs found (2026-12-08)

- **brlink 4** (`evidence-check-20261208T143430Z-brlink4`): the 8 expected rows red together (BFD at
  +30 s from eAPI, BGP and ports at +45 s from telemetry, the cables at +120 s once the gone LLDP
  neighbour expired), nothing else red or grey during the fault, green within 30 s of the abort. Then a
  ninth row turned red and stayed red: `mgmt_lldp br4-rtr-01`. **A real fault, caught:** the abort of a
  committed timed session dropped br4's Management0 `no lldp` lines (the abort drift of sessions 11 and
  18; the fault script's own NOTE and hash check said the same). A push (`R20261208T144234Z-br4-rtr-01-1a2a`)
  restored them; the row was green once EOS and gnmic had let the neighbours go (about 4 minutes).
- **bfd 4** (`evidence-check-20261208T150201Z-bfd4`): PASS. Exactly the two BFD ends red from +60 s
  through the hold, nothing else; green 15 s after the abort. BGP was down under 10 s, shorter than a
  scrape and evaluation, so its rows ("may") never showed red. No drift on dc-core-02.
- **pause br4**, first run (`evidence-check-20261208T151131Z-pause4`): br4's live checks all grey, none
  green, at the peak; br4 came back clean (no restart, no drift). But the strict check failed, rightly, on
  three faults of this build, each fixed with a test:
  1. one router that did not answer held back **every** router's eAPI readings: the exporter stored a
     cycle's results only when all were in, and br4 took a 15 s timeout per command, so at two samples
     every BFD, 802.1X and supplicant row went grey. Now each result is stored as it arrives, and a router
     that does not answer costs one timeout per cycle, not one per command;
  2. a failed reading showed red for up to 90 s before grey (br4's BFD and 802.1X at +75 s): the rules
     took a recent last success as "answering". Now `read_ok` must be 1 as well;
  3. a router just back was judged before its LLDP samples arrived (br4's cables red for one sample):
     now telemetry must have been live for most of a minute.
- **pause br4**, after the fixes: `-152150Z-pause4` PASS with the new rules and the previous exporter
  (fixes 2 and 3 live; the stall did not happen that time: it depends on timing), then
  `evidence-check-20261208T152823Z-pause4` **PASS with both**: br4's 20 live rows grey, none green; its eAPI
  rows grey after one timeout (+60 s) and no other router's rows touched; only the cores' BGP and BFD rows
  for br4 red; all green 30 s after the unpause. br4 came back clean each time (`executor diff`: only the
  re-encoded key lines).

**Section 8:** criterion 1's second half (a router that can't be reached turns its checks grey, never
green) and criterion 3 (intent against observed all green; the `link` and `bfd` faults turn exactly the
expected checks red, and green after) are met; criterion 5 is met for telemetry, DDI and backups (compliance
joins in step g); criterion 6's `config_version` per router and run annotations are live (the br4 push of
this step shows as one).

The live evidence has **760 rows** (not 770 as the first commit's message said).

### Runbook

- **After a change to the rules:** `sh observability/tests/check_rules.sh --reload` (promtool check and
  test from the pinned image, then SIGHUP; the rules folder is a directory mount, so no recreate).
- **Health:** `uv run python observability/tests/check_evidence.py` (every row green, counts as the fixtures).
- **Dashboards** reload from the repo within 60 s (provisioning); nothing to restart.

## 16. Step g: compliance per feature (built and proven 2026-12-08)

**What it is.** Golden Config compares each router's backup with its intended config, feature by
feature, using the nine features of `compliance/arista_eos.yml` (one per template). Both sides hold
secret **references**, not values (the backup's Config Replace rules, docs/06), so the type-7
re-encoding seen in every push diff can never make a feature red. The result reaches the evidence
as 54 rows (6 routers x 9 features), `check="compliance"`, item = the feature.

| Part | What | When |
|---|---|---|
| `nautobot/setup/compliance_rules.py` | applies the YAML to Golden Config: 9 features, 9 rules (CLI, ordered, remediation on), one hier-config remediation setting for `arista_eos`. Plans by default, writes only with `--apply`; creates or corrects, never deletes; reports anything Golden Config holds that the file doesn't | once, and after any change to the YAML |
| "Daily compliance (docs/07 M7)" | Nautobot scheduled job (Perform Configuration Compliance, every router), made by `orchestrator compliance-schedule` | 07:23 UTC, 10 minutes after the daily backup |
| post-push step | a confirmed push whose backup is green asks for compliance on that router and records it per feature in the run record (`compliance`: status, features, red_features). It never changes the push's outcome | every confirmed push |
| `golden_config.py --compliance [router ...]` | runs the job by hand; `--run` now runs compliance after generating intended configs | by hand |
| `collector compliance [--timer]` | reads Golden Config's results with the collector's read-only token and judges each Active router x feature | `netops-collector-compliance.timer`, hourly at minute 33 |
| rules (`evidence.yml`, 51 rules) | pass the tool's verdicts through with a source row `tool compliance`; a result older than 2 h is grey | every evaluation |
| `tests/check_compliance_local.py` | read-only, on the NUC: the same netutils comparison over local clones of both repos, before Nautobot is touched | before applying rules |

**Grey (G5).** A row is grey when the router isn't Active; Golden Config holds no record or no row for
the feature; the last compliance run failed or none succeeded; the backup is older than 26 h; compliance
last ran before the latest backup or the latest intended config; the intended config was generated before
the newest commit touching `templates/`, `config_contexts/`, `config_context_schemas/` or
`graphql_queries/`; or the tool's result is older than 2 h. Otherwise compliant is green and
non-compliant is red, with the counts of missing and extra lines (the lines themselves go to the
Downloads report: references and `<removed>` only, never a value). *Not covered:* an intended config gone
stale because Nautobot's data changed with no template change; the runbook rule stands (run
`golden_config.py --run` after any change).

### Decisions (Tony, session 27; all as recommended)

| # | Decision |
|---|---|
| G1 | The rules get into Golden Config by a setup script in the style of `backup_rules.py` (above). An offline test checks that the YAML maps onto the API's fields |
| G2 | Check before touching Nautobot: `tests/check_compliance_local.py` runs Golden Config 3.1.0's comparison (netutils 1.19.2) over local clones: 54 of 54 compliant; every top-level line of every backup in exactly one feature (apart from comments and `end`), which closes the blind spot `check_compliance_rules.py` has (it sees only rendered lines, never the lines EOS adds); and the boot drift, simulated, red in `interfaces` only |
| G3 | **When compliance runs:** a second scheduled job at 07:23 UTC (option A); after each confirmed push, for that router, recorded in the run record; `golden_config.py --run` after intended. *Not taken:* switching the daily job to "Execute All", which would change Phase 6's proven schedule and commit regenerated intended configs every night with no one involved |
| G4 | Results reach the evidence as DDI and backups do (E1): `collector compliance --timer` hourly at minute 33 (after the backup check at 23, clear of the DDI check and the clock watch); its result in `~/.local/state/netops-lab/evidence/compliance.json`; a file in Downloads only on a change to red or grey; served by the exporter, passed through by the rules |
| G5 | The grey rules above |
| G6 | Tests: promtool cases for the pass-through (green, red, grey, a stale result); offline tests for the tool's judgement, the post-push request and G1's mapping; `check_evidence.py` expects 6 x 9 compliance rows (routers from the fixtures, features from the YAML) and gains `--expect restart:N` |
| G7 | The live proof: G2 passes; rules applied and compliance run, 54 green in Nautobot, the tool and the evidence; br4 restarted with the watcher open, backed up and compared; br4 pushed; each router step asked separately. Of the compliance rows only br4 `interfaces` may turn red |

### The proofs (section 8 criterion 4)

| Part | Result |
|---|---|
| G2 local check (`compliance-local-20261208T155412Z`) | PASS: backups `origin/main` `4ac441a` against intended `4338533`: 54 of 54 compliant; every backup line in exactly one feature on all six; Management0's `no lldp` lines removed from br4's backup turn red `interfaces` and nothing else |
| Rules applied (`step-g-rules-apply.txt`) | 19 created (9 features, 9 rules, 1 remediation setting); a rerun `19 unchanged` |
| First compliance run (`step-g-compliance-run.txt`) | job SUCCESS in 4 s; 54 of 54 router-features compliant; "Daily compliance (docs/07 M7)" created, crontab `23 7 * * *` UTC |
| Rules (`rules-check-20261208T163132Z`) | promtool check and test SUCCESS; reloaded: 51 rules, none unhealthy |
| Evidence (`compliance-check-20261208T163155Z`, `evidence-check-20261208T163257Z`) | 54 green; **815 rows**, all green (760 + 54 compliance + the `tool compliance` source row) |
| br4 restarted (`evidence-check-20261208T163520Z-restart4`, watcher started first) | all green at +0 to +45 s; at +60 to +75 s only what a reboot makes true: br4's own BGP ends and Ethernet1, the cores' BGP and BFD ends for br4 red; br4's BFD, 802.1X port and eAPI sources grey; back by +90 s. `mgmt_lldp br4-rtr-01` red from +90 s. `executor diff` (`step-g-br4-diff-after-restart.txt`): Management0's two `no lldp` lines missing, plus the known re-encoded key lines |
| br4 backed up and compared (`compliance-check-20261208T163828Z`) | backup 16:38:21Z, compared 16:38:27Z: **br4 `interfaces` non-compliant, 3 missing, 0 extra** (`interface Management0`, `no lldp transmit`, `no lldp receive`); the other 53 green. In the evidence `compliance br4-rtr-01 interfaces` red from +225 s; no other compliance row red or grey at any sample, not even br4's other eight features |
| br4 pushed (`step-g-br4-push.txt`, `R20261208T180925Z-br4-rtr-01-1e2d`) | +4 -2 lines in 3 sections (Management0 and the two re-encoded keys); confirmed; post-push backup green (`7da48f1`) and **post-push compliance green, 9 of 9** (compared 18:10:24Z); record `pushed=True` over the write key |
| After the push (`evidence-check-20261208T180904Z-restart4`, `compliance-check-20261208T181027Z`) | PASS: compliance green at +120 s, `mgmt_lldp` green at +255 s (EOS drops the neighbours at once, gnmic's sampled series expires 90 s later); 54 of 54 green, every row green |

The first watcher ran 40 minutes and ended before the push, so it reported `FAIL` on two checks, both
expected: "all green at the end" (the drift was still there, waiting for the push) and "all grey while it
was down" (finding 3). Its other checks passed. The second watcher covered the push and passed every
check. Together they show the whole of G7.

### Findings

1. **Golden Config's remediation-setting filter takes the platform's name, not its ID** (session 27's
   bug in `compliance_rules.py`; the plan stopped at its last item). Fixed with a test that fails if the
   ID is sent again.
2. **Backups and intended configs compare equal**, as AC.8 expected: both hold references, so no secret
   line, re-encoded or not, made a feature red. EOS adds no line to a backup that falls outside a feature
   (G2, all six).
3. **A short restart never goes grey.** br4 was back about 40 s after `containerlab restart`, before its
   sampled CPU series could expire (90 s), so telemetry stayed live and judged the router's sessions red
   while they came up, which is right; only its eAPI rows went grey (one failed read). The `restart` mode
   now reports "all grey at some sample" as a note, not a requirement; the pause proof (section 15) is
   what shows an unreachable router grey.
4. **The evidence has 815 rows**, not 814 as G4 said: the compliance tool adds a source row too.
5. **The backup and the compliance run land in the same second**, so br4's other features never showed
   grey between them (the watcher allowed it; it didn't happen).
6. **Nautobot installs jobs disabled:** `golden_config.py --compliance` enables "Perform Configuration
   Compliance" the first time, as `--run` does for intended.
7. **pytest's same-name collision again** (AC.5 11): the orchestrator's compliance tests are
   `test_compliance_request.py`, beside `tests/backup_rules/test_compliance.py`.
8. **Piece 1 was committed after piece 2** (`7f7ba8e` went out without `compliance_rules.py`,
   `check_compliance_local.py` and their test, which were applied live from the unpacked tar); they and the
   restart-mode fix are in the commit that closes the step.

**Section 8:** criterion 4 is met (six routers x nine features green; the br4 boot drift turned only its
`interfaces` feature red among the compliance rows, and a push turned it green); criterion 5 is now met in
full (DDI, backups, compliance and telemetry on one dashboard, each with source, read time and state; a
stale tool result grey by the 2 h rule, tested in promtool). Still open: 7 (alerts, step h), 8 (plan
pushes, j), 9 (per-secret hashes, i), 10 (close, k).

### Runbook

- **Health:** `uv run python -m collector compliance` (54 green); `uv run python observability/tests/check_evidence.py`
  (815 rows green).
- **After a change to `compliance/arista_eos.yml`:** `uv run python nautobot/setup/compliance_rules.py`
  (plan), then `--apply`, then `uv run python nautobot/setup/golden_config.py --compliance`.
- **After a template or config-context change:** as before (`git_repos.py`, `export_fixtures.py`,
  `golden_config.py --run`, which now also runs compliance); until it has run, the compliance rows are grey.
- **Units:** `sudo cp ops/systemd/netops-collector-compliance.service ops/systemd/netops-collector-compliance.timer /etc/systemd/system/`,
  `sudo systemctl daemon-reload`, `sudo systemctl enable --now netops-collector-compliance.timer`.
- **A restart proof:** terminal 1 `uv run python observability/tests/check_evidence.py --watch 1200 --expect restart:N`
  (started first); terminal 2 the restart, `executor diff`, `golden_config.py --backup`, `--compliance`,
  `collector compliance`; then the push, with the watcher started again. Never restart or fault dc-core-01.

## 17. Step h: alerts (done 2026-12-09; pieces 1 and 2 built 2026-12-08)

**What it is.** Prometheus raises alerts from the evidence; Alertmanager sends each one to a small
receiver on the lab host, which leaves a file in Downloads, the way the timers report anything not
green. Almost every alert reads `netops_evidence`, so an alert means exactly what its red or grey row
means, with the same intent, freshness and sources: red rows raise the alert for their check, grey rows
raise only `EvidenceStale` (a grey row is unknown, never down); two alerts read the syslog counts instead. Built in two pieces: **piece 1** (the
rules on the evidence, their tests, the route, the receiver, the watcher) and **piece 2** (the syslog
reader, `BgpMaxRoutesLimit`, `LoginFailures`).

| Part | What |
|---|---|
| `observability/prometheus/rules/alerts.yml` | 14 alerts in group `netops_alerts` (table below); each keeps the row's labels (check, device, item, source), has a severity, a summary and a runbook line |
| `observability/prometheus/tests/alerts_test.yml` | promtool tests: each alert fires after its `for:` and not before, a grey row never raises it (only `EvidenceStale`), it resolves; run in CI and by `check_rules.sh` with the evidence tests |
| `observability/alertmanager/alertmanager.yml` | one receiver, the webhook at `http://10.255.255.254:9811/alert`; grouped by alertname and device; group wait 30 s, group interval 5 min, repeat 24 h; resolved notices on |
| `collector/alertfiles.py`, `python -m collector alert-receiver` | the receiver, run by `netops-collector-alerts.service`: one file per notification, `alert-<time>-<alertname>-<device>-FIRING.txt` or `-RESOLVED.txt`, never overwritten; reads nothing, holds no credential; refuses anything but a version 4 notification |
| `observability/tests/check_alerts.py` | snapshot (nothing firing) or `--watch N --expect A@dev,... [--may ...]`: exactly the expected alerts fire, leave their files and resolve |
| `services/syslog-reader/` (compose service `syslog-reader`, piece 2) | counts `IF_MAXROUTESLIMIT`, `IF_MAXROUTESEARLYWARNING`, `LOGIN_FAILED` and BGP `NOTIFICATION` per receiver and router address, in the last 10 min and 24 h and the time of the last one, all by the message's own RFC 5424 time; reads today's and yesterday's files at start, then follows them. No network, the receivers' log volumes read-only, no capability; writes `~/.local/state/netops-lab/syslog/counts.json` every 30 s |
| exporter (piece 2) | serves the counts (`netops_syslog_messages{device,ip,receiver,message,window}`, `netops_syslog_last_seen_seconds`, `netops_syslog_read_ok`, `netops_syslog_read_time_seconds`), naming each folder's router from intent's management addresses; the two limit messages also per BGP peer (`netops_syslog_peer_messages{...,peer,window}`, finding 8) |
| evidence (piece 2) | a source row `tool syslog`, grey when the counts are older than 2 min or unreadable: **816 rows** |

| Alert | Fires when | Waits | Severity |
|---|---|---|---|
| `BgpSessionDown` | a BGP row red (expected session, peer Active, not Established) | 2 min | critical |
| `BgpUpBfdDown` | a BFD row red while the same session's BGP row is green | 1 min | warning |
| `BootDriftManagement0` | `mgmt_lldp` red, or compliance `interfaces` red | 2 min | warning |
| `ComplianceDrift` | any compliance row red | 5 min | warning |
| `EvidenceStale` | any row grey | 10 min | warning |
| `BackupNotGreen` | a backups row red | 5 min | warning |
| `KeaHaNotHotStandby` | a DDI `kea <server>: HA` row red | 5 min | critical |
| `DdnsNameMissing` | a DDI `kea names` or `ddns names on <server>` row red | 5 min | warning |
| `DdiCheckRed` | any other DDI row red (records, serials, reservations, leases) | 5 min | warning |
| `Dot1xPortUnauthorized` | a `dot1x_port` row red | 2 min | critical |
| `SupplicantNotAuthenticated` | a `supplicant` row red | 2 min | critical |
| `SnoopingDrops` | a snooping drop counter rose in the last 10 min | at once | warning |
| `BgpMaxRoutesLimit` | a limit message for a peer in the last 24 h while that same session's BGP row is red (per session, finding 8); counts fresh | at once | critical |
| `LoginFailures` | 5 or more `LOGIN_FAILED` on one router in 10 min (the larger receiver's count); counts fresh | at once | warning |

### Decisions (Tony, session 29; all as recommended)

| # | Decision |
|---|---|
| H1 | The alerts above, in a second rules file, built on the evidence rows. *Added in the build:* `DdiCheckRed`, so no red DDI row goes unalerted (the two named DDI alerts cover only HA and names) |
| H2 | `for:` from the measured timings: a router restart makes red BGP rows for 60-75 s that clear by +90 s (section 16), so 2 min on BGP and a restart never pages; a Kea take-over takes about a minute; a restart's grey eAPI rows clear in about 2 min, so `EvidenceStale` waits 10 min. The drift a restart leaves on Management0 does page |
| H3 | No `RadiusUnhealthy` in v1: nothing measures RADIUS health (FreeRADIUS drops anything but a router before TLS). An outage shows as `Dot1xPortUnauthorized` and `SupplicantNotAuthenticated` at the next re-authentication (within 1 h); `check_radius.py` covers it by hand. Recorded as a limit |
| H4 | The syslog reader (M10): a small container in `services/` at `10.255.100.73` with both receivers' log volumes mounted read-only, counting `IF_MAXROUTESLIMIT`, `IF_MAXROUTESEARLYWARNING`, `AAA-4-LOGIN_FAILED` and BGP notifications per router; the exporter adds each router's management address so the counts join by device. `BgpMaxRoutesLimit` fires on a new limit message and stays firing while that session is down (it never recovers without `clear ip bgp`). *Not taken:* the exporter reading through `docker exec` (root-equivalent for the read path); moving the logs to host folders |
| H5 | `LoginFailures`: 5 or more failed logins on one router within 10 minutes |
| H6 | The receiver as above: on `10.255.255.254:9811`, one file per notification with the rows and the runbook line, never a secret; repeat once a day, so Downloads never fills up |
| H7 | Tests: promtool for every alert (fires, quiet inside its `for:`, grey, resolves) in CI and `check_rules.sh`; offline tests for the receiver (over HTTP on localhost), the rules against their tests, the route, and the watcher's judgement |
| H4a | *Changed in the build (Tony, session 29):* the reader writes its counts to a file the exporter serves, instead of serving them itself at `10.255.100.73`. A service address would have meant an IPAM entry and a management A record (`seed.py` loads every `services` address), a DNS publish, new DDI rows and new fixtures, for a handful of counters. The file keeps all H4 asked for (own container, logs read-only, no Docker access for the collector) and adds two things: the container has no network, and a stale file turns the `tool syslog` source row grey, so a stopped reader raises `EvidenceStale` instead of leaving `BgpMaxRoutesLimit` blind |
| H8 | Live proofs, each its own question: (1) `maxroutes` on dc-core-02's iBGP: `BgpMaxRoutesLimit`, and `BgpSessionDown` for the iBGP session on both cores, resolved after `clear ip bgp`; (2) `bfd 4 --hold 150`: `BgpUpBfdDown` only; (3) a br4 restart: `BootDriftManagement0` (and `ComplianceDrift` once compliance has run), resolved by a push; (4) the exporter stopped 12 min: `EvidenceStale` for the rows it feeds. dc-core-01 is never faulted |

### The proofs (section 8 criterion 7)

| Part | Result |
|---|---|
| Piece 1 applied (`step-h-piece1-apply-20261208T233021Z.txt`) | receiver active; Alertmanager recreated; rules reloaded, **63** (51 + 12), none unhealthy; 815 rows green; `check_alerts.py` PASS, nothing active |
| Delivery (a test alert `ReceiverTest@lab-test`, sent with amtool, ending by itself after 2 min) | `alert-20261208T233131Z-ReceiverTest-lab-test-FIRING.txt` 30 s after it was sent (the group wait); `alert-20261208T233631Z-ReceiverTest-lab-test-RESOLVED.txt` 5 min later (the group interval) |
| Piece 2 applied, first try (`step-h-piece2-apply-20261208T234536Z.txt`) | rules **66** (52 + 14), none unhealthy; the reader did not start (finding 1), so the new `tool syslog` row went grey and `EvidenceStale` went pending for it: a stopped reader shows, as H4a meant |

| `EvidenceStale@lab` for real, while the reader was down (finding 1) | `alert-20261208T235729Z-EvidenceStale-lab-FIRING.txt`; after the fix, `alert-20261209T000229Z-EvidenceStale-lab-RESOLVED.txt` |
| H8 proof (2), the `bfd 4` fault on br4-rtr-01's link to dc-core-02, watched by `check_alerts.py --watch 1200 --expect BgpUpBfdDown@br4-rtr-01,BgpUpBfdDown@dc-core-02 --may BgpSessionDown@br4-rtr-01,BgpSessionDown@dc-core-02` (`alert-check-20261209T000307Z.txt`) | both pending at 00:04:07Z, firing at 00:05:07Z after the 1 min `for:`; files `...000529Z-BgpUpBfdDown-br4-rtr-01-FIRING.txt` and `-dc-core-02-FIRING.txt` ("BGP to 10.4.1.3 is up but its BFD session is down"); nothing active at 00:09:37Z; both `RESOLVED` files at 00:10:29Z; `BgpSessionDown` never fired; **RESULT PASS**. Afterwards `executor diff dc-core-02` green, only the key lines of finding 6 (`diff-20261209T000844Z.json`) |
| Recovery after the host rebooted overnight (2026-12-09, Windows update), with alerts live | runbook section 4 as rewritten from findings 3-5; all six routers pushed and confirmed, each 9 of 9 compliant; lab-state backup rerun GREEN; renewal rerun green; evidence **816 rows green**, `check_alerts.py` PASS, nothing firing. `EvidenceStale@dc-core-01` went pending for the stale backup rows (finding 5) and cleared before its 10 min |

| H8 proof (1), `maxroutes` on dc-core-02's iBGP (`bgp-fault-maxroutes-br1.txt`, watcher `alert-check-20261209T150431Z.txt`) | `IF_MAXROUTESLIMIT` at 15:17:18.8Z and iBGP Idle 0.05 s later; `BgpMaxRoutesLimit@dc-core-02` firing by 15:17:47Z (the reader's 30 s), file at 15:18:14Z; `BgpSessionDown` on both cores firing at 15:19:47Z, files at 15:20:14Z; abort, iBGP stayed Idle ("forever") and the script cleared it, all 9 sessions back 2.5 s later; `RESOLVED` files at 15:23:14Z and 15:25:14Z; 8 eBGP sessions up throughout, every config unchanged; **RESULT PASS**. `executor diff dc-core-02`: key lines only (no Management0 drift after this abort) |
| H8 proof (3), br4 restarted (`containerlab restart --node br4-rtr-01`, watcher `alert-check-20261209T152808Z.txt`) | `BgpSessionDown` on br4 and both cores pending, never fired (the restart was shorter than 2 min, H2); `EvidenceStale@br4-rtr-01` pending, never fired; `BootDriftManagement0@br4-rtr-01` pending 15:29:53Z, firing 15:31:53Z, file 15:32:14Z; the diff shows Management0. **But `BgpMaxRoutesLimit@dc-core-02` fired too (finding 8)**, so the watcher said FAIL. Then pushed (`R20261209T161554Z-br4-rtr-01-d76e`, confirmed, 9 of 9 compliant): the alert resolved, `...162714Z-BootDriftManagement0-br4-rtr-01-RESOLVED.txt`; `check_alerts.py` PASS, nothing firing |

| Per-session `BgpMaxRoutesLimit` applied (`session29-maxroutes-apply-20261209T164013Z.txt`, commit `b794996`) | reader rebuilt and healthy, exporter restarted; `netops_syslog_peer_messages` shows proof (1)'s limit and warning on dc-core-02 for peer 10.0.0.1, once per receiver; rules check PASS, nothing active |
| H8 proof (4), the collector exporter stopped 12 min (17:12:12Z to 17:24:16Z; watcher `alert-check-20261209T170328Z.txt`, `--expect EvidenceStale`, nothing else allowed) | `EvidenceStale` pending at 17:12:58Z for all six routers and `lab`, firing at 17:22:59Z after its 10 min, seven FIRING files at 17:23:14Z; nothing else fired (`BgpMaxRoutesLimit` and `LoginFailures` stood down on the stale counts, as H4a meant); nothing active at 17:24:59Z, 43 s after the restart; seven RESOLVED files at 17:28:14Z; **RESULT PASS**. Evidence check after: PASS, every row green |

Proofs (1) and (3) were not run again after the fix: promtool test 10 is exactly proof (3)'s case and
fails on the old rule, and the next br4 restart or `maxroutes` run checks it live.

**Section 8 criterion 7 is met:** every alert has a rule and a promtool test (run in CI and by
`check_rules.sh`); `BgpMaxRoutesLimit`, `BgpUpBfdDown` and `BootDriftManagement0` fired live, each left
its FIRING and RESOLVED files, and resolved as designed; `EvidenceStale` too. Still open: 8 (plan
pushes, j), 9 (per-secret hashes, i), 10 (close, k).

### Findings

1. **`COPY --chmod=644` into a folder that doesn't exist makes the folder 644 too**, and the reader's root,
   with every capability dropped, can't enter it ("can't open file ... Permission denied"). The hardening
   held; the image was wrong. The script now goes into `/usr/local/bin` (755 in the base), and a test
   keeps every COPY in a folder the base already has.
2. **amtool warns about its label parser** for an annotation with a space, then parses it with the classic
   parser; the alert arrived as sent. Only the manual test alert uses amtool.
3. **`containerlab redeploy` replaces the `netops-mgmt` network.** After the host rebooted, Vault, Nautobot,
   the services and observability would not start: "network ... not found", the old network's ID. Postgres
   and Redis, not on that network, started. `docker compose up -d --force-recreate` attaches them by name
   again; nothing is lost (volumes). The old runbook said `docker compose up -d`: it had only ever followed
   a rebuild, never a reboot with the containers still there.
4. **The power-loss order was circular.** Router verification now checks the hosts behind the router
   (docs/02 5.16, h6), and the hosts can't be green until Kea runs, which waits for `orchestrator hosts`,
   which the runbook put after the pushes. br1-rtr-01's first push (`R20261209T105533Z-br1-rtr-01-7c18`)
   rolled back: every router check green, br1-host-01 red on all eight VLANs. The router never changed.
   New order: DC servers, their namespace containers, branch hosts, RADIUS and the supplicants, then the
   pushes (runbook section 4).
5. **Timers that fire during an outage write a red report and do not run again by themselves.** The
   lab-state backup (01:43; Vault and Nautobot down), the renewal (05:47; red only because Kea was not
   running, nothing was due) and the collector's hourly backups and compliance reads, which kept
   dc-core-01's pre-push rows until the next hour and set `EvidenceStale` pending. Each was rerun by hand
   (runbook section 4, step 12) and went green.
6. **The TACACS+ and NTP key lines show in diffs before and after a push.** Intent writes both keys in
   clear (type 0) and EOS stores them as type 7, re-encrypted each time, so the text differs; after the
   pushes some routers showed both lines, some one. Not drift: compliance was 9 of 9 on every router.
7. **Seen once, not reproduced:** the first `check_kea.sh` after the branch hosts took their leases
   found a DDNS update signed with the standby's key (`data-ddns-dc-srv-02`) in the lease test's window,
   though both servers were in hot-standby. The next run passed every check, failover included. Most
   likely an update the standby's D2 had queued while the pair came up; watch for it after the next restart.
8. **`BgpMaxRoutesLimit` matched by router, not by session.** It fired on a limit message from the last
   24 h while *any* BGP row of that router was red. In proof (3), 12 minutes after proof (1), br4's restart
   turned dc-core-02's session to br4 red, and the alert fired for dc-core-02's iBGP limit, which had been
   cleared long before. It never reached a file only because it cleared within the 30 s group wait; a
   longer outage would have paged "max routes" until the 24 h window passed. Fixed (Tony, session 29):
   the reader counts the two limit messages per peer (the address the message names), the exporter
   serves `netops_syslog_peer_messages{...,peer}`, and the alert joins on device and peer, the BGP row's
   `item`, as `BgpUpBfdDown` does; the alert names the peer. promtool test 10 is this exact case (a limit
   on 10.0.0.1, the session to 10.4.1.3 down: no alert; 10.0.0.1 down: alert); the old per-router join
   fails it.

### Runbook

- **Units:** `sudo cp ops/systemd/netops-collector-alerts.service /etc/systemd/system/`,
  `sudo systemctl daemon-reload`, `sudo systemctl enable --now netops-collector-alerts.service`, then
  `systemctl is-active netops-collector-alerts`.
- **After a change to `alertmanager.yml`:** `docker compose up -d --force-recreate alertmanager` in
  `observability/` (a single-file mount, like `prometheus.yml`).
- **After a change to the alert rules:** `sh observability/tests/check_rules.sh --reload` (it lists the
  active alerts at the end).
- **The reader (once):** `sudo install -d -o root -g root -m 755 ~/.local/state/netops-lab/syslog` (root-owned,
  so the reader's root, with no capability, can write it), then
  `docker compose up -d --build syslog-reader` in `services/`. It starts with the other services.
- **Health:** `uv run python observability/tests/check_alerts.py` (nothing firing);
  `docker compose ps syslog-reader` in `services/` (healthy); the evidence's `tool syslog` row green.
- **What each alert means and what to do:** docs/runbook.md section 9.

## 18. Step i: per-secret hashes in run records (done 2026-12-09)

**What it is.** EOS stores the TACACS+ and NTP keys as type 7 and re-encodes them with a new salt at
every write, so every push diff shows them as a -/+ pair even when nothing changed (docs/02 §4.11;
finding 6 of section 17). The diff is redacted, so the pair looks the same whether the secret changed or
not. Step i records the SHA-256 of every secret a run sends, never the value, and judges each key line
of a diff against the newest confirmed push of the same router. A diff that holds nothing but keys
re-encoded with the same secret, on a router that still holds exactly what that push left, now ends
`no change` with nothing committed, instead of a 120 s commit-confirm cycle that changes nothing.

| Part | What |
|---|---|
| `executor/secrethash.py` | `values()` lines up Golden Config's intended config (secret references) with the postprocessed config (values) line by line and returns each value under `<Secrets Group>/<field>`, in memory only; `hashes()` turns them into SHA-256; `classify()` judges each key line of a redacted diff; `only_reencoded()`; `last_confirmed()` reads the newest confirmed push of a router from the local `netops-lab-backups` clone (read only) |
| `orchestrator/workflow.py` step 4 | after the load: hashes into the record (`secrets`), a verdict per key line (`secret_lines`), the run compared with (`secrets_compared_with`); the labels shown under the diff before approval; the `no change` case (I5) |
| `orchestrator/rekey.py` step 4 | each router's hashes into the rekey record (`secrets: {router: {...}}`) |
| `python -m executor diff` | each key pair labelled in the output and the evidence file (verdicts only: the file goes to Downloads, so no hash) |
| `executor/inventory.py` | `intended_config()` (the orchestrator's `intent.intended_config` now calls it) |
| tests | `tests/executor/test_secrethash.py` (br1's real golden file as the intended config), workflow cases in `tests/orchestrator/test_orchestrator.py`, rekey and `executor diff` cases. 814 offline tests |

Verdicts: **re-encoded, same secret** (a -/+ pair, hash equal to that push's); **secret changed** (hash
differs: a rotation, pushed as before); **no earlier hash** (no confirmed push with hashes yet, or no
hashes this run); **added** / **removed** (a key line with no partner). BGP passwords and the local
account's SHA-512 hash are not re-encoded by EOS, so in a diff they are real changes; the K4 guard on
BGP keys is unchanged.

### Decisions (Tony, session 30; all as recommended)

| # | Decision |
|---|---|
| I1 | Hashes computed in the orchestrator at step 4 from the intended and postprocessed configs it already fetches; values in memory only. If the two don't line up, the step is grey ("not available") and the push goes on as before |
| I2 | Plain SHA-256. The run record already holds the routers' reversible type 7 keys in its snapshots, and every lab secret is long and machine-made, so a keyed hash would protect nothing more. Revisit (HMAC with a key in Vault) if records ever leave the private repo or a secret becomes human-chosen |
| I3 | `secrets: {"lab-tacacs/key": "<sha256>", ...}` (section 6) plus `secret_lines`, one entry per key line with its group/field and verdict |
| I4 | Each key line judged against the newest **confirmed push** of that router (rehearsals, renewals, rollbacks and `no change` runs are not a baseline) |
| I5 | Only re-encoded keys with the same secret **and** the running config's SHA-256 equal to that push's `snapshot_after`: `no change`, reason "re-encoded, same secret", session aborted. Same secrets on a router that changed since (a boot, an abort drift, a rekey): the push goes ahead with the lines labelled |
| I6 | `push` (and rehearsals) and `rekey` record hashes; `renew` pushes no config |
| I7 | `executor diff` labels key lines too, verdicts only |
| I8 | Offline tests; the live proof on br1 (below), each router step asked separately |

### The proof (section 8 criterion 9), br1, 2026-12-09

| Step | Result |
|---|---|
| 1 `executor diff br1-rtr-01` (`session30-step-i-diff1.txt`) | the intended and postprocessed configs line up on the real router; both key pairs labelled **no earlier hash** |
| 2 push (`R20261209T195519Z-br1-rtr-01-e017`, `session30-step-i-push1.txt`) | diff +2 -2, only the TACACS+ and NTP key pairs, labelled **no earlier hash**; approved, committed, verified, **confirmed**; backup green ("no change to commit": the backups hold references), compliance 9 of 9; the record holds `secrets` for lab-bgp-as65001/password, lab-local-account/secret, lab-ntp/key and lab-tacacs/key (hashes only, read back in `session30-step-i-record.txt`) and pushed over the write key |
| 3 `executor diff br1-rtr-01` (`session30-step-i-diff2.txt`) | `tacacs-server key <secret> [lab-tacacs/key]: re-encoded, same secret as in R20261209T195519Z-br1-rtr-01-e017`; "only type 7 keys re-encoded with the same secret: nothing to push" |
| 4 push again (`R20261209T200315Z-br1-rtr-01-6b12`, `session30-step-i-push2.txt`) | both key pairs **re-encoded, same secret as in** step 2's run; **`no change`**: "re-encoded, same secret: only the type 7 key lines differ, and the router still holds R20261209T195519Z-br1-rtr-01-e017"; no approval asked, nothing committed, record pushed |

**Section 8 criterion 9 is met:** run records carry per-secret hashes, and a re-push of an unchanged
router reports "re-encoded, same secret" (and now commits nothing). Still open: 8 (plan pushes, j),
10 (close, k).

### Findings

1. **EOS does not re-encode every type 7 key on every load.** Step 3's dry run showed only the TACACS+
   pair; steps 1, 2 and 4 showed both (br4 once showed only the NTP line, section 12). Each key line is
   judged on its own, so either case reads right.
2. **The running config's SHA-256 is stable between pushes** (`snapshot_after` of step 2 equal to step
   4's snapshot before, a few minutes apart, with the timers' reads in between), so I5's check holds
   as designed.
3. **gitleaks' pre-commit hook refused the first commit**: four made-up secrets in the new tests were
   long, mixed-case strings next to `".../key"`, which is what a key looks like. Test secrets are now one
   character repeated (`"t" * 30`); gitleaks finds nothing.
4. **The Golden Config backup is unaffected by a re-encoded key** ("no change to commit"): the Config
   Replace rules turn every key into its reference (docs/06), so the backup repo never saw this noise.

### Runbook

- A push or `executor diff` now prints `Key line: ... [<group>/<field>]: <verdict>` under the diff.
  "re-encoded, same secret" is the noise of section 17 finding 6, now named; "secret changed" is a real
  key change (a rotation) and is pushed.
- A push that ends `no change: re-encoded, same secret` changed nothing on the router: nothing to do.
- The first push of a router after this step carries "no earlier hash" once; from then on its key lines
  are judged.

## 19. Step j: single-feature pushes from approved plans (done 2026-12-09)

**What it is.** A change to one feature of one router, made from a Golden Config config plan that a
person generated and approved in Nautobot, pushed by the orchestrator and the executor with the same
safety as a full push. Golden Config's own deploy stays off: a plan is an input, never deployed by
Nautobot. The router's first push is always a full replace (docs/02 §4.14).

| Part | What |
|---|---|
| `orchestrator/plans.py` | the plan read from Nautobot (text, type, features, status, who approved it from the change log), the J3 refusals, the plan's status, Change Control ID and notes |
| `orchestrator/planpush.py` | `run_plan`: the ten steps of a push with the plan as the change (its docstring lists them); `python -m orchestrator push <router> --plan <id> [--feature <name>]` |
| `executor/features.py` | a config cut into the compliance features (netutils `section_config` and `compliance/arista_eos.yml`, as Golden Config cuts it); `scope()` and `reaches()` |
| `executor/candidate.py` plan mode | the plan's text **merged** (NAPALM `load_merge_candidate`, the same named session, no `rollback clean-config`); the read-back becomes two checks, **scope** and **result** |
| `orchestrator/verify.py` plan mode | the config check: the plan's feature equals intent and nothing else changed since the snapshot (the other checks as a full push) |
| `nautobot/nautobot_config.py`, `golden_config.py --plans` | `enable_plan` on (the Config Plans menu), `enable_deploy` still off; the "Generate Config Plans" job enabled, both deploy jobs kept disabled; the five plan statuses checked. `check_apps.sh` now expects plans on |
| exporter | `config_version` counts plan runs (mode `plan`) |
| tests | `test_features.py` (the real golden files), `test_plans.py`, `test_planpush.py` (every outcome and the plan's status after it), plan mode in `test_candidate.py` and `test_verify.py`, the exporter. 861 offline tests |

**Found before the build (Golden Config 3.1.0, hier-config 3.7.1 and NAPALM 5.2.0 read from their
packages):** a plan's text is the stored compliance result for its features (`remediation`, `intended`
or `missing`); through the API a plan's text, router, type and features are read-only, its status and
Change Control ID are not, and plans can't be created; new plans start Not Approved. hier-config on
br4's real config turns the boot drift into `interface Management0` / `no lldp transmit` / `no lldp
receive`, an extra line into `no <line>`, and a wrong description into `no description WRONG` then the
right one: a remediation plan removes lines, which a merge of intended text can't. `enable_plan` only
shows the Config Plans menu; the jobs are registered either way. Step 8's verify required the whole
running config to equal intent, which a single-feature push can't promise on a router with drift
elsewhere: hence its plan mode.

### Decisions (Tony, session 30; all as recommended)

| # | Decision |
|---|---|
| J1 | Remediation plans, and manual plans with one feature named by `--feature`; exactly one feature; intended and missing plans refused (they can't remove lines) |
| J2 | A person generates and approves the plan in Nautobot; the orchestrator only reads it, never sets Approved, and records who approved it and when from Nautobot's change log. (Recommended: refuse a plan approved by the orchestrator's own token user. Not built as stated: that token is the superuser `admin`, the same account a person may use in the UI, and the change log records UI and API changes alike, so the check would refuse a person's own approval. The orchestrator's scoped token, an open item, would make it enforceable) |
| J3 | Refused before the router is touched: another router, not Approved, no approval in the change log, the wrong plan type or feature count, a feature not in the rules, a key or password in the plan, an empty plan, no compliance result, the feature already compliant, a plan older than the feature's latest compliance run (stale) |
| J4 | The plan's text merged as it stands. **Amends docs/02 §4.14**, which planned to cut the full postprocessed config to the feature: that works only for intended plans, which can't remove lines |
| J5 | Two checks on the loaded session: scope (every other feature, and every line in no feature, the same as the running config, secrets masked) and result (the feature equals intent). Either red: the session aborted, nothing committed, the run refused |
| J6 | After J5: the session diff shown with the Nautobot approver; the run ID typed |
| J7 | Same timed commit (120 s), verify and rollback; the config check in plan mode |
| J8 | In Progress with Change Control ID = run ID at the commit; Completed after a confirm; Failed after a rollback or failure, or a refusal that makes the plan unusable (stale, already compliant, a secret, J5), with a Nautobot note saying why; a cancel or a refusal about the run (another router, not approved) leaves it as it was. Run record mode `plan`. Post-push backup and compliance as a full push |
| J9 | `orchestrator push <router> --plan <id> [--feature <name>]`; the full push unchanged |
| J10 | The live proof below, each router step asked separately; never dc-core-01 |

### The proof (section 8 criterion 8), br4, 2026-12-09

| Step | Result |
|---|---|
| Plans on (`session30-step-j-nautobot.txt`) | Nautobot image rebuilt under the same tag `netops-nautobot:3.2.10-lab2` (`nautobot_config.py` is copied into the image), recreated, healthy; `check_apps.sh` all passed ("deploy off, plans on"); `golden_config.py --plans`: Generate Config Plans enabled, both deploy jobs disabled, the five statuses there |
| br4 restarted 21:06:19Z (`session30-step-j-restart.txt`) | `executor diff`: Management0's two lines and the NTP key line; backup green; compliance 8 of 9, only `interfaces` red. `BootDriftManagement0@br4-rtr-01` fired 21:09:44Z; `BgpMaxRoutesLimit` did **not** fire (finding 8's fix, live) |
| Remediation plan `dac0a000` (made 21:13:39Z, Approved by admin 21:15:04Z) | config set `interface Management0` / `no lldp transmit` / `no lldp receive` |
| First push `R20261209T211705Z-br4-rtr-01-d49e` | **refused at J3** ("exactly one feature, this one has 0"): the plan's features were not read (finding 1); router and plan untouched. Fixed in `ea11eec` |
| **Plan push `R20261209T212201Z-br4-rtr-01-77d1`** (`session30-step-j-push.txt`) | session diff `interface Management0` +2 lines only; scope and result green; the approver shown; run ID typed; committed, verified in plan mode, confirmed; **plan Completed** with Change Control ID = the run ID and a note; backup green (`c343445`), **compliance 9 of 9** |
| br4 restarted again 21:30:41Z (`session30-step-j-restart2.txt`) | the same drift; backup 21:33:17Z, compliance `interfaces` red |
| Manual plan `8846d6e4` (made 21:35:30Z, Approved), `--feature interfaces` | Management0's two lines plus `ntp server vrf MGMT 10.255.100.99 iburst source Management0 key 2` |
| **Scope refusal `R20261209T213642Z-br4-rtr-01-7e66`** (`session30-step-j-scope.txt`) | past every J3 check; on the loaded session **refused: "feature ntp changed: the plan reaches outside its feature"**; session aborted, no run ID asked, nothing committed; **plan Failed** with the reason as a note. `executor diff` straight after: only Management0 (the restart's drift), no `ntp` change |
| Restore `R20261209T213728Z-br4-rtr-01-f4bc` | a full push: Management0 and the NTP key line (`no earlier hash`: br4's first hashes recorded); confirmed; backup green, compliance 9 of 9 |

**Section 8 criterion 8 is met:** a remediation plan for one feature, approved in Nautobot, was pushed
with commit confirm and the feature turned green; a plan whose session diff touched another feature was
refused. Still open: 10 (close, k).

### Findings

1. **Nautobot 3.2 leaves many-to-many fields out of an API answer unless asked** (`exclude_m2m=false`,
   main handover §5): the first plan push read the plan's features as none and refused it. The plan read
   asks for them now, an answer without the field is an error, and the test fake answers as Nautobot does
   (the tests had passed because the fake always returned the features).
2. **`nautobot_config.py` is copied into the Nautobot image**: turning plans on is an image rebuild plus a
   recreate (about 4 minutes of Nautobot down), not a restart.
3. **The order of a plan proof matters**: J3 refuses a plan made before the feature's latest compliance
   run (stale) and a plan for a compliant feature, so the drift, the backup and the compliance run come
   first and the plan last. A manual plan made before the second restart was stale for that reason.
4. **A merge leaves the key lines alone**: the plan push's diff held only Management0, with no type 7
   re-encoding (that noise belongs to a full replace, section 18).
5. **Golden Config's plan list hides Completed plans by default** (`alter_queryset`); filter by status to see them.
6. **The Nautobot rebuild turned all 581 DDI rows grey** for one timer run (21:02, Nautobot down), so
   `EvidenceStale@lab` fired at 21:12:59Z and cleared with the next run: unknown, never green, as designed.
7. A br4 restart no longer fires `BgpMaxRoutesLimit` on dc-core-02 (section 17 finding 8, now proven live).

### Runbook

- **A single-feature change:** back up and run compliance for the router (`golden_config.py --backup <router>`,
  `--compliance <router>`); in Nautobot, Golden Config -> Config Plans -> add: the router, plan type
  Remediation, the one feature; open the plan, read it, set its status to Approved; then
  `uv run python -m orchestrator push <router> --plan <plan id>` and type the run ID.
- **Refused as stale:** compliance ran after the plan was made; generate the plan again.
- A plan marked Failed by a refusal has a note saying why; it is never pushed again: generate a new one.
- Golden Config's deploy jobs stay disabled (`golden_config.py --plans` checks it).

## 20. Phase 7 done (2026-12-09): each criterion and its evidence

| # | Criterion (section 8) | Met by | Evidence |
|---|---|---|---|
| 1 | gnmic streams from all six over verified TLS; stopped gnmic or an unreachable router turns grey, never green | steps d, f | §13 (`telemetry-check-20261207T232216Z`, 46 of 46; the gnmic grey proof `-232308Z`); §15 (`evidence-check-20261208T152823Z-pause4`: a paused br4 grey, none green) |
| 2 | `svc-telemetry` can't Set or configure; accounting at both TACACS+ servers | steps b, c | §11 (`check_tacacs.py` 34 of 34 per server); §12 (`gnmi_role_check.py` 48 of 48: Set refused, every call accounted) |
| 3 | Intent against observed all green; `link` and `bfd` turn exactly the expected rows red, then green | step f | §15 (`-143430Z-brlink4`: the 8 expected rows; `-150201Z-bfd4`: the 2 BFD ends; green after) |
| 4 | Compliance 6 × 9 green; br4 boot drift red only in `interfaces`, a push green | step g | §16 (`compliance-check-…163828Z`, `evidence-check-20261208T180904Z-restart4` PASS); again in §19 |
| 5 | One evidence dashboard: DDI, backups, compliance, telemetry, each with source, read time and state; a stopped tool grey | steps e, f, g | §14 (`--grey`, `--stale` proofs), §15 (the Evidence dashboard), §16 (compliance rows and their 2 h limit) |
| 6 | `config_version` per router = its newest confirmed run; runs as annotations | steps e, f | §14 (`netops_config_version_info`), §15 (run annotations on the router dashboard); plan pushes count too (§19) |
| 7 | Every alert has a promtool test in CI; `BgpMaxRoutesLimit`, `BgpUpBfdDown`, `BootDriftManagement0` proven live with their files | step h | §17 (14 alerts, 10 test groups in CI; the four live proofs with their FIRING and RESOLVED files) |
| 8 | An approved single-feature plan pushed with commit confirm turns its feature green; a plan reaching another feature is refused | step j | §19 (`R20261209T212201Z-br4-rtr-01-77d1` Completed, compliance 9 of 9; `R20261209T213642Z-br4-rtr-01-7e66` refused, "feature ntp changed") |
| 9 | Per-secret hashes in run records; an unchanged re-push reports "re-encoded, same secret" | step i | §18 (`R20261209T195519Z-br1-rtr-01-e017` with hashes; `R20261209T200315Z-br1-rtr-01-6b12` `no change`) |
| 10 | Docs, README, ACKNOWLEDGMENTS, the diagram and `status.json` in one push | step k | this commit: docs/07 status and this section, docs/02 §2, README (where v1 stands, how a change is made, the checks, status, run it), ACKNOWLEDGMENTS (hier_config, netutils, Alertmanager), `status.json` phase 7 done and phase 8 active. The diagram is unchanged and current (its CI check): steps h to j added no node or service on the management network |

CI: every Phase 7 commit green on the Actions page except four step h runs (#131, #133, #134, #136) that
failed on a test race, not on the code; fixed in `4d26804` (session 30), green since.

**Open after Phase 7** (none blocks Phase 8):
- **A row that only an error run makes lingers grey for an hour.** The DDI run of 21:02Z on 2026-12-09
  (Nautobot down for its rebuild) wrote three `… : intent` rows; the runs after it were green and don't
  have those rows, but the rules keep a row seen in the last hour (F2), so the three stayed grey and
  `EvidenceStale@lab` stayed firing until they aged out. Correct (unknown is never green), but noisy;
  a fix belongs in the rules (drop a tool's rows that its newest result doesn't hold).
- The orchestrator still uses the superuser Nautobot token (a scoped token, J2's approver check).
- The collector exporter on the diagram (it is a process on the lab host, not a management-network service).
- Grafana's password-change procedure is untested (§13); `executor diff` cuts the first letter of some
  section names (`nterface`, `anagement`; cosmetic).
- Screenshots for devnetauto.com/lab (the Evidence dashboard, an alert file) and the website redesign.

## Sources

- NAF Framework: https://reference.networkautomation.forum/Framework/Framework/
- Sif Baksh, *Observability Is Not Monitoring*: https://sifbaksh.com/blog/observability-is-not-monitoring-turning-network-state-into-evidence/
- D. Flores, C. Adell, J. VanDeraa, *Modern Network Observability* (Packt, 2024), and
  https://github.com/network-observability/network-observability-lab
- C. Adell Querol, *Designing Network Automation at Scale*: https://designingnetworkautomation.com/
- Arista, gNMI/OpenConfig AAA authorization and accounting: https://aristanetworks.github.io/openmgmt/configuration/openconfig
- Arista Security Advisory 0099 (CVE-2024-27890, CVE-2024-27892): https://arista.com/jp/support/advisories-notices/security-advisory/19862-security-advisory-0099
- Arista Security Advisories 0163 and 0170 (2026-09-09): https://www.arista.com/en/support/advisories-notices/security-advisory/24726-security-advisory-0170
- gnmic changelog: https://gnmic.openconfig.net/changelog/
- Prometheus release cycle and LTS: https://prometheus.io/docs/introduction/release-cycle/
- Grafana release support: https://grafana.com/docs/grafana/latest/upgrade-guide/when-to-upgrade/
- gnmic Prometheus output, event processors, file target loader: https://gnmic.openconfig.net/user_guide/outputs/prometheus_output/
- IF-MIB (RFC 2863) ifAdminStatus/ifOperStatus; BGP4-MIB (RFC 4273) bgpPeerState: the numbering of states
- Golden Config compliance and config plans: https://docs.nautobot.com/projects/golden-config/en/latest/
