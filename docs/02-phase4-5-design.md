# Phase 4 and Phase 5 Design: Config Generation, Deploy, and DDI

**Status:** Approved 2026-12-03. Amended 2026-12-06: Kea DHCP (§5.11) and who names a DHCP client (§5.1); Kea DDNS (§5.12); SA-001 amended for the Kea servers' certificates (§4.13, §5.11). Amended 2026-12-05: certificate renewal (§4.13, proof in §4.11); scheduled renewal under standing approval SA-001 (§4.13); router restarts and the boot drift on Management0 (§4.11); topology changes (§4.15); Phase 5 access control and layer-2 protections from the cEOS proof (§5.8, done criteria §5.7). Phase 4 done 2026-12-05 (§4.12). Amended 2026-12-04: bootstrap (§4.8), rollback owner, timeouts and the provisional first-push timer (§4.7), orchestrator token scope (§4.2), the account follows the live AAA (§4.8), BGP checks during the waves (§4.7), approval, verification and run records as built (§4.7, §4.10), rehearsals (§4.11), certificate install (§4.13), per-feature compliance and config plans (§4.14), STIG audit and syslog (`docs/04`, `docs/05`).
**Scope:** Phase 4 (config generation + deploy) and Phase 5 (DHCP + DNS + IPAM)
**How to read this:** every decision names the NAF building block it belongs to and the framework clause it meets, written as `[NAF Block: MUST/SHOULD/MAY …]`. Where the NAF framework is silent (DNS, DHCP, credentials, testing), the decision cites the standard that covers it instead.

---

## 1. Sources

| Ref | Source |
|---|---|
| SIF | S. Baksh, sifbaksh.com: *Observability Is Not Monitoring: Turning Network State into Evidence* (2026-11-22); *Collector vs Executor: Reading the Network Is Not the Same as Changing It* (2026-09-18); *"Source of Truth" Is Confusing Network Automation Teams* (2026-05-22) |
| BYERS | K. Byers: Netmiko (creator), NAPALM (co-author), Nornir (co-founder); pynet.twb-tech.com, incl. *Netmiko and what constitutes done* |
| NAF | Network Automation Forum, *NAF Framework (Network Automation Architecture)*, https://reference.networkautomation.forum/Framework/Framework/ (CC0-1.0) |
| ADELL | C. Adell Querol, *Designing Network Automation at Scale* (2026), https://designingnetworkautomation.com/ — ch. 4 Intent, 5 Source of Truth, 6 Execution, 13 Security, 16 Closed Loop |
| MNO | D. Flores et al., *Modern Network Observability* (Packt, 2024) — ch. 6, 7, 10, 12 |
| NIST-DNS | NIST SP 800-81r3, *Secure DNS Deployment Guide* (March 2026), https://doi.org/10.6028/NIST.SP.800-81r3 |
| NSA | NSA, *Network Infrastructure Security Guidance* (PP-22-0266) |
| STIG | DISA Network Device Management STIG, CISC-ND-000490 (one local account of last resort); DISA Arista MLS EOS 4.X NDM, Router and L2S STIGs, audited line by line in [`docs/04-stig-audit.md`](04-stig-audit.md) |
| GC | Nautobot Golden Config docs, https://docs.nautobot.com/projects/golden-config/ (intended configuration, feature compliance, config plans); Network to Code, *A Journey in Golden Config* (blog) |
| NB | Nautobot core docs: Secrets, Config Contexts, Config Context Schemas |
| KEA | ISC Kea Administrator Reference Manual: DDNS (D2), High Availability hook |
| RFC | RFC 2136 (dynamic update), RFC 2182 (secondary servers), RFC 4703 (DHCID conflict resolution), RFC 8945 (TSIG), RFC 7454 (BGP operations and security) |
| NAPALM | NAPALM support matrix (EOS: commit confirm, config replace, compare config) |
| CLAB | containerlab cEOS kind documentation |
| SYSLOG | The syslog sources (RFC 5424, 5425, 9662; NIST SP 800-92, 800-52r2; PCI DSS 10.5.1; rsyslog) are listed in [`docs/05-syslog-design.md`](05-syslog-design.md) |
| BGP | The BGP sources (RFC 7454, RFC 8212, DISA Arista EOS Router STIG, NSA BGP guide, ipSpace, Narbik Kocharians, NTC BGP Models) are listed in `docs/03-bgp-design.md` §10 |

---

## 2. Phase plan (renumbered)

| # | Phase | Status |
|---|---|---|
| 0–3 | Repo, topology, Nautobot, TACACS+/NTP | Done |
| 4 | Config generation + deploy (this document, §4) | Done 2026-12-05 |
| 5 | **DDI: DHCP + DNS + IPAM** (this document, §5), with RADIUS, 802.1X and DHCP snooping (§5.8) | Done 2026-12-06 (§5.7) |
| 6 | Backups (`docs/06-backups-design.md`) | Done 2026-12-07 (docs/06 §7) |
| 7 | Monitoring and evidence (`docs/07-observability-design.md`) | Done 2026-12-09 (docs/07 §20) |
| 8 | README + demo | Active |

`status.json` and the landing page move to eight phases in the first Phase 4 commit.

---

## 3. The lab mapped to the NAF building blocks

NAF defines six building blocks. The network itself is outside them.

| NAF block | In this lab | Key NAF clauses |
|---|---|---|
| **Intent** | Nautobot (devices, IPAM, VLANs, BGP through the BGP Models app, config context, DNS records, secret *references*) | MUST represent any network aspect in structured form, incl. IP addressing, routing, secrets, policies; MUST support CRUD; MUST expose a documented API |
| **Executor** | Nornir executor tasks (config push, Kea/BIND changes) | MUST use network write interfaces; input SHOULD come from intended state; SHOULD offer dry-run; SHOULD be transactional and idempotent |
| **Collector** | gnmic, Nornir read tasks (`svc-collector`), Golden Config backups, Kea lease reads, DNS checks | MUST read live data through read interfaces; SHOULD normalize data |
| **Observability** | Prometheus, Golden Config compliance, check-tool results | MUST persist history with programmatic access; SHOULD have a query language; SHOULD raise events when actual ≠ intended; MAY enrich with intent |
| **Orchestration** | Orchestrator package (§4.7) | MUST coordinate across blocks and MUST NOT touch the network; SHOULD be event-driven, support rollback, dry-run, scheduling, logging/traceability |
| **Presentation** | Nautobot UI, Grafana, devnetauto.com/lab | MUST provide robust authentication and authorization |
| *(cross-cutting)* | Git + GitHub Actions | All components SHOULD use version control and CI/CD |

Supporting services (Vault, TACACS+, NTP, syslog, DNS, DHCP, RADIUS) are infrastructure the blocks depend on, not NAF blocks.

The read path and the write path stay separate: Collector tasks use read-only credentials and never change the network; only the Executor writes (SIF, *Collector vs Executor*). Intent is what the network should be, operational state is what it is, and drift is the gap between them (SIF, *Source of Truth*).

---

## 4. Phase 4: config generation and deploy

### 4.1 Intent additions

**Custom Nautobot image.** Nautobot 3.2.10 plus these apps, pinned exactly:

| App | Version | Released | Needs |
|---|---|---|---|
| nautobot-golden-config | 3.1.0 | 2026-11-13 | Nautobot ≥ 3.1.0, nautobot-plugin-nornir ≥ 3.4.0 |
| nautobot-plugin-nornir | 3.4.0 | 2026-11-10 | nornir-nautobot 5.x (NAPALM 5.x) |
| nornir-nautobot | 5.0.1 | 2026-11-11 | — |
| nautobot-secrets-providers (`hashicorp` extra) | 4.1.0 | 2026-10-14 | Nautobot ≥ 3.1.0 |
| nautobot-dns-models | 3.0.0 | 2026-11-10 | Nautobot ≥ 3.1.0 (used in Phase 5; installed now so the image is built once) |

The Nautobot BGP Models app joined the image when BGP intent moved into it (decision D1 in `docs/03-bgp-design.md`): nautobot-bgp-models 3.1.1, pinned against Nautobot 3.2.10 (image `netops-nautobot:3.2.10-lab2`).

Golden Config settings: intended, backup and compliance **on**; `enable_deploy` **off** (Nautobot never changes the network); `enable_plan` off until Phase 7 step j turned it on for plans a person approves (docs/07 §19); `enable_postprocessing` **on** (§4.2). Jinja environment as the GC docs recommend: `StrictUndefined`, `trim_blocks: true`, `lstrip_blocks: false`.

**Config context for service data and secret references.** Server IPs, domain name, and the *names* of secrets (never values) live in config context, loaded from the lab repo. `[NAF Intent: MUST represent … secrets, policies]` NB describes config context as data attached to groups of devices for automated configuration, with syslog servers as its own example.

Example shape (illustrative, final keys set during build):

```yaml
# config_contexts/global.yml
ntp:
  servers: [10.255.100.31, 10.255.100.32]
  key_id: 1
  key_secret_group: ntp-key          # reference only
tacacs:
  servers: [10.255.100.21, 10.255.100.22]
  key_secret_group: tacacs-key       # reference only
dns:
  domain: netops.internal
  servers_mgmt: [10.255.100.61, 10.255.100.62]
```

**Schemas.** Every config context has a JSON Schema (draft 7). Nautobot enforces it on UI/API edits, but **saves Git-sourced contexts without checking them**, so CI enforces it for the repo (`tests/validate_config_contexts.py`, same Draft 7 call with format checking). `[NAF Intent: SHOULD support custom validation]` ADELL ch. 4: reject bad intent by default, using typed schemas rather than hand-rolled regexes.

### 4.2 Secrets: HashiCorp Vault

Nautobot stores only *references* to secrets, never the values (NB, Secrets). The values live in Vault. `[NAF Intent: MUST represent secrets]` ADELL ch. 4/13: secrets are references; the source of truth never stores values; generate or resolve credentials at run time.

| Item | Design |
|---|---|
| Service | HashiCorp Vault, container on `netops-mgmt` at `10.255.100.51`, version pinned by tag + digest at build |
| Engine | KV v2 |
| Audit | Audit device on: every secret read is logged (ADELL ch. 13: a secrets store logs reads, a database doesn't) |
| AppRoles | `nautobot` (render-time secrets), `executor` (`svc-executor` + bootstrap credential), `collector` (`svc-collector` only). Each reads only its own paths (ADELL ch. 6: read-only credentials for gathering, write credentials scoped to the change) |
| Unseal | Manual after every NUC restart; 3 key shares, 2 needed. Unseal keys kept offline (STIG "sealed envelope" principle). Root token revoked after bootstrap; regenerated only with the admin login + 2 unseal keys (Vault 2.0+ requires a token for `sys/generate-root`) |
| PKI (option A) | Intermediate CA in Vault `pki_int` (key generated inside Vault), signed by the **offline** lab root. Role `router-mgmt`: sign only, `*.mgmt.netops.internal` + IP SANs, server **and client** auth (client auth added 2026-12-04 for mutual TLS to the syslog receivers), 30 days. Only the executor may sign with it. Role `syslog-server`: the two receiver names only, server auth, 30 days, signable only by the `syslog` AppRole from `.71`/`.72` (`docs/05` §3). Router keys and CSRs are generated on the router (§4.13); eAPI and gNMI use SSL profile `LAB-MGMT`, syslog uses `LAB-SYSLOG` (both TLS 1.2/1.3) |
| Bring-up order | lab → Vault (unseal) → Nautobot → services. The syslog receivers request their certificates from Vault at every start, so Vault must be unsealed before `services` comes up |

**Secrets held in Vault:** TACACS+ key, NTP key, BGP MD5 keys (one per peer AS, `docs/03-bgp-design.md` §5), the local account (cleartext for login, SHA-512 hash for config), `svc-executor` and `svc-collector` passwords, Nautobot API tokens, the GitHub token for the intended/backup repos, and TSIG keys (Phase 5).

**Getting secrets into rendered config.** Templates emit a reference that Golden Config config postprocessing (`render_secrets`) resolves at request time through the Vault provider. `render_secrets` looks secrets up only by **Secrets Group** name, so every secret sits in a group: `lab-tacacs`, `lab-ntp`, `lab-local-account` (the SHA-512 hash only) and one `lab-bgp-as650NN` per peer AS. Whoever requests the postprocessed config needs read permission on Secrets Groups, Golden Config and the device; the orchestrator's Nautobot token is scoped to exactly that, plus **change on devices**, used only to move a router from Staged to Active after a verified push (§4.8). Nautobot permissions limit which objects a token may change, not which fields, so the permission's constraint limits it to the routers (platform `arista_eos`), the orchestrator code changes only `status`, and Nautobot's change log records every edit. The intended config stored in Git holds the reference, never the value (GC: intended configs shouldn't contain secrets because they're saved to the database and Git). The orchestrator fetches the postprocessed config from `GET /api/plugins/golden-config/config-postprocessing/{device_id}` immediately before the push.

`services/.env` (Phase 3) is migrated into Vault in Phase 4. `.env` keeps only what is needed to reach Vault.

### 4.3 Git repositories

| Repo | Holds | Visibility | Nautobot access |
|---|---|---|---|
| `netops-reference-lab` | Templates, config contexts, schemas, code, docs | Public | Read only |
| `netops-lab-intended` | Golden Config intended configs (secret references only) | Public | Write (Golden Config commits) |
| `netops-lab-backups` | Golden Config backups and run records (§4.10) | **Private**: EOS shows keys in reversible form | Write |

Golden Config accepts only http(s) remote URLs. Nautobot never writes to the lab repo, so its commits can't collide with work on `main`.

### 4.4 Nautobot networking change

The Celery worker runs Git syncs and every Golden Config job, so it joins `netops-mgmt` at **`10.255.100.11`**. That gives it GitHub access through Docker's NAT (the same path NTP uses to reach the pool) and device access for backups in Phase 6. Beat, PostgreSQL and Redis stay on the internal network. The host-LAN rule is unchanged: nothing routes into the 10.0.x data plane.

### 4.5 Config generation

- **Golden Config renders full intended configs.** ADELL ch. 6: generate full configuration where the platform can replace a section; merge-style config can't remove what intent no longer contains. `[NAF Intent: SHOULD derive vendor artifacts from a neutral representation]`
- **One template file per feature**, each block citing its source in `00-design-references.md`. Templates hold logic; values come from Nautobot data and config context (ADELL ch. 6: no constants copied into templates).
- **Template set:**

| Template (`templates/arista_eos/`) | Standard | Notes |
|---|---|---|
| `arista_eos.j2` (main) | — | Calls the feature macros in EOS's canonical section order (captured by `tests/ceos/canonical_order.sh`) |
| `base` | — | cEOS platform lines captured from a br1 baseline; hostname (its own macro, because EOS writes the logging block between the two) |
| `logging` | NSA §6, STIG | Local buffer, two syslog receivers over mutual TLS (RFC 5425) in VRF MGMT, RFC 5424 format, high-resolution timestamps (`docs/05`) |
| `mgmt` | A, STIG | VRF MGMT, Management0, default route, eAPI and gNMI in VRF MGMT with SSL profile `LAB-MGMT`, SSL profile `LAB-SYSLOG` (router certificate as client, lab root as trust anchor), NETCONF off, management ACL, control-plane ACL built from Arista's default (fragment drop first, logged deny last), password minimum 15, entropy source. **LLDP off on Management0** |
| `aaa` | E, F, STIG | 2× TACACS+, `group tacacs+ local`, command authorization (keeps `svc-collector` read-only), one local account (§4.8), lockout after 3 failed logins, every login logged, exec/system/command accounting to TACACS+ and syslog |
| `login` | F, STIG | SSH v2 only in VRF MGMT, banner, idle timeout ≤ 5 min, FIPS restrictions, ECDH key exchange and SHA-2 MACs only, at most 5 sessions |
| `ntp` | G | Both servers, SHA1 key 1 |
| `dns` | Phase 5 | DNS client: name servers (VRF MGMT), domain name. Renders nothing until Phase 5 |
| `interfaces` | B, STIG | VLANs in use only, native 999, parking 998, trunks carry only VLANs in use, unused ports disabled, routed links, SVIs. Ports cabled to a host or server get portfast edge, BPDU guard and root guard. `ip helper-address` (DHCP relay) joins in Phase 5 |
| `routing` | C, D | Per `docs/03-bgp-design.md`: eBGP/iBGP, next-hop-self, MD5 per peer AS, GTSM, maximum-routes from intent, prefix filters, RFC 8212 missing-policy, BFD, core-to-core /32 |
| `_secrets`, `_bgp` | — | Helpers: secret reference text; neighbors in EOS's sort order |

**STIG audit (2026-12-04).** The rendered config was checked line by line against the DISA Arista EOS NDM, Router and L2S STIGs; 13 gaps were fixed in these templates and deviations DV-5 to DV-8 recorded ([`docs/04-stig-audit.md`](04-stig-audit.md)).

No `snmp` template: SNMP is off by default on EOS (`no snmp-server` is not shown), so standard F needs no line. UTC is also the default and is not rendered.

- **BGP design review.** Done and approved 2026-12-03: [`docs/03-bgp-design.md`](03-bgp-design.md). It sets the AS plan, route policy, session protection, deviation register and verification tests the `routing` template is built from. It was reviewed against RFC 7454, Arista guidance and Narbik Kocharians' published BGP material. Design reasoning is cited, not copied.
- **Template rules (from the cEOS 4.34 syntax checks).** Render only non-default lines, in EOS's canonical order, so intended config equals `show running-config` and compliance shows only real drift. `ip routing` must be explicit (cEOS default is off); use `dns domain`.
- **Must-have lines.** Every rendered config must contain: VRF MGMT, Management0 address, MGMT default route, eAPI and gNMI in VRF MGMT, AAA with local fallback, and the local account. CI fails if any is missing (§4.6).

### 4.6 CI (GitHub Actions)

`[NAF cross-cutting: SHOULD use version control and CI/CD]`

| Check | What it proves |
|---|---|
| yamllint, template lint | Files are well-formed |
| Config context schema validation | Intent data matches its schema before Nautobot sees it |
| Render every device | Templates render with Golden Config's exact Jinja settings against committed fixture data (GraphQL output exported per device from Nautobot) |
| Golden-file diff | Output matches the approved `expected/<device>.cfg`. Any change shows as a reviewable diff |
| Must-have assertions | §4.5 lines present in every rendered config |
| Secret scan (gitleaks) | No secret reaches Git. Also runs as a pre-commit hook (ADELL ch. 13) |

**Limit:** GitHub runners can't run cEOS (the image isn't public), so CI proves rendering, not device behavior. Device behavior is proven by the orchestrator's verification steps (§4.7).

### 4.7 Orchestration and Executor, kept separate

NAF: the orchestrator coordinates and MUST NOT touch the network; only the executor writes. The orchestrator is its own Python package that calls executor tasks; it never opens a device session itself.

**Change workflow, one run:**

| Step | Block | What happens |
|---|---|---|
| 1 | Orchestration | Assign a run ID; confirm the device isn't locked by another run |
| 2 | Intent | Re-render intended config; confirm the intent hasn't changed since render (ADELL ch. 6) |
| 3 | Collector | Pre-checks: reachability, BGP state, AAA reachable; snapshot running config |
| 4 | Executor | Load the postprocessed config into an EOS config session; return the diff, nothing committed `[NAF Executor: SHOULD dry-run]` |
| 5 | Orchestration | Show the diff (secrets redacted); risky changes (management, AAA and accounts, access lists, routing policy) flagged at the top; a person approves by **typing the run ID** (decided 2026-12-04: Phase 4 full replaces have no Golden Config plan); then the intent hash is checked again |
| 6 | Executor | Commit with **commit confirm** (NAPALM supports it on EOS) `[NAF Executor: SHOULD be transactional]` |
| 7 | Orchestration | Wait for convergence (bounded timeout) before judging (ADELL ch. 6, ch. 16) |
| 8 | Collector | Verify three levels: config reads back as intended; operational state (BGP up, interfaces); service (TACACS+ login works, NTP synced, syslog test message at both receivers, hosts reach gateway). As built in `orchestrator/verify.py`: repeated until every blocking check is green or the window closes; BGP by the expected-down rule; hosts reach gateway is **not applicable until Phase 5** (hosts get addresses from DHCP) and does not block. Phase 4 has no Collector package yet: these reads run as executor read tasks with the account for the live AAA, because a Staged router accepts only the local account |
| 9 | Orchestration decides, Executor acts | All pass: the orchestrator tells the executor to confirm the commit. Any fail: the orchestrator decides to roll back, and the executor carries it out (let commit confirm expire, or restore the snapshot). The executor never decides on its own `[NAF Orchestration: SHOULD support rollback]` |
| 10 | Orchestration | Write the run record (§4.10) `[NAF Orchestration: SHOULD provide traceability]` |

**Timeouts and completion.** A returned command is not proof of a finished change. Each step has an explicit completion check and a timeout sized from measured run times, and the device state is verified afterwards. **No timeout value is set before good runs on br1 have been measured, with one exception:** a commit needs a confirm timer before anything can be measured, so br1's first full-replace push uses a **provisional commit-confirm timer of 5 minutes**, marked provisional in its run record. The first runs record their step durations in the run record, and the measured values replace the provisional timer before the next wave (BYERS, *what constitutes done*; ADELL ch. 6: timeouts at connection, task and job level).

**Measured and set (2026-12-04, before the br2–br4 wave).** br1's rehearsals and push measured: timed commit about 0.5 s, eAPI serving the lab certificate 2.0 s after the commit, commit to every check green about 11 s (authenticated NTP sync about 10 s once the host clock was right), confirm 0.2 s, rollback about 0.6 s. The commit-confirm timer is now **120 s** (`orchestrator/workflow.py`). Verification stops 2 × the confirm margin before the deadline, so with the margin kept at **15 s** it has about 90 s, roughly eight times the measured time, which leaves room for a core's BGP sessions and a slower NTP sync. The eAPI request timeout (15 s) and NAPALM timeout (60 s) stay as set; no measured step came near them. A run can still pass `--timer` for a one-off longer window.

**Transport.** The executor and collector use the NAPALM EOS driver over eAPI for config sessions, diffs and commit confirm, and Netmiko for any SSH-only step. Both libraries, and Nornir itself, come from BYERS's foundational work; executor and collector code follows their documented patterns (context-managed sessions, explicit expect strings).

**Waves.** br1 first, then the rest of the branches, then dc-core-01, then dc-core-02. The two cores are never in the same wave (ADELL ch. 6: halves of a redundant pair in different waves).

**BGP checks during the waves (decided 2026-12-04).** A router's BGP sessions can only come up once the router at the other end has been pushed too, and the branches go before the cores. So step 8 checks each session against the peer's state in Nautobot: a session to a peer that is already **Active** must be Established (green, or red if it isn't); a session to a peer that is still **Planned** or **Staged** is **expected down** and shows **grey**, never green. The run record lists each session with its expected state. A later run turns the grey sessions green (or red) once the peer is pushed: the cores' runs check every branch session from the core's side. Unknown is never green (SIF, *Observability Is Not Monitoring*).

### 4.8 Accounts and credentials

| Account | Where | Used for |
|---|---|---|
| `svc-executor` | TACACS+ | Every automated change. The automation account is the recorded actor |
| `svc-collector` | TACACS+ | Reads only (command authorization: `show`, `terminal`) |
| `netops` | TACACS+ | People |
| **One local account** | Every device, rendered by config generation, password in Vault | Bootstrap (before AAA exists) and last resort when both TACACS+ servers are down. STIG: only one local account, the account of last resort; NSA §4.1 |

- **containerlab's `admin/admin` is removed.** Startup configs are rendered at deploy time with the local account from Vault. They're git-ignored because they contain a password hash.
- **Bootstrap config (built 2026-12-04).** `topology/ceos-bootstrap.cfg` (committed, no secrets) is containerlab's own cEOS default with `admin` replaced by the local account `breakglass`, plus `aaa authorization exec default local`, VRF MGMT, Management0, the MGMT default route, eAPI and SSH. Without `aaa authorization exec`, EOS starts every session unprivileged, eAPI included, even for a privilege-15 account. `topology/bootstrap.py render` reads the password from Vault (executor AppRole), hashes it and writes the git-ignored `topology/startup/ceos-bootstrap.cfg` (mode 600); `check` loads it into an aborted session per router; `verify --set-staged` logs in as `breakglass` over eAPI at privilege 15 with no `enable` and sets the routers to **Staged**. Every router, br5 included, boots from the one file.
- **Runbook.** A fresh build runs `bootstrap.py render` before `containerlab deploy`. `containerlab redeploy` without `--cleanup` keeps each router's saved config. `deploy --reconfigure` resets every router to the bootstrap, so `verify --set-staged` runs after it.
- **Routers stay Staged until their first push is verified**, then move to Active. Before that push the router presents EOS's self-signed certificate, so the bootstrap eAPI session cannot verify TLS; this is allowed for Staged routers only (DV-8, `docs/04`) and closes when §4.13 installs the lab certificate.
- **Credential selection: the account follows the AAA that is live on the router.** The first push commits the AAA block, after which EOS asks TACACS+ first and tries the local account only when no TACACS+ server answers; `breakglass` is not a TACACS+ account, and eAPI authenticates every request. So:

| Router state | Account |
|---|---|
| *Planned* or *Staged*, before the timed commit (pre-checks, load, diff, timed commit) | Local account (`breakglass`) |
| From the timed commit until the confirm (verification, confirm) | `svc-executor` |
| After a rollback (session aborted, or the timer ran out) | Local account again |
| After the confirm, and every later run on an *Active* router | `svc-executor` |

  Proven on br1, 2026-12-04 (`tests/ceos/tacacs_switch_check.py`, §4.11). The orchestrator switches at these fixed steps; there is no try-then-fallback, because failed logins count toward the three-attempt limit (standard F).

### 4.9 Safety layers

1. Must-have lines checked in CI (§4.5)
2. Diff before apply, in an EOS config session (§4.7 step 4)
3. Commit confirm on every push (§4.7 step 6)
4. Snapshot before every change, restored automatically on failure
5. Waves with verification between them (§4.7)

### 4.10 Evidence: the run record

Each run writes one JSON record: run ID, requester, approver, device, intent hash, template commit, diff, pre and post snapshots, check results, outcome. Stored append-only in `netops-lab-backups` (private, because snapshots hold secrets), under `runs/<year>/<month>/<run ID>.json`, committed and pushed with the operator's Git identity (decided 2026-12-04). A run refuses to start if its record can't be saved. Outcomes: `confirmed`, `rolled back`, `rehearsed`, `cancelled`, `no change`, `refused`, `failed`, and **`rollback unconfirmed`** whenever a rollback can't be proven (the reason names EOS's timer deadline). ADELL ch. 13: tie every record to one run ID. MNO ch. 7: in Phase 7 the run ID is exported as a `config_version` info metric, so the dashboard shows which config is live.

### 4.11 Verified on cEOS 4.34.0F, and still to prove

**Proven (read-only aborted sessions, running config hash-checked):** NTP SHA1 key syntax; TACACS+ key syntax; platform default lines (br1 baseline); gNMI port and VRF; the BGP features in `docs/03` §9; every STIG line (`tests/ceos/audit_check.sh`) and the TLS syslog lines (`tests/ceos/syslog_check.sh`); the full rendered config of all six routers (`tests/ceos/candidate_check.py`: EOS's version identical, 0 differences). With `aaa authorization exec default local`, eAPI runs at privilege 15 without `enable` (bootstrap, 2026-12-04).

**Proven live on br1, 2026-12-04 (`tests/ceos/cert_check.py`; test files and profiles removed, running config hash and certificate stores unchanged):** over eAPI, as the executor logs in on a Staged router, EOS generates the key, returns the CSR text, installs a certificate with `copy terminal:` (no SSH step needed) and shows a certificate whose modulus matches the key made on the router. EOS takes the intermediate as **its own file plus a `chain certificate` line** in the SSL profile (state `valid`); a file holding leaf and intermediate together is `invalid` ("multiple PEM encoded certificates"). EOS adds a note that the device hostname (`br1-rtr-01`) doesn't match the certificate name (`br1-rtr-01.mgmt.netops.internal`); the profile is still valid, and the note clears in Phase 5 when routers get a DNS domain.

**NAPALM commit confirm, proven live on br1, 2026-12-04 (`tests/ceos/commit_confirm_check.py`, NAPALM 5.2.0 / pyeapi 1.0.4 as in the image; one alias per test; running and startup config hashes unchanged afterwards):**
- A timed commit (`configure session <name> commit timer`) confirmed on the same connection, and **from a new connection by the recorded session name**.
- Left unconfirmed, EOS rolled the change back by itself when the timer ran out (60.7 s for a 60 s timer).
- `rollback()` on a pending commit removed it (0.44 s).
- Measured on a one-line change: open connection 0.03 s, load candidate 0.06 s, diff 0.1 s, timed commit 0.3 s, confirm 0.1 s. The full-replace first push runs under the provisional 5-minute timer (§4.7) and is measured; the measured values set the timeouts for the later waves.

**Rules the executor follows, from that run and NAPALM's source:**
- **Never `close()` a driver while its commit is pending:** NAPALM's EOS `close()` runs `discard_config()`, which aborts the session and so rolls the change back. To hand over to a new connection, record the session name, clear it on the old driver, then close; the new driver sets the name and confirms.
- **Keep the confirm deadline on the executor's own clock.** NAPALM reports whether a commit is pending correctly, but its "seconds left" is wrong on EOS 4.32 and later (it subtracts uptime from an absolute expiry time).
- **Log in with the account that matches the live AAA** (§4.8): `breakglass` up to the timed commit, `svc-executor` from the commit to the confirm, `breakglass` again after a rollback.
- **`rollback()` has two meanings:** with a commit pending it aborts that session; with none pending it runs `configure replace flash:rollback-0` (the startup config saved just before the last timed commit). The executor calls it only while its own commit is pending; after a confirm, a rollback is a new change.
- **Startup config is saved only at the confirm** (`write memory`), so a router that reboots mid-change comes back on the old config.

**The account switch at the commit, proven live on br1, 2026-12-04 (`tests/ceos/tacacs_switch_check.py`):** br1's own AAA lines (TACACS+ key, hosts, server group, login, exec and command authorization), taken from Golden Config's postprocessed config, committed as `breakglass` with a 180 s timer:
- `breakglass` over eAPI is refused (HTTP 401) as soon as the commit lands, so the confirm can't come from it.
- `svc-executor` over eAPI runs at privilege 15 with no `enable`, under TACACS+ exec and command authorization.
- `svc-executor` through NAPALM finds the pending commit by its recorded name and rolls it back (0.48 s). A rollback runs the same kind of commands as a confirm (`configure session <name> …`, then `write memory`).
- After the rollback, `breakglass` works again and `svc-executor` is refused: the account follows the AAA that is live (§4.8).
- The read-only check tools (`docker exec … Cli`) keep working while TACACS+ command authorization is committed.
- Running and startup config hashes unchanged afterwards. Two refused logins in the router's log; the bootstrap has no lockout.

**Rehearsals on br1, 2026-12-04 (`python -m orchestrator push br1-rtr-01 --rehearse`: every step, a real commit of the full config, always rolled back):**
- **EOS restarts eAPI a moment after the SSL profile changes** (after the commit, and again after a rollback): connections are refused, then `/command-api` answers HTTP 404 for a moment. The first rehearsal's rollback came at 0 s and was refused; EOS's timer rolled br1 back on schedule (hash unchanged). The executor now treats HTTP 404/502/503 as "not serving yet" and retries; step 7 waits until eAPI serves the **lab certificate, TLS verified against the lab root for the router's IP** (§4.13 step 8, closes DV-8); the cleanup waits for eAPI before reading after a rollback.
- **Stale intended configs:** the first rehearsal pushed Golden Config's session 7 intended config (the intended job had not been rerun after sessions 8 and 9). Step 2 now refuses a run when the stored intended config differs from `tests/expected/<router>.cfg`.
- **Nornir skips a host after a failed task by default:** the executor client runs every task with `on_failed=True`.
- Third rehearsal fully green (R20261204T164141Z): timed commit 0.48 s; eAPI serving the lab certificate 2.0 s after the commit; rollback 0.6 s; running config identical to the snapshot; whole run about 5 s without the approval.

**NTP on cEOS (br1, 2026-12-04, `tests/ceos/ntp_check.py`; found by rehearsal R20261204T164944Z, where NTP stayed unsynchronised for 265 s):**
- **Key length.** EOS runs ntpd, which reads an ASCII key only up to 20 characters; chrony reads longer ones. With the 32-character key the two sides signed differently: br1's requests reached both servers (no drops) but it never accepted a reply (reachability all false, refid `.INIT.`), while the same servers without authentication were selected at once. The key is now 20 letters and digits (rotated in Vault `secret/lab/ntp` and `services/.env`); `services/ntp/entrypoint.sh` refuses any other, and `nautobot/tests/check_postprocessing.py` expects 20.
- **Host clock.** A cEOS container shares the NUC's kernel clock and can't step it; ntpd won't report "synchronised" while the offset is above 128 ms. The NUC ran 2.36 s off: the Windows clock was off by that much (`w32tm /stripchart` against time.windows.com) and WSL inherited it. Fixed by `w32tm /resync /force` (elevated) and a one-off step of the WSL clock (`date -s` by the measured offset); `hwclock -s` didn't help, and chrony's one-shot `-q` timed out on WSL's reported frequency. Afterwards both servers measured the NUC at 0.08 s and authenticated NTP synchronised on br1 in 10 s. Verification keeps requiring "synchronised"; the host clock is an operating condition (open item: keep WSL's clock disciplined after sleep).

**The NTP servers serve the host clock (decided 2026-12-05, DV-10 in `docs/04`).** br2's first push (R20261205T104849Z) rolled back on NTP alone: the host clock was 0.01 s from the public pool, but the two servers, which track the pool with `-x` and never set the clock, still estimated it 0.71 s and 0.84 s off after the host clock had been stepped, and disagreed with each other. The cause is structural: with an internet reference, the servers serve true time while every router runs on the shared host clock, so any host offset over 128 ms, or any stale server estimate, blocks synchronisation and rolls the push back. The servers now use `local stratum 10` only (no pool): they serve the host clock, the routers synchronise to the clock they run on (proven offset 0.000006 s in a local test), and keeping that clock right is a host job (Windows from time.windows.com, `MaxAllowedPhaseOffset` 0 so a resync steps; WSL follows it). `services/tests/check_host_clock.sh` measures the host clock against the public pool: green under 0.128 s. It does not block a push; it is run before each wave, so lab time that has drifted from UTC is visible rather than hidden.

**Re-pushing an unchanged router (dc-core-01, 2026-12-05, R20261205T110543Z):** the full replace found a 4-line diff, the TACACS+ and NTP key lines, which EOS stores as type 7 and re-encodes each time they are written; the values are unchanged (the BGP passwords and the local account hash are not re-encoded). So such a run ends `confirmed`, not `no change`. Treating a secret-only diff as `no change` would also skip a real key rotation, so the fix (Phase 6/7, when runs repeat) is to keep a SHA-256 of each resolved secret in the run record and call a secret-only diff with unchanged hashes `no change`.

**Aborting a timed commit on dc-core-01 drops two Management0 lines (2026-12-05, `tests/ceos/bgp_fault_check.py`):** after the abort, `no lldp transmit` and `no lldp receive` were missing from dc-core-01's running config (three times: twice after `link`, once after `noop`, which changes only a description). The same abort left dc-core-02, br1 and br2 unchanged (six times). dc-core-01's startup config keeps the lines, and a re-push restores them. Not yet explained; the open item is whether a freshly deployed dc-core-01 container does the same. The orchestrator already detects it: after a rollback, step 9 compares the running config with the snapshot. **br4 too (2026-12-06, `tests/ceos/snooping_check.py relay`):** after the abort of a committed timed session, br4 lost the same two lines (running hash changed, startup unchanged); the next two aborts found them already gone. br4 is the router restarted in session 13. Not a dc-core-01 quirk: an abort can drop the two lines EOS also refuses at boot, likely the same parser path. Fixed by a push (`R20261206T144544Z-br4-rtr-01-ebfe`: the diff held only the two lines and the re-encoded keys). A probe in a session that is never committed, shown and aborted (br1, step g) left the running hash unchanged. The proof script's before/after hash check caught it, as it is built to.

**Certificate renewal, proven live on dc-core-02, 2026-12-05 (`tests/ceos/cert_renew_check.py`; running-config hash, key and the other files unchanged; the router ends on a new 30-day certificate for the same key):**
- `copy terminal: certificate:<file>` **overwrites** an existing file (two test certificates in turn, serials read back).
- Replacing the live `mgmt.crt` needs **no configuration change**: EOS serves the new certificate by itself. eAPI was unavailable for **1.6–2.1 s** (three to four failed polls), then served the new serial with TLS verified against the lab root. `LAB-MGMT` and `LAB-SYSLOG` stayed valid, and a syslog test message reached both receivers in 0.2 s.
- **Back-out without eAPI:** the previous certificate, taken from the TLS handshake, copied into flash with `docker cp` and installed with `copy flash: certificate:mgmt.crt` through the container's Cli, was served again in 2.1 s. This is the executor's recovery path when eAPI does not come back.

**A router restart, proven on br4, 2026-12-05 (`containerlab restart --node br4-rtr-01`, the stop and start containerlab also uses when it adds a link to a cEOS node):** BGP back 27 s after containerlab returned (2 of 2), the lab certificate served and verified, NTP synchronised, both cores 5 of 5. Two findings:
- **cEOS 4.34.0F rejects two lines of its own saved config at boot.** `show startup-config errors` lists exactly two: `no lldp transmit` ("Invalid input", line 163) and `no lldp receive` ("Incomplete command", line 164), both under `interface Management0`; the log shows `%SYSDB-3-STARTUP_CONFIG_PARSE_ERROR`. The same lines are accepted in a config session (every push sets them). So after **any** boot (a containerlab restart, or `containerlab redeploy` after a power loss) a router runs with LLDP on Management0: br4 then listed br5 (bootstrap config) as an LLDP neighbour on Ma0. No other form of the lines exists, and a boot-time event handler would be a workaround for a container quirk, so **none is added (decided 2026-12-05):** `executor diff` shows the drift, and a push restores it (br4: run `R20261205T144455Z-br4-rtr-01-2298`, the diff held only the two lines and the re-encoded keys). Possibly also the cause of dc-core-01's abort drift (below); unproven: check `show startup-config errors` next time it happens.
- **EOS drops a syslog message sent before its TLS sessions are back** (as in `docs/05` §7 test 4): the first test message after the restart reached neither receiver; one sent a minute later reached both. Verification after a push, a renewal and a topology change therefore sends **a fresh test message each round** until both receivers hold one (`orchestrator/verify.py`, `renewal.py`, `topology.py`).

**After any change to a config context or a template (runbook addition, h6):** commit and push; `uv run python nautobot/setup/git_repos.py` (Nautobot syncs); `uv run python nautobot/setup/export_fixtures.py` (the fixtures must show no diff, or must be committed); `uv run python nautobot/setup/golden_config.py --run` (Golden Config regenerates its stored intended configs: 6 of 6 identical to `tests/expected/`); only then `executor diff` and `orchestrator push`. The push renders from the stored intended config, so skipping the job pushes the old one (the workflow refuses a run whose stored config differs from the golden file).

**After a power loss (runbook addition):** once the lab is redeployed and the routers are up, run `uv run python -m executor diff` on all six; every router that shows `interface Management0` gets `uv run python -m orchestrator push <router>`, one at a time, cores last. Then, after the hosts have their addresses back (§5.9), `uv run python -m executor radius render` and recreate the RADIUS servers and the four 802.1X sidecars with the DDI containers (`docker compose up -d --force-recreate radius-01 radius-02 supplicant-br1-host-01 … supplicant-br4-host-01`): a sidecar shares its host's namespace only while that host runs. Their volumes keep the keys and certificates, so `executor supplicants --check` should be green without a new run (§5.16 S3).

**eAPI and the default VRF (br1, 2026-12-04):** with the top-level `no shutdown` plus `vrf MGMT no shutdown`, EOS 4.34 serves eAPI in MGMT only (`show management api http-commands`: `VRFs: MGMT`, one URL on Management0). The top-level line turns the service on; each VRF is enabled on its own. eAPI is not exposed in the default VRF, so no change and no live test are needed.

**Proven since (this list was "to prove" before the first push):** the push that moves eAPI to `LAB-MGMT` mid-commit, confirmed from a new connection that verifies the new certificate (br1's first push, 2026-12-04); live syslog over mutual TLS at both receivers (`docs/05` §7, tests 1–5 passed); TCP-AO on one BGP session was tried and is not supported on this host's kernel (`docs/03` D7, DV-1 stands).

### 4.12 Phase 4 done when

**Done 2026-12-05.** Evidence for each line: start-of-session health checks; CI on `main`; the orchestrator's run records in `netops-lab-backups` (one per push, rehearsal and renewal); `executor diff` on all six (only the re-encoded TACACS+/NTP key lines, docs/02 §4.11); 9 of 9 BGP sessions and the docs/03 §8 fault tests; TACACS+ at privilege 15 and NTP synchronised in every push's verification; docs/05 §7 tests 1–5; `executor certificate --check` green on all six, renewal built (§4.13); every router Active.

- Custom image running; Vault up and unsealed; worker on `netops-mgmt`
- CI green on `main`
- Every router configured from intent, with no hand-typed config
- BGP up everywhere; devices log in through TACACS+ and sync to NTP
- Syslog over mutual TLS arriving at both receivers, in RFC 5424 format
- Every router holds a lab certificate that the executor verifies (§4.13)
- `containerlab admin/admin` gone
- One run record per change
- Every router Active in Nautobot after a verified push

### 4.13 Router certificate install

Done by the executor once per router, before that router's first push, because the pushed config puts eAPI and gNMI on `LAB-MGMT` and syslog on `LAB-SYSLOG`, which need the files to exist. NIST SP 800-57 (RSA 2048 = 112-bit strength); NIST SP 800-52r2 (TLS).

| Step | What happens |
|---|---|
| 1 | **Skip if done:** `mgmt.crt` exists, matches `mgmt.key`, names this router, and has more than 10 days left |
| 2 | **Key on the router:** `security pki key generate rsa 2048 mgmt.key`. The key never leaves the device |
| 3 | **CSR on the router:** CN and DNS SAN `<hostname>.mgmt.netops.internal`, IP SAN = management IP. The Vault role refuses a bare hostname |
| 4 | **Check before signing:** CN, DNS SAN and IP SAN must equal what Nautobot holds for this router; any difference stops the run |
| 5 | **Sign:** executor AppRole on `pki_int/sign/router-mgmt` (30 days, server and client auth); returns the certificate and the intermediate |
| 6 | **Install** over eAPI (`copy terminal:` with input): `mgmt.crt`, the intermediate as its own file `lab-int.crt` (named by `chain certificate` in both SSL profiles; EOS rejects two certificates in one file), and the lab root as `lab-root.crt`, the trust anchor `LAB-SYSLOG` uses for the receivers |
| 7 | **Verify on the router:** subject, SANs, validity dates, and that certificate and key match |
| 8 | **After the push:** reconnect to eAPI and verify TLS against the lab root and the router's name and IP. From here on every eAPI and gNMI session verifies the certificate (closes DV-8 for this router) |
| 9 | **Run record:** serial number, fingerprint, expiry |

- **Before step 8 (Staged routers only):** the session can't verify EOS's self-signed certificate (DV-8).
- **Renewal keeps the key** and gets a new certificate; a new key only on compromise or once a year. Built 2026-12-05 (below), and scheduled daily the same day under a standing approval (below), ahead of the Phase 6 scheduling work.

**Renewal (built 2026-12-05; `python -m orchestrator renew <router> [--early]`):**

| Step | What happens |
|---|---|
| 1 | Run ID and the router's lock (the same lock as a push, so the two never overlap) |
| 2 | Active routers only (a Staged router gets its certificate in its first push); pre-check green |
| 3 | **Due?** The installed certificate must pass every step-1 check except its time left. Due at **10 or fewer days** (the last third of a 30-day certificate, the same threshold a push refuses at, so a push never meets a certificate that renewal would not take); `--early` renews before that. Anything else wrong (names, issuer, key, chain or trust file) is refused with nothing changed |
| 4 | The current certificate is shown; a person approves by typing the run ID |
| 5 | The executor keeps the certificate eAPI presents in the TLS handshake as the back-out (it is public), makes a CSR from the **kept** `mgmt.key`, checks it (§4.13 step 4), has Vault sign it, checks the result chains to the lab root, carries the key, and comes from the **installed** intermediate. It then **overwrites `mgmt.crt`** with `copy terminal:` and waits until eAPI serves the new serial with TLS verified against the lab root, then reads it back. If that does not happen within 30 s, it puts the previous certificate back: over eAPI, or through the container's own Cli if eAPI does not answer (`docker cp` into flash, `copy flash: certificate:`) |
| 6 | A syslog test message must reach both receivers (`LAB-SYSLOG` presents the same certificate) |
| 7 | Run record (mode `renew`): outcome `renewed`, `no change` (not due), `cancelled`, `refused`, `failed` (previous certificate back, nothing changed, or syslog missing), or `restore unconfirmed` |

No configuration changes: the SSL profiles name the files, not the certificate. A push whose step 3 finds a certificate due for renewal is refused and names the `renew` command.
- Steps 2, 3, 6 and 7 are proven over eAPI on br1 (§4.11, `tests/ceos/cert_check.py`).

**Scheduled renewal under a standing approval (decided 2026-12-05).** A typed run ID can't come from a schedule, so renewal has a **standing approval**: approved once, in writing, for a change that is low-risk, proven and repeatable (ITIL 4's *standard change*). It is `approvals/certificate-renewal.yml` (SA-001, Tony, review by 2027-12-05) and covers exactly: renewing the certificate of an **Active** router with the **same key** when it is **due**, and restarting a syslog receiver (which gets a new certificate from Vault at every start, `docs/05` §9) when its certificate is due, one receiver at a time. **Amended 2026-12-06 (Kea servers, Tony's option A):** it also covers restarting a Kea DHCP server (which gets a new certificate from the Kea CA at every start, §5.11) when its certificate is due: the standby first, each only while both servers are `hot-standby` and in touch, and done only when both are `hot-standby` again and the certificate is new; the primary is left alone if the standby's restart isn't green. It does not cover a new key, `--early`, a certificate with any other problem, Staged or Planned routers, or any configuration change; those still need a typed run ID.

`python -m orchestrator renew --scheduled` (`orchestrator/scheduled.py`, `orchestrator/standing.py`) runs daily at 05:47 New York time from a systemd timer on the NUC (`ops/systemd/`, `Persistent=true`, so a run missed while the NUC was down runs at the next start):

| Step | What happens |
|---|---|
| 1 | The standing approval is loaded and refused if missing, changed but not committed, past its review date, or covering anything else. Refused: nothing runs |
| 2 | The run-record clone is ready and Vault is unsealed; otherwise nothing runs (after a power loss, Vault stays sealed until a person unseals it) |
| 3 | The host clock against the public pool (DV-10): shown, never blocking |
| 4 | Every router in Nautobot, one at a time. Active routers go through the renewal above with the standing approval recorded as the approver (approval ID, who gave it, the file's commit); nothing is asked. A router not due ends `no change` and gets a summary line but **no run record**: the backups repo records changes, not a daily heartbeat. Other statuses are grey and untouched |
| 5 | The syslog receivers, one at a time: restarted only when due (10 days or fewer), only while the other receiver is healthy and Vault is unsealed; then healthy within 180 s with a certificate that is no longer due, or red. The run stops at the first receiver that isn't green. Each restart gets a run record (mode `renew-receiver`) |
| 6 | The summary goes to the journal (`journalctl -u netops-cert-renewal`). Anything not green also writes `scheduled-renewal-<time>-<STATUS>.txt` to Downloads. Exit code 0 only when everything is green |

A manual `renew <router>` is unchanged: it still asks for the typed run ID and still records a `no change` run.

### 4.14 Per-feature compliance and config plans (design pass before the executor)

The approach is Network to Code's, from the Golden Config docs and *A Journey in Golden Config* (GC). It keeps configuration drift visible per feature and lets one feature be pushed on its own.

- **One full intended config per device**, built from the per-feature templates (already so). Golden Config allows one Jinja2 template per device; the docs recommend a simple main template that includes one template per feature.
- **The split happens at compliance:** one compliance feature and rule per template feature, each with its own "Config to Match" root lines, with no overlap between rules. Backup and intended configs are cut into the same pieces and compared piece by piece; results show per feature. Built in Phase 7, designed now.
- **Single-feature pushes come from config plans** (intended, missing, remediation or manual per feature). The orchestrator reads an **approved** plan through the API and the executor merges it in an EOS config session with commit confirm; the plan's Change Control ID carries the run ID. Plans can't be edited after generation. Golden Config's own deploy stays off.
- **Merge versus replace:** a merge can add lines but can't remove what intent dropped. Removals need a remediation plan or a full replace. **The first push of each router is a full replace**; later changes can be one feature.
**Decided 2026-12-04, after reading Golden Config 3.1.0, nornir-nautobot 5.0.1 and NAPALM 5.2.0 source (the image's versions):**

- **Sequencing.** Phase 4's executor does **full replace only**: every first push, and every change until backups exist. Compliance and plans built from it need a backup to compare against, so **single-feature plan pushes arrive in Phase 6/7**.
- **Rules as code.** Features and rules live in [`compliance/arista_eos.yml`](../compliance/arista_eos.yml), one per template feature, and are applied to Golden Config by a setup script when compliance is built. CI (`tests/check_compliance_rules.py`) runs the image's netutils parser and proves that every top-level line of every rendered config matches **exactly one** feature, that the sections together hold every line, and that no prefix of one feature starts with another's; self-tests prove it refuses an uncovered line, an overlap and a missing template. The feature list may be refined once all phases are built.
- **Golden Config's deploy stays off.** Its "Deploy Config Plans" job is a plain NAPALM merge of all approved plans for a device, with no session diff, no verification and no rollback decision. Plans are an **input** to our executor.
- **Amended 2026-12-09 (docs/07 §19, J4):** the plan's own text is merged (a remediation plan carries the `no` lines a merge needs), checked for scope and result on the loaded session; a plan that sets a key or password is refused, so no secret passes through a plan.
- **Secrets.** The API returns a postprocessed config only for a whole device, not for a plan. So the plan carries the approval, the feature and the Change Control ID (= run ID); the text pushed is the full postprocessed config cut to that feature by the same rule, and the orchestrator checks it equals the plan's config set apart from secret values. Secrets never pass through a Nautobot job log. Remediation of secret lines shows as drift until the Phase 6 Config Replace rule exists.
- **Approval.** A person setting the plan's status to **Approved** in Nautobot is step 5 of §4.7. The orchestrator waits for it, then sets In Progress, Completed or Failed through the API (plans can't be created through the API; Golden Config's "Generate Config Plans" job creates them, without touching the network).
- **Scope check.** After loading a plan into the EOS session, the executor checks that the session diff touches only that feature's lines, and aborts if anything else would change.
- **Remediation** is hier-config 3.7.1 (`arista_eos` → `eos` in the image's netutils), generating the `no` lines a merge alone can't.

**NAPALM EOS facts the executor relies on (from source; proven live on br1 before use):** commit confirm is `configure session <name> commit timer`, and nothing is saved to startup until the confirm, so a router that loses power mid-change boots the old config. The confirm is matched by session **name**, so a new connection (after eAPI moves to `LAB-MGMT`) confirms by setting the recorded name; proven on br1 (§4.11), together with the rule never to `close()` a driver while its commit is pending. NAPALM won't start while another config session is pending, so the executor's pre-check looks for leftover sessions.

### 4.15 Topology changes: adding a node to the running lab

Phase 5 adds `dc-srv-02` (dc-core-02 Ethernet7) and `dc-ns-01` (dc-core-01 Ethernet8); Phase 8 brings up br5. containerlab 0.83 reconciles a running lab with its topology file (`deploy` adds what is new; `--dry-run` shows the plan). A dry-run of both servers (2026-12-05) planned both nodes, both links and **"restarted nodes"** for both cores (no recreate): cEOS has to restart to see a new interface. Done in one apply, the two cores would restart together, which §4.7's waves forbid.

`python -m orchestrator topology` (`orchestrator/topology.py`; the containerlab calls are executor work, `executor/topology.py`) adds **one node per run**, the next one in `topology/lab.clab.yml` that isn't running, by giving containerlab a staged copy of the file (the running lab plus that node and its cables; git-ignored, deleted after the run), and `lab.clab.yml` itself for the last node. Add-only: a running node missing from the file is refused.

| Step | What happens |
|---|---|
| 1–2 | The plan (node, cables, routers containerlab will restart); run records ready; locks on the node and each router. A step that would restart two routers is refused |
| 3 | `topology/lab.clab.yml` is committed and unchanged since: the change is in Git first |
| 4 | **Intent first:** every new cable is in Nautobot, both ends (the same test as the seed) |
| 5 | Each router to restart is Active with a green pre-check; its running config and its Established BGP sessions are kept as the baseline |
| 6 | containerlab dry-run; its plan must **equal** the expected one (that node, those cables, that router restarted, nothing else, no recreate). Otherwise refused, nothing changed |
| 7 | The plan and its effect are shown; a person types the run ID |
| 8 | The executor applies it (`sudo containerlab deploy`; sudo is asked for once at the start) |
| 9 | Verify: the node runs; the router serves eAPI with the lab certificate; its running config equals the baseline; every baseline BGP session is Established; NTP synchronised; syslog at both receivers (a fresh message each round), repeated until green or 180 s |
| 10 | Run record (mode `topology`): the plan, the dry-run and apply output, the baseline and every check |

Outcomes: `applied`; **`applied (push required)`** when the only difference is the boot drift on Management0 (§4.11), which is what a cEOS restart always produces, plus an empty `interface EthernetN` block for each port the step created on that router (a port that did not exist before the restart: EOS lists it with nothing under it), so the run names `orchestrator push <router>` as the next step; `refused` and `cancelled` (nothing changed); `failed`. There is no automatic rollback: taking the node out would restart the router again, so the decision is the operator's.

**Phase 5 runs (2026-12-05):** dc-srv-02 `R20261205T172521Z` `applied (push required)`, then push dc-core-02 `R20261205T172846Z` confirmed (after rehearsal `R…172753Z`). dc-ns-01 `R20261205T173028Z` ended **`failed`**, a false red: dc-core-01's container gained a new Ethernet8, EOS listed it as an empty block, and the check counted it as a change and waited 180 s for it to clear; BGP 5 of 5, NTP and syslog were green, and `show startup-config errors` held only the two LLDP lines. The check now treats an empty block for a port the step created as part of the boot drift (`config_drift`, five offline tests); anything else added stays red. dc-core-01 was pushed without a rehearsal, since a rehearsal ends in an abort and dc-core-01 drifts on abort (§4.11).

**Order for Phase 5:** seed the intent (devices, cables, VLAN 31) and render; commit `lab.clab.yml`; `orchestrator topology` (dc-srv-02, dc-core-02 restarts) and `push dc-core-02`; then `orchestrator topology` (dc-ns-01, dc-core-01 restarts) and `push dc-core-01`. Each push also carries the new port's config.

---

## 5. Phase 5: DDI (DHCP + DNS + IPAM)

### 5.1 Ownership

- **Nautobot is the IPAM.** ADELL ch. 5: the IPAM owns IP allocations, subnet sizes and DHCP scopes; DNS entries are IPAM-owned data. `[NAF Intent: MUST represent … IP addressing]`
- **DNS records in Nautobot** through the DNS Models app: A and AAAA records point at Nautobot IPAM objects, so an address and its name are one linked record.
- **One owner per name.** Nautobot owns every address, a DHCP reservation included, and the static records (devices, loopbacks, servers, services). Kea DDNS owns the name of every DHCP client, reserved or pooled (amended 2026-12-06, §5.11: a branch host's address is Nautobot's reservation and its name comes with its lease, as §5.10 already said); Nautobot never publishes a name for a DHCP client's address. ADELL ch. 5 warns against two systems claiming the same value. `[NAF Intent: SHOULD carry ownership metadata]`
- **Allocation** uses Nautobot's available-IP API, which allocates and saves in one request.

### 5.2 Software

| Role | Software | Source |
|---|---|---|
| DHCP | ISC Kea, two servers, HA hot standby | KEA (HA hook is open source) |
| DNS | ISC BIND 9 | NIST-DNS examples |
| DHCP → DNS | Kea DDNS (D2), RFC 2136 updates signed with TSIG, RFC 4703 conflict resolution (§5.12) | KEA, RFC |

**Where they run (decided 2026-12-05):** Kea and BIND run as Compose service containers inside each server node's network namespace (`network_mode: container:clab-netops-ref-<node>`), built from pinned Alpine 3.24 packages as the syslog receivers are. The containerlab nodes stay plain Alpine, so adding a service restarts no router and changes no topology. Release lines: **Kea 3.0** (ISC's first long-term support version, supported until mid-2028) and **BIND 9.20** (ISC's extended support version, supported until at least March 2028); the exact package versions are pinned when each image is built. A service container shares its node's network only while that node runs: after `containerlab redeploy` (power loss) the servers first get their data-plane addresses back (`executor hosts --check`, then `orchestrator hosts`, §5.9), and only then are the DDI containers recreated (`docker compose up -d --force-recreate …`), because a service binds only to the addresses present when it starts (§5.10).

### 5.3 DNS layout (NIST SP 800-81r3)

| Requirement | Design | NIST |
|---|---|---|
| Primary + ≥ 1 secondary, two on different segments | Hidden primary + **two** visible secondaries per plane, secondaries on different segments | §2.3.2; RFC 2182 |
| Hidden primary | Only secondaries in the NS set; primary accepts transfers only from them | §2.3.2 |
| Dynamic updates | Only to the hidden primary, only from TSIG-authorized senders | §3.3.1, §3.3.2 |
| Zone transfers | TSIG, restricted to listed secondaries; secondaries serve no transfers | §3.1, §3.1.1 |
| Roles | **Authoritative only, recursion off.** No lab client needs internet resolution | §2.3.1 |
| DNSSEC | Not on internal zones | §3.8.6 |
| TTLs | 1800–86400 s; never 0 | §3.7.1 |
| Logging | Query logging on; correlated with Kea lease history in Phase 7 (Loki in v2) | §2.1.3 |
| Encrypted DNS | **v2**, recorded as a known gap | Exec. summary, §4.2 |

**Two writers, one zone, no collisions.** Every zone is dynamic. Nautobot's static records are pushed by the executor as RFC 2136 updates with its own TSIG key; Kea D2 uses a separate key. BIND's `update-policy` limits each key to the names it owns. Nothing overwrites a zone file under a running dynamic zone.

### 5.4 Placement and topology change

The management plane and the data plane never route to each other, so each has its own DNS.

| Plane | Hidden primary | Secondaries | DHCP |
|---|---|---|---|
| Management (`netops-mgmt`) | `ns-mgmt-pri` `10.255.100.60` | `ns-mgmt-01` `.100.61`, `ns-mgmt-02` `.100.62` | — |
| Data | **`dc-ns-01`** (new, dc-core-01 Ethernet8) | `dc-srv-01` (dc-core-01 Ethernet7), **`dc-srv-02`** (new, dc-core-02 Ethernet7) | Kea on `dc-srv-01` + `dc-srv-02`, HA |

- **New nodes:** `dc-ns-01` (mgmt `10.255.0.12`) and `dc-srv-02` (mgmt `10.255.0.11`).
- **Segment for dc-srv-02:** VLAN 30 lives on dc-core-01 only, so dc-srv-02 sits on a second server VLAN on dc-core-02. Proposed: **VLAN 31 SERVERS2** (`10.0.31.0/24`), a spare in the SERVERS block, which keeps the "3rd octet = VLAN ID" rule. Settled 2026-12-03 (§6).
- `sites.yaml`, `lab.clab.yml` and `01-topology.md` change accordingly; the seed adds the new devices, cables and VLAN.

**Zones:** `netops.internal` (data plane), `mgmt.netops.internal` (management plane), and reverse zones per site `/16` (`N.10.in-addr.arpa`) plus `255.10.in-addr.arpa`. `.internal` is reserved by ICANN for private use.

### 5.5 The DDI check tool (Collector, read-only)

| Check | Green | Red | Grey |
|---|---|---|---|
| Forward + reverse lookup for every Nautobot record, against both secondaries | Answer matches intent | Missing or wrong | Server doesn't answer |
| Kea leases vs Nautobot reservations | Match | Unknown lease, or reserved IP on the wrong client | Kea unreachable |
| SOA serial on both secondaries vs hidden primary | Equal | Still behind when asked again 15 s later (I3) | No answer |
| Kea HA state, each server (I6) | hot-standby, partner in touch | Any other state | API unreachable |
| DDNS name of every lease, on both data secondaries; a reserved client's name equals Nautobot's `<interface>.<device>` | A and PTR as leased | Missing or wrong | Server doesn't answer |

`[NAF Collector: MUST read live data]` `[NAF Observability: SHOULD raise events when actual ≠ intended]` ADELL ch. 16: missing data is a failure, not a pass. SIF, *Observability Is Not Monitoring*: every result carries its source, freshness and collection status, and unknown or stale is never green. SIF, *Source of Truth*, names DNS/IPAM consistency as a candidate intent-based workflow. MNO ch. 5: synthetic DNS probes and DNS query metrics feed the Phase 7 dashboard.

**Decided 2026-12-06 (I1-I8) and built (step i):**

| Item | Decision |
|---|---|
| Where (I1) | A new `collector/` package, the lab's first Collector piece: `uv run python -m collector ddi`. Read-only: no DNS update, no device session; Kea gets only `status-get` and `lease4-get-all`, an allow-list in `collector/kea_api.py` checked by tests |
| DNS (I2, I3) | Both views, each secondary: every Nautobot A and PTR record answers exactly its intent. Serials: each zone on each secondary against the hidden primary; behind is asked again after 15 s (NOTIFY brings a secondary up in 0.1-1 s, measured) and red only if still behind. Changed from "lagging past refresh": the tool keeps no history, so it can't know how long a secondary has been behind. A server that answers none of its zones' SOA queries is grey for every check on it, asked once per zone, not once per name |
| Kea credential (I4) | A role `kea-collector` on `pki_kea` (client only, 1 hour, `collector.kea.netops.internal`) issued only to the `collector` AppRole (`services/vault/setup-collector-vault.sh`, root ceremony). **Limit, recorded:** Kea has no read-only API role (ISC's role-based access is a premium hook), and any certificate its CA signed may send any command; read-only rests on the collector's command allow-list, not on the credential. The read path never holds the executor's `kea-executor` role |
| Leases (I5) | Read from both servers. Each reservation leased to its own client ID: green; leased to another client, not leased, or declined: red; a lease outside every Nautobot pool that is not a reservation: red; pool leases listed (green) with their names checked; expired-reclaimed leases ignored |
| HA (I6) | Each server hot-standby with its partner in touch |
| Evidence (I7) | Each check carries its source (server, query) and when it was read (UTC); the run is green only when every check is, red when any is red, else grey; `ddi-check-<time>.txt` and `.json` in Downloads; exit 0 only when green; no run record (it changes nothing) |
| Proof (I8) | `services/tests/check_ddi_grey.py`: green; a data secondary stopped makes its DNS checks grey and the run grey, everything else green; started, green again; the Kea standby stopped makes its checks grey and the run not green; started, green again. Then §5.7 walked through and Phase 5 closed |
| Proven (2026-12-07 UTC) | Vault ceremony read-back 11 of 11 (`kea-collector` client only, 1 hour; the collector lacks `kea-executor`, `pki_int` and `pki_8021x`). First live run red: 96 false reds because Kea's API returns lease hostnames without the final dot, every DNS answer itself right; fixed (`0c316b7`). Then **562 checks, 562 green** in 19 s: mgmt serials 4, mgmt records 54 + 54, data serials 12, data records 122 + 122, Kea 33 per server (HA and 32 reservations), DDNS names 64 per data secondary. **`check_ddi_grey.py` 9 of 9:** dns-dc-srv-02 stopped: exactly its 192 checks grey, the other 370 green, the run grey; started: green in 18 s. kea-dc-srv-02 stopped: exactly its 33 checks grey, the run grey; started: green in 18 s (HA hot-standby again) |

### 5.6 For the demo

When br5 comes up, its host gets a lease from Kea, its name is registered by D2 and resolves on both secondaries, and the check tool shows green.

### 5.7 Phase 5 done when

- Both planes: hidden primary + two secondaries answering, transfers TSIG-signed, recursion off
- Kea HA pair serving all branch VLANs through relays; failover tested with one server stopped
- Every Nautobot record resolves forward and reverse; DDNS names registered and removed with leases
- Check tool all green; stopping a server turns its checks grey, never green
- Routers: DHCP relay to both Kea servers on every routed LAN VLAN; DHCP snooping with option 82 on the branch gateways, proven live (Kea sees option 82) or recorded as a deviation; VLAN 1 suspended; DNS client lines and `logging format hostname fqdn` (clears the certificate hostname note, §4.11)
- Two RADIUS servers over mutual TLS; 802.1X with EAP-TLS on every branch host port, proven live: a host with a lab certificate is authorised, one without is refused, and either RADIUS server alone is enough
- Loop guard globally; ARST-L2-000030/000100/000110 recorded as DV-11 and ARST-L2-000210 as DV-12 (`docs/04`, all 18 L2S rules read from DISA's zip)

**Phase 5 done (closed 2026-12-06), each criterion with its evidence:**

| Criterion | Evidence |
|---|---|
| Both planes: hidden primary + 2 secondaries, TSIG transfers, recursion off | §5.10; `check_dns.sh` mgmt 29 of 29, data 55 of 55 (signed transfers, NOTIFY, recursion refused, unsigned update refused); the DDI check: every zone's serial equal on both secondaries of both planes |
| Kea HA through the relays; failover tested with one server stopped | §5.11, §5.13; `check_kea.sh` 43 of 43 with all 32 real clients (take-over 54-64 s, return ~24 s); the DDI check: both servers hot-standby, all 32 reservations on both |
| Every Nautobot record resolves forward and reverse; DDNS names registered and removed with leases | §5.12; the DDI check: 352 record checks green on four secondaries, 128 DDNS name checks green; `check_kea.sh`: names gone 3-4 s after a release |
| Check tool all green; a stopped server turns its checks grey, never green | §5.5: 562 of 562 green; `check_ddi_grey.py` 9 of 9 |
| Routers: relay to both Kea servers, snooping with option 82 proven live, VLAN 1 suspended, DNS client lines and `logging format hostname fqdn` | §5.8, §5.14; `snooping_check.py` (option 82 from snooping: `Ethernet3:<vid>` + router MAC, stored by Kea); push verify's DNS check on all six routers |
| Two RADIUS servers over mutual TLS; 802.1X EAP-TLS on every branch host port, proven live | §5.16; `check_radius.py` 22 of 22; `dot1x_check.py` on br3 (authorised in 4.3 s, a logged-off or vanished host blocked, each server alone enough, both down fail closed); br1-br4 in force; renewal proven with no traffic gap (h7) |
| Loop guard; DV-11 and DV-12 recorded | §5.8; `docs/04` |

### 5.8 Access control and layer-2 protections (decided 2026-12-05)

The STIG follow-ups planned for Phase 5 (`docs/04`: ARST-L2-000020, -000090, -000100, -000110; ARST-RT-000260), decided after the read-only proof `tests/ceos/phase5_check.sh` on br4 (cEOS 4.34.0F, 2026-12-05; every line in an aborted session, running config hash unchanged, no session left open):

| Feature | cEOS 4.34.0F | Decision |
|---|---|---|
| VLAN 1 `state suspend` (ARST-RT-000260) | Accepted; VLAN 1 carries no port today | **Suspend it** (template `interfaces`) |
| DHCP relay: `ip helper-address` to both Kea servers, `ip dhcp relay information option` | Accepted | On every routed LAN SVI |
| DHCP snooping, `vlan`, `information option` (ARST-L2-000090) | Accepted; `show ip dhcp snooping` exists. **Proven live 2026-12-06** (`tests/ceos/snooping_check.py` on br4, br4-host-01's own client re-requesting through the relay, Kea's `store-extended-info` on): baseline, no option 82 at Kea; relay `information option` alone, circuit ID `Vlan10` only; **snooping alone, operational on the VLAN, counters 3 requests and 2 replies forwarded, option 82 with circuit ID `Ethernet3:10` (the host's port and VLAN) and remote ID the router's MAC**; both, the same as snooping. `show ip dhcp snooping binding` does not exist on this release | **Rendered on the branch gateways** (routers in `dhcp.relay.roles`), on every VLAN whose SVI relays; the relay's own `information option` is not rendered (snooping's option 82 replaces it). No deviation needed. EOS writes the block between the eAPI block and the platform lines |
| IP source guard `ip verify source` (ARST-L2-000100) | **Refused**: "not supported on this hardware platform" | **DV-11** (`docs/04`) |
| Storm control, pps or percent (ARST-L2-000030) | **Refused** (run 2) | **DV-11** |
| Loop guard `spanning-tree guard loop default` (ARST-L2-000070) | Accepted (run 2) | Render it (one global line) |
| ARP inspection `ip arp inspection` (ARST-L2-000110) | **Refused**, the same way | **DV-11** |
| RADIUS ×2 in VRF MGMT, server group `LAB-RADIUS`, source Management0 | Accepted (keys stored type 7) | Servers at `10.255.100.81/.82` |
| RADIUS over TLS: `radius-server host … vrf MGMT tls ssl-profile …` | Accepted | **RADIUS over TLS (RFC 6614)**, mutual TLS like syslog: the router presents its lab certificate (`router-mgmt` already has client auth), the servers get certificates from a new Vault role. No shared secret, and not exposed to the 2024 Blast-RADIUS weakness of RADIUS over UDP (CVE-2024-3596). Falls back to UDP only by a recorded deviation (as DV-9 does for syslog) |
| 802.1X: `dot1x system-auth-control`, `aaa authentication dot1x default group LAB-RADIUS`, per port `pae authenticator`, `port-control auto` (ARST-L2-000020, CAT I) | Accepted on the host's **trunk** port and on an access port; `host-mode multi-host` accepted but absent from the diff (the EOS default; to confirm live) | **EAP-TLS:** each host gets its own certificate from a new Vault role, key made on the host; `wpa_supplicant` (wired) on the Alpine hosts. Certificate-based, no passwords. The STIG's own port lines are accepted (run 2) and rendered: `dot1x reauthentication`, `host-mode single-host`, `timeout quiet-period 10`, and `logging level DOT1X informational`. Branch host ports only (below) |
| DNS client: `ip name-server vrf MGMT` ×2, `dns domain`, `logging format hostname fqdn` | Accepted; EOS writes `logging format hostname fqdn`, then `ip name-server`, then `dns domain` | Template `dns` (management plane resolvers, §5.4) |

Accepted is not working: DHCP snooping, RADIUS over TLS and 802.1X each get a live test once their servers exist, before any router is pushed with them. Software for the RADIUS servers (with RADIUS over TLS and EAP-TLS), its version pin and the server image are chosen at that step, with the same build-from-pinned-source rule as TACACS+ and syslog.

**802.1X scope (settled 2026-12-05 by the rule itself):** ARST-L2-000020's fix applies to "non-data center access ports", so the DC server ports (dc-srv-01/02, dc-ns-01) stay without 802.1X, and a RADIUS outage can't reach Kea or DNS. **The branch host ports are trunks** (one Alpine host carries every site VLAN): recorded as **DV-12** against ARST-L2-000210, decided over one access port per VLAN. The full L2S list (18 rules, from DISA's zip) is in `docs/04`.


### 5.9 Linux nodes' data-plane addresses (`orchestrator hosts`, decided 2026-12-05)

The servers carry the DDI services, so they need their data-plane addresses before anything else in Phase 5. Nautobot holds them (seed, §5.4); nothing applied them until now.

| Item | Decision |
|---|---|
| Intent | Only Nautobot: the one IPv4 address on the node's `eth1`. The **gateway is derived, never typed**: `eth1`'s cable leads to a core port, that port's untagged VLAN has an SVI on the same core, and the SVI's address is the gateway; it must sit in the node's subnet. `[NAF Intent: MUST represent … IP addressing]` |
| Route | **`10.0.0.0/8` via the gateway** (one route for every site, br5 included). `10.255.0.0/16` stays connected on `eth0` (more specific), and the management default route via `10.255.255.254` is never touched. The NUC's own LAN (`10.0.0.0/24`) falls inside the route, so a server can never reach it over the data plane (host-LAN rule, `01-topology.md`) |
| Writer | `executor/hosts.py` (the only writer), over `docker exec` with BusyBox `ip` (the nodes are plain Alpine, no SSH). Additive: `eth1` up, the address, the route, each with its exact undo. Anything on `eth1` that intent doesn't hold is a **conflict**: refused, nothing changed |
| Workflow | `python -m orchestrator hosts [node ...]` (every DC server if none named): intent → run records ready → locks → read and plan → typed run ID → apply → verify (intent held, management default route unchanged, gateway reached, every other node in the run reached, so dc-srv-01 ↔ dc-srv-02 crosses the iBGP routes) → **red: the orchestrator decides to undo, the executor takes back exactly what this run added**, proved by reading the nodes again → run record (mode `hosts`) |
| Read-only check | `python -m executor hosts --check [node ...]`: green, red or grey per node, evidence to Downloads |
| Scope | Role `server` (dc-srv-01, dc-srv-02, dc-ns-01). Branch hosts get DHCP leases from Kea through the relays, started by the same command (step f, §5.13), not static addresses |
| After a restart | Addresses set with `ip` are lost when a container restarts. **Runbook:** after `containerlab redeploy`, run `executor hosts --check`; when it is red, `orchestrator hosts`. Nautobot stays the only copy (decided over containerlab `exec:` lines, which would copy intent into a second file) |

**Phase 5 build order (decided 2026-12-05):** (a) `orchestrator hosts` for the DC servers → (b) management-plane DNS (hidden primary `.100.60`, secondaries `.61/.62`, Compose on `netops-mgmt`) → (c) data-plane BIND (dc-ns-01 hidden primary, dc-srv-01/02 secondaries) → (d) Kea HA on dc-srv-01/02 → (e) DDNS → (f) branch hosts' DHCP clients and the Kea failover test → (g) live snooping and option 82 test, then the DNS client lines on the routers → (h) RADIUS and 802.1X → (i) the DDI check tool (§5.5).

**Key rotation (decided 2026-12-05):** the TACACS+, NTP and BGP keys are rotated, because their live values left the NUC (handover section Q: the first-push preview of `candidate_check.py` wrote them to Downloads until `bc9f762`). A changed key needs the servers and every router at once, so the rotation goes with the router push round of step (g); its order is designed then.


### 5.10 DNS intent in Nautobot (decided 2026-12-05)

| Item | Decision |
|---|---|
| Service addresses | Declared once, in `nautobot/seed/sites.yaml` `services`; the seed loads them into IPAM (`10.255.0.0/16`, Global). Every server address `lab-services` names (TACACS+, NTP, syslog, DNS) must be declared there: `tests/validate_config_contexts.py` checks it in CI, with a self-test. ADELL ch. 5: one owner per value |
| Views | One named DNS view per plane: **`mgmt`** (prefix `10.255.0.0/16`) and **`data`** (its zones and prefixes come in step c). The planes never route to each other and each has its own servers, so the plane a zone belongs to is explicit |
| Management zones | `mgmt.netops.internal` and `255.10.in-addr.arpa`: SOA MNAME `ns-mgmt-pri` (the hidden primary, never in the NS set, NIST SP 800-81r3 §2.3.2), NS `ns-mgmt-01`, `ns-mgmt-02`, RNAME `hostmaster@mgmt.netops.internal` |
| Records | An A record and its PTR for every device's management address and every service (25 at Phase 5 start). The router certificates already name `<router>.mgmt.netops.internal` (§4.13) |
| PTRs | Created by the seed (DNS Models' auto-create is off), so a rerun corrects them like every other object |
| Timers | TTL and negative-cache minimum 3600 s (NIST §3.7.1: 1800–86400), refresh 3600 s, retry 600 s, expire 2 weeks (RFC 1912 §2.2: 2–4 weeks) |
| SOA serial | BIND's: dynamic updates increment it. Nautobot's field stays 0 and is not compared |
| Servers (management plane) | `ns-mgmt-pri` `.60` (hidden primary), `ns-mgmt-01` `.61`, `ns-mgmt-02` `.62` in `services/compose.yaml`, image `netops-bind:9.20.30` (Alpine 3.24.4, `bind=9.20.30-r0`). At start each reads the plane's rendered intent (`python -m executor dns render mgmt` writes the zone list, primary and secondaries, and each zone's first-start SOA/NS file to `services/dns/rendered/mgmt/`, git-ignored) and refuses to start if its own address has another role. Authoritative only, `recursion no`, queries only from `10.255.0.0/16`, version hidden, query logging to the container log; transfers and updates refused by default |
| TSIG keys | HMAC-SHA256 (RFC 8945), 32 random bytes, made inside the Vault container by `services/vault/load-dns-keys.sh`: `secret/lab/dns/mgmt-xfr` (transfers and NOTIFY) and `mgmt-executor` (updates and the executor's zone reads). AppRole `dns-mgmt-primary` (bound to `.60`) reads both; `dns-mgmt-secondary` (`.61`, `.62`) reads only the transfer key; the executor policy reads only its own. Keys sit in tmpfs (`/run/named`) and the Vault token is revoked at once |
| Servers (data plane) | `dns-dc-ns-01` (hidden primary, `10.0.30.12`), `dns-dc-srv-01` (`10.0.30.10`, dc-core-01) and `dns-dc-srv-02` (`10.0.31.11`, dc-core-02): the same image, as Compose services inside the containerlab nodes' network namespaces (`network_mode: container:clab-netops-ref-<node>`), so they answer on the nodes' data-plane addresses and transfers and NOTIFY run over the data plane (dc-ns-01 to dc-srv-02 crosses the cores). Zones `netops.internal` and one reverse zone per site (`0.10` to `4.10.in-addr.arpa`; br5's comes with the demo). Names: each router's Loopback0 as `<router>`, every other router interface with an address as `<interface>.<router>` (traceroutes read as names), each server's data address; 61 at Phase 5 start. Branch hosts are named by Kea DDNS from their leases (step e) |
| Reaching the data-plane servers (decided 2026-12-05) | The lab host has no route into the data plane (host-LAN rule), so each data-plane server also listens on its node's management address (`10.255.0.12`, `.10`, `.11`), and its query list admits only the lab host there (`10.255.255.254; !10.255.0.0/16; 10.0.0.0/8`, first match wins). Updates and transfers still need the executor's key. The executor finds that address in the name server's Nautobot device (`executor.dns.control_addresses`). Vault AppRoles `dns-data-primary` and `dns-data-secondary` are bound to the same management addresses, which is where the nodes reach Vault from |
| Zone roles | Primary: every zone dynamic, `update-policy` grants the executor key the zone, transfers only with the transfer or executor key, NOTIFY signed to the secondaries. Secondaries: pull from `.60` with the transfer key, serve no transfers (NIST §3.1.1). A zone starts from its rendered file only when the primary's volume has no copy; an existing copy and its journal are kept |
| Proof | `services/tests/check_dns.sh`: health, SOA on all three for every zone, equal serials, NS set = the two secondaries, recursion refused, version hidden, transfers refused without a key and by the secondaries even with one, allowed by the primary with it, unsigned update refused, secondaries keep answering with the primary stopped |
| Publishing | `python -m orchestrator dns [view]`: intent from Nautobot (zones, primary = SOA MNAME, secondaries = NS set) → run records ready → the executor's TSIG key from Vault → lock on the view → the executor reads each zone from the hidden primary by a transfer signed with its key and works out what differs for the types Nautobot owns here (A, PTR, apex NS; other types are left alone and reported; the SOA serial is BIND's) → every add and delete shown, typed run ID → one signed RFC 2136 update per zone (dnspython 2.9.2) → verify until green: the primary's zone equals intent, each secondary's serial equals the primary's, every record answered forward and reverse by both secondaries → **red: the inverse update, proved by reading the zones back to what they held before** → run record (mode `dns`). The zones and their journals live on the name servers' volumes, so a restart keeps them; rerunning the command after any intent change publishes only the difference |

### 5.11 Kea DHCP: the HA pair (step d, decided 2026-12-06)

| Item | Decision |
|---|---|
| Software | **Kea 3.0.3** from Alpine v3.24 (`kea-dhcp4`, `kea-hook-ha`, `kea-hook-lease-cmds`, pinned `3.0.3-r0`), like BIND and rsyslog. ISC's 3.0.4 (2026-07-29) is a maintenance release whose notes name no security fix; CVE-2026-3608 was already fixed in 3.0.3. **No control agent:** it is deprecated in Kea 3.0 and removed in 3.2; each daemon serves its own API (`control-sockets`). `kea-dhcp-ddns` joins in step (e) |
| Where | Compose services inside `dc-srv-01` and `dc-srv-02`'s network namespaces, as the data-plane DNS (§5.2) |
| Configuration | Only from Nautobot: `python -m executor kea render` writes both servers' whole `kea-dhcp4` configuration to `services/kea/rendered/` (git-ignored); the two differ only in the server's own name and API address. Nothing is typed. `[NAF Intent: MUST represent … IP addressing]` ADELL ch. 5: the IPAM owns scopes and allocations |
| Servers | `lab-services` `dhcp.relay.servers`, the two addresses the routers already relay to: the first is the HA **primary** (dc-srv-01, `10.0.30.10`), the second the **standby** (dc-srv-02, `10.0.31.11`). Each must be a server's `eth1` address in Nautobot |
| Subnets | Every `Vlan<vid>` interface of every router whose role is in `dhcp.relay.roles`: exactly the subnets whose gateways relay (32 at Phase 5: 4 branches × 8 VLANs). Subnet ID = site × 1000 + VLAN ID (BR1 VLAN 10 = 1010), stable, so lease files and HA always agree on a subnet. Router option = the SVI's address. Kea listens on `eth1` with UDP sockets (relayed traffic only, Kea ARM 9.2) |
| Pools | Nautobot prefixes of type **pool**, one per branch VLAN: `10.N.vid.128/26` (.128–.191), loaded by the seed. The gateway and every reservation must sit outside them, or the render stops |
| Reservations | Every address a Linux device's interface holds inside a scoped subnet (today each branch host's `eth1.<vid>`, `10.N.vid.10`), keyed by **client identifier** `00` + `<device>/<interface>` in ASCII (RFC 2132 §9.14, type 0). containerlab gives nodes new MAC addresses at every redeploy, so a MAC-keyed reservation would silently stop matching; the host's DHCP client sends the name-based identifier (proven live in step f before anything relies on it). `reservations-out-of-pool` on, `host-reservation-identifiers` client-id only |
| Options and lease | DNS servers = the data-plane view's NS set (the two secondaries), domain = its forward zone (`netops.internal`); lease time `lab-services` `dhcp.lease_seconds` (3600 s; schema 600–86400), renew and rebind at Kea's 50 % / 87.5 % |
| HA | Hot standby, Kea's HA+MT with a **dedicated listener** on each server's data address, port 8005 (a different port from the API, as the Kea ARM requires). **`max-unacked-clients` 0** (amended 2026-12-06, before the first failover test): the standby takes over once the partner stops answering heartbeats for `max-response-delay`, without first waiting for more than Kea's default of 10 unanswered clients, which this lab's 4 branch hosts could never reach. Heartbeat and response-delay timers stay at Kea's defaults (10 s, 60 s) until the failover tests measure them (timeouts from measured runs, §4.7). Leases in memfile on the container's volume |
| TLS and trust | Both listeners are HTTPS with client certificates required. Kea checks only that a client certificate chains to its trust anchor, not whose it is, and every router certificate from `router-mgmt` has client auth, so the lab root can't be the anchor. A **dedicated CA**, Vault mount `pki_kea` (its key generated inside Vault), issues only the two servers' certificates (server and client auth, each other's HA peer) and the executor's client certificate; its CA is the only trust anchor. HTTP basic auth is not added: ISC notes it is not bound to the TLS identity, and the certificate already is the credential. Server keys stay on each container's volume, certificates are issued at every start (as the syslog receivers') |
| API | `https://<management address>:8004/`, the executor only (its client certificate). That is how the executor configures and reads Kea with no route into the data plane (§5.10's rule) |
| Certificate renewal (2026-12-06) | The servers' certificates last 30 days and are reissued at every start, so renewal is a restart. The daily scheduled renewal (§4.13, SA-001 as amended) restarts a server when 10 or fewer days are left (the healthcheck turns red at fewer than 7): standby first, only while both are `hot-standby` and in touch, then waits until the server is healthy and both are `hot-standby` again (about 24 s, measured), and checks the new certificate; a run record per restart. While the primary restarts, new clients wait about 25 s (the standby takes over only after 60 s); clients holding a lease keep it. **Proven 2026-12-06** by a proof run that treated 30 days as due (run records marked `proof`, approved by Tony in the session, not SA-001): `R20261206T121714Z-dc-srv-02-f334` then `R20261206T121733Z-dc-srv-01-7943`, both `renewed`, new serials (`5EF0…1657` → `2A1C…32FF`, `5187…4E43` → `343B…9053`), `check_kea.sh` green afterwards. The first proof (`R20261206T121201Z-dc-srv-02-58a5`) stopped red before the primary: it judged a new certificate by its days left, which read 30.0 on both sides on a day the containers had just been recreated; a new certificate is now proven by its serial |
| Changes after the first start | **Not built yet (open item).** Planned: `python -m orchestrator dhcp`: diff against Kea's running config, typed run ID, `config-test` then `config-set` and `config-write` on the standby, then the primary, verify, the previous configuration back if red, run record. Until it exists, an intent change means `executor kea render`, then `docker compose up -d --force-recreate kea-dc-srv-02` (standby first), then `kea-dc-srv-01`, then `check_kea.sh` (each container reads the rendered file at start; leases survive on the volumes) |
| Done (step d) | `services/tests/check_kea.sh`: both servers healthy (each passed `kea-dhcp4 -T` at start, the config checked with its hook libraries loaded); HA from both sides (roles, `hot-standby`, partner in touch); the API refuses a client without a certificate and one with a lab-CA certificate; br1-host-01, sending the client ID of its Nautobot interface `eth1.10` through br1's relay, gets its reservation `10.1.10.10` from the primary; the lease is on both servers (HA lease update) and a release clears it on both; with the primary stopped the standby goes `partner-down` and gives the same lease; the primary returns and both are `hot-standby` again. The take-over and return times are recorded here and set the failover timers |
| Proven (2026-12-06) | `check_kea.sh` all green (commit `2b1b767`). Take-over measured three times: the standby went `partner-down` **54, 60 and 63 s** after the primary stopped (Kea's defaults: heartbeat 10 s, `max-response-delay` 60 s), and both were `hot-standby` again **23–24 s** after it started (lease sync included). During the take-over window new clients go unanswered; clients holding a lease keep it, since a one-hour lease renews only after 30 minutes. **Timers kept at Kea's defaults (Tony, 2026-12-06, after step f's real-client failover, §5.13):** with clients holding leases, the take-over window delays only new clients; a renewing client was answered by the standby in 3 s; and a `max-response-delay` short enough to matter (under 30 s) would turn each scheduled certificate restart of the primary (about 25 s, §4.13) into a take-over |
| BusyBox `udhcpc` (found 2026-12-06) | With `-q` it quits as soon as the "bound" script has run, before it records the BOUND state, and its release routine sends a RELEASE only from BOUND (or renewing): `-q -R` never releases, it only logs "entering released state" (BusyBox `networking/udhcp/dhcpc.c`). A host releases by running the client without `-q` and stopping it with SIGTERM, with `-R`. The release is a unicast from the leased address, so the host needs that address and a route to the server on the data interface, or it leaves by `eth0` (management). Step (f)'s host clients are written to this |

### 5.12 Kea DDNS: DHCP clients' names (step e, decided 2026-12-06)

| Item | Decision |
|---|---|
| Software | **Kea DHCP-DDNS (D2) 3.0.3** from Alpine v3.24 (`kea-dhcp-ddns=3.0.3-r0`), added to the `netops-kea:3.0.3` image; RFC 2136 updates signed with TSIG (RFC 8945, HMAC-SHA256), RFC 4703 conflict resolution with DHCID records (RFC 4701) |
| Where | **One D2 beside each Kea server**, as its own Compose service in the same node (`d2-dc-srv-01`, `d2-dc-srv-02`), same image with `d2-entrypoint.sh`. Each kea-dhcp4 hands its name-change requests to its own D2 on `127.0.0.1:53001` only: those requests carry no signature, so they never cross a network. Each D2 sends its updates to the data plane's hidden primary (`10.0.30.12`) over the data plane; dc-srv-02's cross the cores. Rejected: one D2 on dc-ns-01 (one point of failure, unsigned requests across the cores) |
| Names | **The server names every client, never the client** (`ddns-replace-client-name: always`, `ddns-override-client-update`, `ddns-override-no-update`), so a host can't claim a router's name. A **reserved** client's name comes from Nautobot, following the router pattern (`vlan10.br1-rtr-01`): `<interface>.<device>`, the interface's dots as hyphens (a dot can't sit inside a label), so `eth1.10` on br1-host-01 is `eth1-10.br1-host-01.netops.internal`; the reservation's `hostname` ends in a dot, so Kea never appends the pool subdomain. A **pool** client is named `<generated_prefix>-<a>-<b>-<c>-<d>.<pool_subdomain>.<zone>` (`dhcp-10-1-10-130.dyn.netops.internal`). Both parts, and the TTL, are intent: `lab-services` `dhcp.ddns` (schema: single labels) |
| TTL | **1800 s** (`dhcp.ddns.ttl_seconds`, schema 1800–86400): NIST SP 800-81r3 §3.7.1's range; Kea's default, a third of the one-hour lease (RFC 4702), would be 1200 s. Names are removed on release and on lease expiry; `ddns-update-on-renew` off |
| Keys | **One per D2:** `secret/lab/dns/data-ddns-dc-srv-01` and `-02` (made inside Vault by `load-dns-keys.sh data` from the rendered key list, never printed or overwritten). AppRoles `ddns-dc-srv-01` / `-02`, each reading only its own key, bound to its node's management address (`10.255.0.10` / `.11`); the hidden primary's policy `dns-data-primary` also reads both, to verify them. Neither the executor nor the collector can read them. BIND's log names which server changed a name, and either key can be revoked alone. In the container the secret sits in tmpfs as D2's `secret-file` (Kea 3.1 refuses an inline secret) |
| One owner per name | `executor.kea.ddns_ownership()` works out, from Nautobot, what DDNS owns in each zone of the data view: **forward**, each reserved device's subdomain (`br1-host-01.netops.internal`) and the pool subdomain (`dyn.netops.internal`), which must hold no Nautobot name or the render stops; **reverse**, each relayed /24's reverse domain (`10.1.10.in-addr.arpa`), minus Nautobot's own names in it (the gateway's PTR). The same list is enforced twice (ADELL ch. 5): **(a)** `executor dns render data` writes `ddns-keys.txt` and a `policy.<zone>` per zone, which the hidden primary places before the executor's grant (BIND: first match wins): the executor is granted Nautobot's names inside a DDNS domain and denied the rest of it; the D2 keys are denied Nautobot's names and granted the domain for A or PTR, and DHCID only; **(b)** `orchestrator dns` sets DDNS-owned records aside: never deleted, never reported as stray, counted in the run record; it refuses to run if Kea's intent can't be read rather than guess. About 6 rules per relayed subnet (refined at build from one rule per pool address, the same protection for Nautobot's names) |
| HA | The server that gives the lease sends the name: in normal running the primary's D2, after a take-over the standby's. An HA lease update to the partner sends nothing, so a name is never sent twice |
| Proof | `services/tests/check_kea.sh` gains the DDNS checks: both D2 healthy; the reservation's name in the rendered config; with the primary's lease, the A, PTR and DHCID records on both secondaries, sent with key `data-ddns-dc-srv-01` (the primary's log); orchestrator dns's read sees Nautobot's records unchanged and the DDNS records set aside; the hidden primary refuses the DDNS key on a router's name and on the gateway's PTR and the executor key on the client's name, and accepts the DDNS key in the pool subdomain (so the refusals are the policy, not a broken key), changing nothing; the release removes the name and PTR from both secondaries; after the take-over the standby's lease brings the name back with key `data-ddns-dc-srv-02`, and its release removes it. `check_vault.py`: neither the executor nor the collector may read a DDNS key |
| Proven (2026-12-06) | `check_kea.sh` all 32 green, `check_vault.py` all green. br1-host-01's lease from the primary put `eth1-10.br1-host-01.netops.internal` A `10.1.10.10`, its PTR and a DHCID on both secondaries **1 s** after the lease, sent with key `data-ddns-dc-srv-01`; the standby, which only received the HA lease update, sent nothing; orchestrator dns's read found Nautobot's records unchanged with 4 DDNS records set aside; the three refusals held and nothing changed; the release removed the name and PTR from both secondaries in **4 s**. With the primary stopped (partner-down after 63 s; take-over now measured 54–63 s over four runs), the standby's lease brought the name back at once, sent with key `data-ddns-dc-srv-02` across the cores, and its release removed it in **3 s**. At build: the hidden primary first failed to start, because a new progress message was written into `named.conf` instead of the log; the entrypoint now prints `named-checkconf`'s reason whenever it refuses a config |

### 5.13 Branch hosts' DHCP clients (step f, decided 2026-12-06)

| Item | Decision |
|---|---|
| Who starts them | **`orchestrator hosts` / `executor hosts`, extended to role `host`** (F1): the same workflow as the DC servers (§5.9), one command for both. The executor (`executor/dhcp_hosts.py`, the only writer) creates each VLAN link, installs the lease script and starts the clients; the orchestrator plans, asks for the typed run ID, verifies and decides any undo. Rejected: a supervisor or containerlab `exec:` lines in the node (a second copy of intent, as §5.9 already decided). `[NAF Executor: MUST be the only component that changes the network]` |
| Intent | Only Nautobot: every interface `eth1.<vid>` whose parent is the host's `eth1`; its one IPv4 address is Kea's reservation (§5.11); the VLAN must be tagged on the router port `eth1` is cabled to, and the router's `Vlan<vid>` SVI is the gateway, in the same subnet; client ID `00` + `<host>/<interface>`; name `<interface>.<host>` (§5.12). The executor **never sets an address**: the lease does, and verification proves it equals the reservation |
| VLANs | **All eight on each branch, 32 clients** (F2): the reason DV-12 made the host a trunk. Every relay, scope, reservation and DDNS name is exercised, and step (g)'s DHCP snooping gets real bindings on every VLAN |
| Client | BusyBox `udhcpc`, one per VLAN, **without `-q`** (§5.11's finding), with `-R` (release on SIGTERM), `-C -x 0x3d:<client ID>`, retries every 10 s while no server answers. Started with `docker exec -d`; its pid in `/run/netops-dhcp/<interface>.pid`. Renews at 50 % (RFC 2131 §4.4.5) |
| Lease script | `executor/files/netops-udhcpc.sh`, installed as `/usr/local/sbin/netops-udhcpc` (checked by SHA-256 against the repo; a different file on a host is a conflict). It only puts the lease's values in place and writes `/run/netops-dhcp/<interface>.lease`, which the executor reads |
| Routing (F3) | **One table per VLAN:** `from <leased address> table 300+<vid>` (priority 300+<vid>; 310–555 for the routed VLANs 10–255, because BusyBox `ip` refuses tables above 1023, found live on 2026-12-06, and 253–255 are the kernel's own) and `10.0.0.0/8 via <that VLAN's gateway>` in that table, so a renew, a release or a ping from VLAN 20's address leaves by VLAN 20 and reaches the router on the right SVI. The main table holds `10.0.0.0/8` via **VLAN 10's** gateway (the lowest VLAN, DATA; named in `/run/netops-dhcp/main`). Every gateway comes from the lease's router option. **Never a default route through the data plane**; the management default via eth0 is never touched (host-LAN rule). Chosen over one route via VLAN 10, which would carry every VLAN's traffic in by VLAN 10's SVI (accepted only because cEOS has no anti-spoofing, DV-6) and mislead step (g)'s snooping evidence. Proven read-only first: BusyBox `ip rule` works on the Alpine hosts (2026-12-06). **First live run** (`R20261206T131611Z-br1-host-01-af0f`): all 8 leases were the reservations from the primary, but tables 1030–1200 were refused, so VLANs 30–200 had no rule or table route; verify stayed red and the run took everything back, as designed. Reproduced in a namespace with BusyBox 1.36 (1023 accepted, 1024 refused); tables moved to 300+<vid> and the offline test's stand-in `ip` now refuses tables above 1023 |
| Conflicts | Nothing changed, a person decides: an address on `eth1` itself, a VLAN link on `eth1` that intent doesn't list, an address on a VLAN with no client of ours, a lease script that differs from the repo's, another main-route interface, a default route through `eth1` |
| Verify (F4) | Per VLAN: client running, lease = Nautobot's reservation and router = Nautobot's gateway, the rule and table route present, the gateway answers a ping **from that VLAN's address**, the name and PTR answer on **both** data-plane secondaries. Also the main route and the management default route unchanged; then the host reaches every other node in the run. A host that can't be read, or a secondary that doesn't answer, is grey, never green. Verify window **90 s** for a run with branch hosts (8 leases through a relay, about 1 s each in step d, plus DDNS); red at the end means the undo: each client is stopped with SIGTERM (it releases, so DDNS removes its name), the links, marker and script removed, proved by reading the host again |
| After a restart | A node restart loses the links and clients, as the servers lose their addresses: `executor hosts --check`, then `orchestrator hosts` (§5.9's runbook, unchanged). Kea keeps the lease until it expires; the client ID brings the same reservation back |
| Failover with real clients (F5) | With all 32 leases held, stop the primary: (1) every lease and name survives the take-over, clients keep their addresses; (2) a client that releases and asks again during partner-down gets its reservation from the standby, its name sent with the standby's key; (3) after the primary returns, both are `hot-standby` and both hold all 32 leases. Measured, not assumed: what a forced renew (SIGUSR1) does while the primary is down, since `udhcpc` renews by unicast to the primary's address, not through the relay. The results settle the Kea failover timers (§5.11) |
| Pool clients (F6) | No permanent pool client. `check_kea.sh` gains one temporary client with an unknown client ID: an address in `.128–.191`, the name `dhcp-<a-b-c-d>.dyn.<zone>`, both gone on release |
| Proof | `services/tests/check_kea.sh` (from piece 2) works through br1-host-01's **own** client on `eth1.10` instead of a test link (Linux allows one VLAN 10 link per parent, and the reservation is the host's): SIGUSR2 releases (lease gone from both servers, name and PTR from both secondaries), SIGUSR1 asks again (the reservation from the primary, DDNS with the primary's key); the DDNS and update-policy checks as before; the temporary pool client (F6) as its own `udhcpc` on `eth1.10` with client ID `00` + `check-kea/pool`, its address a `/32` with a rule into VLAN 10's table at priority 299 only while it holds the lease; then the real-client failover (F5): br1-host-01 released, the primary stopped, the other 31 branch-host VLANs still green (lease = reservation, rule, routes, name and PTR on both secondaries), br1-host-01's lease and name from the standby (its key), a forced renew on br2-host-01 `eth1.10` timed until the standby answers, the primary back, both servers holding all 32 reservations, all 32 VLANs green. It ends with every host client bound. `executor hosts --check` proves the hosts on their own |
| Proven (2026-12-06) | `orchestrator hosts br1-host-01` (`R20261206T135949Z-br1-host-01-d5bc`), then br2–br4 in one run (`R20261206T140412Z-hosts-5152`): `applied`; `executor hosts --check` green on all 7 nodes (each branch host: 8 leases = reservations, 8 gateways from their own VLAN's address, 8 names and PTRs on both secondaries). `check_kea.sh` all **40** green: the host's release cleared the lease on both servers and the name in 7 s; asked again, the reservation from the primary, named 2 s later; 128 DDNS records (32 clients × A, PTR, two DHCID) set aside by orchestrator dns's read; the pool client got `10.1.10.128` and `dhcp-10-1-10-128.dyn.netops.internal` (4 s), both gone on release; failover: partner-down **64 s** after the primary stopped (54–64 s over five runs), **31 of 31** other VLANs kept address and name meanwhile, br1-host-01's lease and name from the standby (its key), a forced renew on br2-host-01 answered by the standby in **3 s** (one unicast try to the primary, then a broadcast through the relay), both `hot-standby` **24 s** after the primary started, both holding all 32 reservations, 32 of 32 VLANs green. So with clients holding leases, the take-over window costs only new clients, and only until partner-down; the Kea timers stay at their defaults (§5.11, decided from these numbers) |
| Server identifier after a take-over (found 2026-12-06) | A client sends its renewals and its release by **unicast to the server that gave its lease** (the server identifier, option 54; RFC 2131 §4.4.5). A client that got or renewed a lease from the standby during a take-over keeps the standby as its server after the primary returns, and **in hot-standby the standby answers nothing**: its renewals go unanswered until the rebind time (87.5 %, about 52 minutes into a one-hour lease), when it broadcasts through the relay and the primary answers, so the lease survives, late; its **release is lost**, so the lease and its DDNS name stay until the lease expires. Found when `check_kea.sh` started with br1-host-01's lease from the standby (left by the previous run's take-over): the release was ignored, and the primary, asked again, had no name to send (3 checks red, not a fault of the pair). `check_kea.sh` now starts and ends with its clients on the primary (release, then a fresh request, which is a broadcast the primary answers), 43 checks, all green. The remedy is the relay's **server identifier override** (RFC 5107, option 82 sub-option 11, which Kea honours): the relay names its own address as the server, so renewals and releases go to the router, which relays them to both servers. **cEOS 4.34.0F refuses it** (`ip dhcp relay information option server-id-override`: "Invalid input", in a session never committed on br1, 2026-12-06; in ipSpace's vEOS lab Arista sent sub-option 11 only with VRF-aware relay, and these relays are in the default VRF). **Recorded limit:** after a failback no lease or name is lost; renewals come at the rebind time, and a release sent to the standby is lost, so that lease and name stay until expiry. `check_kea.sh` keeps its clients on the primary |

### 5.14 Router push round: snooping, DNS client, key rotation (step g, decided 2026-12-06)

| Item | Decision |
|---|---|
| What the round carries | One push of every router from intent: DHCP snooping on the branch gateways (§5.8, proven), the DNS client lines and `logging format hostname fqdn` (`dns.enabled: true`), and the new TACACS+ and NTP keys. BGP MD5 keys rotate in their own later step (each AS key is shared by a branch and both cores, and a one-sided change ends the session at the 180 s hold timer: an ordered window, designed separately: §5.15) |
| Why rotate | The live TACACS+, NTP and BGP keys left the NUC in session 14 (`candidate_check.py`'s first-push preview, fixed in `bc9f762`); decided 2026-12-05 (§5.9) |
| TACACS+ overlap | tac_plus-ng accepts several keys per device ("Multiple keys may be set, making key migration from one key to another pretty easy", its documentation); the old one as `key warn`, so every login that still uses it is logged. `services/.env`: `TACACS_KEY` the new key, `TACACS_KEY_OLD` the previous one during the round only (the entrypoint renders the second line only when it is set, and refuses it equal to the new key). The executor logs in through TACACS+ throughout: before its commit a router signs with the old key, after it with the new one, and the servers accept both |
| NTP overlap | chrony reads several keys from its key file, one per ID. The new key is **ID 2** (`NTP_KEY_ID`, and `lab-services` `ntp.key_id: 2` for the routers), the previous one stays ID 1 (`NTP_KEY_OLD`, `NTP_KEY_OLD_ID`) during the round, so a router on either key keeps syncing. The entrypoint refuses equal IDs or keys and anything but 1-20 letters and digits (ntpd's limit). `check_ntp.sh` asks with the current key under its ID, the previous key while it is set, and a wrong one |
| Order | (1) new keys into `services/.env` and Vault (`load-secrets.sh`; Golden Config renders the new values at each push), servers recreated with both keys, `check_tacacs.py`, `check_ntp.sh` (both keys answered), `check_postprocessing.py`; (2) the context commit: `dns.enabled: true`, `ntp.key_id: 2`, then Nautobot sync, fixtures, goldens (two-step rule, session 14); (3) the push round: br1 (after a rehearsal: templates and verification changed), br2-br4, dc-core-02, dc-core-01 (no rehearsal, abort drift); (4) the `*_OLD` values removed and the servers recreated, after which every router must still log in and sync on the new keys alone |
| Verify gains DNS | Once `dns.enabled` is on, each push verifies that the router resolves its own `<router>.mgmt.netops.internal` to its management address through the management name servers (a ping in VRF MGMT names the address it resolved). That proves the lookup end to end, including the control-plane ACL letting the replies in; a wrong address or "unknown host" is red, no answer grey, both block |
| Proven (2026-12-06) | Servers on both keys first: `check_tacacs.py` on the new key, `check_ntp.sh` with key 2 and the previous key 1 both answered, Golden Config resolving the new Vault versions (6 of 6), and br1, still on the old key, logged in as `svc-executor`. Rehearsal on br1 (`R20261206T151151Z-br1-rtr-01-f8f9`): verify green including **`dns`** (`br1-rtr-01.mgmt.netops.internal` resolves to `10.255.1.1`), NTP synchronised on key 2, TACACS+ at privilege 15 on the new key; rolled back with no Management0 drift. Then one push each, all `confirmed`: br1 `R20261206T151312Z-…-8353`, br2 `R…151339Z-…-a435`, br3 `R…151527Z-…-06f9`, br4 `R…151609Z-…-821e` (+13 −5: snooping, DNS, FQDN logging, keys), dc-core-02 `R…151635Z-…-352c`, dc-core-01 `R…151702Z-…-26ac` (+10 −5, no snooping). Then the `*_OLD` values were removed and the servers recreated: one TACACS+ key and one NTP key (ID 2) each, `check_ntp.sh` green, and **all six routers logged in through TACACS+ as `svc-executor` afterwards** (`executor diff`, only re-encoded type-7 key lines), which is the proof that no router still needed an old key. tac_plus-ng's own old-key warning was not identified in its log: a search for "warn" found only command accounting (`maximum-routes … warning-limit`). Found on the way: `check_ntp.sh` and the clock watch both probe from `10.255.100.99`, so a run at minute 04/19/34/49 can collide ("Address already in use"); rerun a minute later. BGP MD5 keys still to rotate, in their own step |


### 5.15 BGP MD5 key rotation (decided 2026-12-06)

| Item | Decision |
|---|---|
| Why | The live BGP keys left the NUC in session 14, with the TACACS+ and NTP keys (§5.9); those two were rotated in §5.14. as65005 was never rendered on a router, so it never left the NUC: **not rotated** (K5) |
| What a key touches | One Vault secret per peer AS (`secret/lab/bgp/as650NN`, docs/03 §5), rendered into one `neighbor … password` line on every router that peers with that AS: a branch key on the branch and both cores (2 sessions), the core key on both cores (the iBGP session) |
| No overlap | EOS has one MD5 key per neighbor; its key lifetimes and rollover are TCP-AO's `session shared-secret profile`, which this kernel lacks (DV-1), and TCP MD5 (RFC 2385) has no rollover. So the TACACS+/NTP overlap can't be repeated. A one-sided change ends the session at the hold timer: **180 s** eBGP, **9 s** iBGP (docs/03 §8 "Wrong MD5 key"). Separate pushes, each with its own typed approval, can't land inside 9 s, and the iBGP link carries Kea HA, DNS transfers and dc-srv-02's DDNS updates |
| Mode (K1) | **`python -m orchestrator rekey <asn>`**: one run and one approval per AS. Pre-check on every router holding the key; the executor loads each one's full-replace candidate and shows the diff, which must hold only that AS's `password` lines (plus the known re-encoded type-7 lines; anything else stops the run); one typed run ID; the timed commits **back to back** (branch, dc-core-02, dc-core-01), so each session is mismatched for well under a second. The executor stays the only writer; the orchestrator owns the order, the verify and the rollback (§4.7). `[NAF Orchestration: SHOULD support rollback]` (all or none, K3) |
| Verify (K2) | Established right after the commit proves nothing (a wrong key holds the session until the hold timer). So verify waits until **hold time + 20 s after the last commit**, and passes only if each session stayed Established with the same up/down time (within 1 s: EOS reports it as a float) and its received-message count rose on both ends. The usual checks (TACACS+, NTP, syslog, DNS, ports) run too. **Commit timer 240 s in this mode** for an eBGP AS (more than 180 + 20 + the confirm margin); the 120 s timer stays for pushes |
| Rollback (K3) | All or none: anything red rolls back every router of the run, back to back. Then Tony sets the Vault secret back (`vault kv rollback`, admin login): the executor's policy can't write Vault, and stays that way. A rollback is an abort of a committed timed session, so dc-core-01 or br4 may lose Management0's `no lldp` lines (abort drift, §4.11): a push restores them |
| New key (K4) | `services/vault/load-bgp-keys.sh --rotate as650NN`: a new version of the secret, made inside the Vault container, never printed, just before that AS's run, **one AS at a time** (the cores hold every key: a second rotated key lands in each core's diff, so `--rotate` refuses while another AS's rotation is pending). Until the run confirms, no other push may touch those routers (it would carry the new key to one end): the rekey run takes every router's lock. The daily certificate renewal pushes no config. **And `orchestrator push` refuses any diff that changes an existing BGP key** (a `-`/`+` pair of `neighbor … password` lines; a new neighbor's first key is not a change), naming `orchestrator rekey`; `push --bgp-key` lets one through only to repair a router a rekey left on the old key (a failed confirm), and the run record keeps the override |
| Order (K5) | as65001 first (br1, the proof AS), then as65002, as65003, as65004, then as65000 (the cores' iBGP) |
| Built (2026-12-06) | `orchestrator/rekey.py` (the run), `orchestrator/keydiff.py` (key changes and the scope check, read from the redacted EOS session diff), the push guard in `orchestrator/workflow.py`, `load-bgp-keys.sh --rotate`. Offline: `tests/orchestrator/test_rekey.py`, 22 tests: who holds a key comes from the real fixtures; a confirmed run commits back to back and confirms no earlier than hold + 20 s; no change, a diff outside the keys, a key changing on one end, a wrong run ID, a router not Active, a session down before, a lock: nothing committed; a session re-established in the watch, too few messages, a red verify, a failed commit: every committed router rolled back, back to back, with the Vault note; a failed confirm names `--bgp-key`; push refuses a key change. Breaking the watch's two checks on purpose fails exactly the two tests that cover them. 369 offline tests |
| Done (2026-12-06) | All five live keys rotated, one AS per run, each `confirmed` with every session end held through its hold time and no reset: as65001 `R20261206T185109Z-as65001-cb57` (commits 1.158 s apart; +4 messages on each of 4 ends, 20 reads), as65002 `R…185925Z-as65002-3cf1` (1.117 s), as65003 `R…190417Z-as65003-89dd` (1.09 s), as65004 `R…191108Z-as65004-3ba4` (1.108 s; no Management0 drift on br4), as65000 `R…191626Z-as65000-02f2` (2 routers, 0.557 s, hold 9 s, timer 120 s). Afterwards `executor diff` on all six: no `router bgp` section anywhere (Vault and every router agree), only the re-encoded TACACS+/NTP lines. Vault: as65001 and as65002 at version 2, as65003, as65004 and as65000 at version 4. **Found on the way:** (1) the first live run (`R…184744Z-as65001-d6cc`) refused br1's own key lines: the diff the executor keeps marks context lines with one leading space (` router bgp 65001`), which the parser took for a child line; fixed in `3eacc94`, nothing committed. (2) Four keys were rotated in Vault at once (Claude's advice): the cores hold every AS's key, so each core's diff held all four and every rekey refused (the guard working); three keys were set back (`vault kv rollback -version=1`) and the rest done **one AS at a time**, which `--rotate` now enforces with a marker per AS (`~/.local/state/netops-lab/bgp-rotation/`, cleared by a `confirmed` or `no change` rekey) |
| Proven first (K6) | **Passed 2026-12-06**, `tests/ceos/bgp_fault_check.py rekey` (docs/03 §8): a new key on br1 and dc-core-02 0.247 s apart, no reset; Established 202 s past the change with the same up/down time, +4 messages each way; the rollback to the real key, 0.623 s apart, the same |


### 5.16 RADIUS over TLS and 802.1X with EAP-TLS (step h, decided 2026-12-06)

| Item | Decision |
|---|---|
| Software (R1) | **FreeRADIUS 3.2.11, built from the release tag** `release_3_2_11` (commit `6f62142`), as TACACS+ was: Alpine v3.24 ships only 3.0.27, from the 3.0 branch FreeRADIUS is ending (3.0.28 "likely to be the last release", its 3.2.10 announcement). FreeRADIUS does both halves: RADIUS over TLS (RFC 6614) and EAP-TLS. The hosts' supplicant and the check script's test client: `wpa_supplicant` 2.11-r4 from Alpine v3.24 (it ships `/sbin/eapol_test`) |
| Servers (R2) | `radius-01` `10.255.100.81`, `radius-02` `.82`, Compose services on `netops-mgmt`, image `netops-radius:3.2.11`. A new 30-day certificate from Vault at every start, healthcheck red under 7 days (the syslog pattern). **TLS only on TCP 2083**; no RADIUS over UDP on the network (not exposed to Blast-RADIUS, CVE-2024-3596). One UDP listener on `127.0.0.1` only, for the check script's `eapol_test` inside the container |
| RADIUS over TLS clients (R3) | Only the routers' management addresses (from Nautobot); a client certificate must chain to the lab root and name that router (`<router>.mgmt.netops.internal`). The servers' certificate: `pki_int`, role **`radius-server`** (server auth, the two names and their addresses). The routers already hold client-auth certificates (`router-mgmt`) |
| EAP-TLS trust (R4) | A **dedicated CA, `pki_8021x`** (key inside Vault, RSA 3072, 5 years), the only CA FreeRADIUS's EAP module trusts: every router certificate chains to the lab root with client auth, so a lab-root anchor would let a router certificate pass 802.1X (the Kea lesson, §5.11). Role **`host-8021x`**: sign only, `br*-host-01.netops.internal`, client auth only, 30 days; the key is made on the host and never leaves it. FreeRADIUS also requires the certificate's name to equal the EAP identity and the host to be one of Nautobot's `host` devices |
| Supplicant (R5; how, S1-S4 decided 2026-12-06) | `wpa_supplicant` (wired driver) on each branch host's `eth1`, in a **sidecar** per host: Compose `supplicant-brN-host-01` with `network_mode: container:clab-netops-ref-brN-host-01` (the BIND and Kea pattern), image `netops-supplicant:2.11` (Alpine 3.24.4, `wpa_supplicant=2.11-r4`, `openssl`), `NET_ADMIN` for the PAE multicast group. The key is made in the sidecar and kept on its volume; the sidecar has no Vault access (S1). Certificates go through **`orchestrator supplicants`** (CSR made in the sidecar, name checked against Nautobot, signed through `pki_8021x/sign/host-8021x`, installed with the previous one kept for the undo, `wpa_cli reconfigure`; typed run ID; verify; undo; run record) and are read by `executor supplicants --check` (S2). It verifies the server by its exact names (`domain_match` = radius-01 and radius-02 `.mgmt.netops.internal`) against the lab root; a list of two names, and a refusal of any other name, proven with `eapol_test` against the workspace FreeRADIUS. The power-loss runbook recreates the sidecars (S3); renewal in h7 (S4). `eth1` is the trunk (DV-12): one authentication authorises the port, and the 8 VLAN links share `eth1`'s MAC, so `host-mode single-host` holds |
| Router lines (R6) | Branch routers only, behind `dot1x.enabled` in `lab-services` (two-step rule): `radius-server host … vrf MGMT tls ssl-profile LAB-RADIUS` ×2, server group `LAB-RADIUS` with members `server <ip> vrf MGMT tls` (proven in h5; EOS also accepts them without `tls`), `ip radius vrf MGMT source-interface Management0`, `aaa authentication dot1x default group LAB-RADIUS`, `dot1x system-auth-control`; on Ethernet3 the STIG's port lines (`pae authenticator`, `port-control auto`, `reauthentication`, `host-mode single-host`, `timeout quiet-period 10`, ARST-L2-000020); `logging level DOT1X informational`; SSL profile `LAB-RADIUS` (the router's certificate, lab-root trust; its own profile so each service's trust reads on its own) |
| Proof first (R7; done, see Proven h5) | A live proof script (as `snooping_check.py`), every router change an aborted timed commit, on **br3** (never shown the abort drift): the host with its certificate is authorised and its 8 VLANs pass traffic; with the supplicant stopped the port is unauthorised and traffic is blocked; a router's certificate is refused; each RADIUS server alone is enough; both down, measured. **Open until then: whether cEOS blocks an unauthorised port at all** (accepted is not working); if it does not, a recorded deviation (as DV-11) |
| Both servers down (R8, decided 2026-12-06) | **Fail closed**, which is what cEOS does with the R6 lines as they are (h5, case 5): an authorised host keeps its traffic until its next re-authentication, then is blocked about 53 s later (the router tries both servers); a new authentication cannot succeed; recovery 26 s after the servers return. No `aaa unresponsive` action (it would let traffic through when no server answers: weaker than the STIG's CAT I intent, and not proven on cEOS) |
| Re-authentication period (R11, decided 2026-12-06) | **EOS default, 3600 s; no `dot1x timeout reauth-period` line.** The STIG's fix text asks for `dot1x reauthentication` and sets no period. The period decides two things (h5, measured at 60 s): how long a full RADIUS outage takes to block hosts already connected (period + ~50 s) and how long a port stays open after a host disappears without EAPOL-Logoff (period + ~30 s). At 3600 s a double outage gives connected hosts up to an hour; the host ports are containers that never unplug |
| Renewal (R9; built in h7, below) | The servers renew by restart (the syslog pattern), the hosts' certificates (30 days) by the executor; both join the scheduled renewal with an SA-001 amendment, the last piece of step (h) |
| Built (h3, 2026-12-06) | `services/radius/` (Dockerfile, `radiusd.conf`, entrypoint), Compose `radius-01/02`, `python -m executor radius render` (clients = every router's management address, hosts = every `host` device; names and addresses checked before writing), `executor.vault.sign_host_csr`, `radius-01/02` in the seed's `services` (IPAM, A and PTR, published by `orchestrator dns mgmt`, run `R20261206T194814Z-dns-mgmt-3701`). **Config proven before the image existed**, against FreeRADIUS 3.2.11 built from the same commit in Claude's workspace: EAP-TLS good host accepted; a lab-CA certificate refused (`unable to get local issuer certificate`); an identity not in Nautobot refused before TLS (`not a host in Nautobot`); a certificate naming another host refused (`check_cert_cn`); no certificate refused. RADIUS/TLS: a router's certificate from its own address gets an Access-Challenge, another router's certificate on that address an Access-Reject (`client certificate does not name this client`, policy `check_radsec_client` on `%{listen:TLS-Client-Cert-Common-Name}`). **Live: `services/tests/check_radius.py` 22 of 22** (both servers healthy; served certificate chains to the lab root with name and address; a non-router address refused; the five EAP-TLS cases on each server alone; each result logged under its identity). **Found on the way:** (1) FreeRADIUS 3.2 needs threading for TLS sockets, so `radiusd -X` refuses; debug with `-fxx -l stdout`. (2) `reject` and `ok` are `always` module instances, not keywords (defined in `radiusd.conf`). (3) The first image build stopped in `make install`, which bootstraps sample certificates with the `openssl` command (added to the build stage); configure also turned a developer build on by itself when it found `.git`, now `--disable-developer`. (4) FreeRADIUS drops an unknown client's TCP connection before TLS, so only a router sees the certificate on the wire (step h5). (5) `docker logs --since` reads a time without a zone as local time: the check uses UTC with `Z` |
| Built (h4, 2026-12-06) | `services/supplicant/` (Dockerfile, entrypoint), the four sidecars in Compose, `executor/supplicants.py` (read: certificate and the key's **public** half only; checks: names the host, signed by the 802.1X CA by signature, more than 10 days left, matches the key; wpa_supplicant running; the 802.1X state shown, not required until h6), `orchestrator/supplicants.py`, `executor.vault.ca_pem`; 23 offline tests with real certificates (a same-name CA with another key is caught only by the signature). **Found live:** the first run (`R20261206T201252Z-supplicants-fe7f`) installed four good certificates and rolled them back, correctly on what it read: wpa_supplicant read as not running for the whole window although its log shows it started one second after each certificate. Vault returns the certificate PEM **without a final newline**, so `cat host.crt` left the line open and the read's next section marker was glued to `-----END CERTIFICATE-----`; the status lines were taken for certificate text. Fixed three ways: each section of the read starts on a fresh line, the installed file ends with a newline, and running means the process exists (`wpa_cli`'s answer is only shown). The test sidecar now prints exactly what the shell prints, so the old read fails a test. The verify window went from 30 s to 60 s (a round over four DHCP hosts takes about 11 s) |
| Proven (h5, 2026-12-06) | `tests/ceos/dot1x_syntax_check.sh` (read-only: every R6 line, the `LAB-RADIUS` profile and both member forms accepted, running config unchanged) and `tests/ceos/dot1x_check.py` on **br3**, all of R6 plus `reauth-period 60` (proof only) in one EOS timed commit, aborted at the end. **Run 2 PASS:** (1) authorised in 4.3 s, Login OK on radius-01 from client br3-rtr-01 (RadSec), router `Port status: Authorized`, 8/8 VLANs; (2a) EAPOL-Logoff: blocked 0/8 in 17 s; (2b) sidecar stopped, no logoff: blocked 0/8 in 92 s, at the next re-authentication; (3) back in 4.2 s; (4) radius-01 alone 4.2 s, radius-02 alone 22.8 s (the router waits out radius-01 first); (5) both down, measured (R8). Afterwards br3's running and startup config hashes as before, no session pending, both servers running, both host checks green. **cEOS 4.34.0F enforces 802.1X**: R7's open question closed, no deviation. **Found:** (1) wpa_supplicant (wired driver) sends no EAPOL-Logoff when it exits, so a stopped supplicant is only noticed at re-authentication (run 1's case 2 waited 30 s and wrongly failed); (2) `show dot1x interface … details` carries the setting "Unauthorized access VLAN egress", so the port state must be read from its `Port status:` line (run 1's parser did not) |
| Built (h6, step one: lines, flag off) | `dot1x` in `lab-services` (`enabled: false`, roles `branch-router`, port peers `host`, the two servers, group and SSL profile `LAB-RADIUS`, trust `lab-root.crt`, quiet period 10) and its schema; the templates: `logging level DOT1X` (logging.j2), SSL profile `LAB-RADIUS` (mgmt.j2), the RADIUS hosts and group, `aaa authentication dot1x`, `ip radius … source-interface` and `dot1x system-auth-control` (aaa.j2, two new macros), the five port lines on host ports (interfaces.j2). **Every line placed where EOS writes it**, captured by `tests/ceos/dot1x_order.sh` on br3 (aborted session, running config unchanged): the flag-on render of br3 equals that order line for line. Compliance: `radius-server`, `ip radius` and `dot1x` join the `aaa` feature. With the flag off every golden config is unchanged; the six fixtures carry the new context in Nautobot's export format (a re-export after the Git sync must show no diff) |
| Push verification (h6, P1-P4, decided 2026-12-06) | Every push now checks what hangs off the router before it confirms (`orchestrator/hostcheck.py`, replacing the grey "hosts reach gateway: not applicable until Phase 5"): **P1** every DC server and branch host cabled to an edge port holds its data-plane intent and reaches its gateway, with the executor's own host checks (a branch host: every VLAN, its names on both secondaries); **P2** on a router that runs 802.1X, each such host's supplicant is AUTHENTICATED and the router's `Port status` on that port is Authorized. All blocking, unknown grey: a push that strands a host is not confirmed and EOS's timer rolls it back. **P3** the flag in its own commit (golden diff: the R6 lines on br1-br4 only), then one push per branch router: br3, br1, br2, br4. **P4** commit timer unchanged (120 s leaves verify ~90 s; authentication took 4-23 s in h5) |
| Done (h6, 2026-12-06) | The verification change `4bf12fd`; the flag `cfa2d19` (each branch golden config +25 lines, the cores unchanged; the re-export matched the hand-made fixtures). Golden Config's intended job then rerun (`golden_config.py --run`: 6 of 6 identical to `tests/expected/`). **Push round, every run confirmed at the first attempt, each diff exactly the R6 lines plus re-encoded keys:** br3 `R20261206T223945Z-br3-rtr-01-2762` (verify 2 rounds, 17.8 s: br3-host-01 on all 8 VLANs and names, supplicant AUTHENTICATED, Ethernet3 Authorized), br1 `R20261206T224154Z-br1-rtr-01-bfa6`, br2 `R20261206T224301Z-br2-rtr-01-e3bf`, br4 `R20261206T224402Z-br4-rtr-01-706b`. **Found:** the push renders from Golden Config's STORED intended config, so after a context or template change the intended job must run before a push (the first `executor diff br3` showed only re-encoded keys); runbook below |
| Renewal design (h7, E1-E7, decided 2026-12-06) | **E1** SA-001 amended with two groups: `radius_servers` (restart when due, one at a time, radius-02 first, only while the other is healthy, Vault unsealed) and `hosts_8021x` (renew when due with the **same key**, one host at a time, only once both RADIUS servers are green in the same run and the host is AUTHENTICATED with its port Authorized; never early, never a certificate with any other problem, never a host whose router does not enforce 802.1X). **E2** `renew --scheduled` order: routers → syslog receivers → Kea pair → RADIUS servers → hosts (the servers check the routers' certificates; the hosts need a server); each group stops at its first result that is not green, and hosts are not tried unless both servers are green. **E3** a RADIUS renewal is done when the server is healthy, its certificate (`leaf.pem`) has a **new serial**, and one EAP-TLS login against that server alone succeeds with the new certificate **presented** (`eapol_test -o` saves what radiusd served; the certificate that names the server is compared, a chain may come in any order). Changed from the proposal: port 2083 cannot show the certificate from the lab host, because FreeRADIUS drops a non-router's connection before TLS (as check_radius.py found); the EAP session uses the same `server-chain.pem`. The probe uses a throwaway 1-hour 802.1X certificate for a Nautobot host's identity (check_radius.py's way), written only into the container's `/tmp` and removed. **E4** a host renewal is done when the certificate has a new serial, the host is AUTHENTICATED, the router's `Port status` is Authorized, a RADIUS `Login OK` for the host appears since the install, and the data plane is no worse; else the previous certificate (about 10 days left) goes back and is proved. After the install wpa_supplicant is told `reconfigure` then `reauthenticate`, so the new certificate is used at once, not at the next re-authentication (3600 s, R11). **E5** `executor supplicants --check` and the supplicants run's verify now block on the 802.1X state where the host's router enforces it (dot1x enabled, router role in `dot1x.roles`, `host` in `port_peer_roles`, router Active): AUTHENTICATED and the router's port Authorized, unknown grey; elsewhere it is only shown. **E6** live proof before the timer uses the amendment, with a typed run ID: `orchestrator renew radius-02 --early`, then `radius-01`, then `tests/ceos/dot1x_renew_check.py br3-host-01` (pings on all 8 VLANs through `orchestrator supplicants --early br3-host-01`, to measure any traffic gap). **E7** `status.json` entry for step (h), FreeRADIUS and wpa_supplicant credited, the healthcheck comments point at the renewal |
| Built (h7, 2026-12-06) | `executor/radius.py` (health, `leaf_serial`, `eap_probe`, `logins_since`); `executor/supplicants.py` (`enforcement`, `router_port`, `dot1x_state`, `port_status` shared with push verification, `serial`, `days_left`, `plan(early=)`, reconfigure + reauthenticate, the 802.1X checks blocking where enforced); `orchestrator/supplicants.py` (`--early`, the standing approval, renewal pre-conditions, new-serial and RADIUS-login checks, verify window 90 s); `orchestrator/scheduled.py` (`renew_radius`, `host_days`, `renew_host`, steps 7 and 8); `orchestrator/standing.py` scope and `approvals/certificate-renewal.yml` amended; `orchestrator renew radius-0N --early`; `tests/ceos/dot1x_renew_check.py`. Offline tests cover the order, refusals, red results and the undo. Live proof: see the handover |
| Proven (h7, 2026-12-06, E6) | With typed run IDs: `orchestrator renew radius-02 --early` (`R20261207T000104Z-radius-02-61b7`, serial `128D…6D5B` → `3838…EE6C`) and `radius-01 --early` (`R20261207T001138Z-radius-01-d27c`, `1F52…D316` → `247F…58D5`): each green only after the other was healthy, a new serial, and an EAP-TLS login against that server alone presenting the new certificate. `tests/ceos/dot1x_renew_check.py br3-host-01` (`R20261207T001600Z-br3-host-01-692b`): early renewal applied in 30.5 s of the window (verify 2 rounds, 15 s): new serial (`65DE…3CEE` → `78A6…207A`), AUTHENTICATED, br3-rtr-01 Ethernet3 Authorized, Login OK on radius-01 since the install, data plane as before; **pings every 0.2 s on all 8 VLANs for 150 s: 750/750 on each, 0 lost: renewing a host's certificate (reconfigure + reauthenticate) does not interrupt its traffic.** `executor supplicants --check` live with E5: 4 green, each reading its router's port status over eAPI. The scheduled run uses the amendment from its next run (SA-001 commit `2f27ed7`) |
| Order (R10) | h1 package check (done 2026-12-06) → h2 Vault (`pki_8021x`, roles, AppRole `radius`; root ceremony) → h3 servers and `check_radius.sh` → h4 host certificates and supplicants (routers not enforcing: no traffic change) → h5 the live proof on br3, then R8 → h6 templates and the branch push round → h7 renewal and SA-001 |

---

## 6. Decisions settled with this document

| # | Decision | Settled |
|---|---|---|
| 1 | Second server segment for dc-srv-02 | VLAN 31 SERVERS2 (`10.0.31.0/24`) on dc-core-02 |
| 2 | Orchestrator tooling | v1: a small Python package over Nornir. Prefect (MNO ch. 12) considered for v2 |
| 3 | Secrets into rendered config | Golden Config postprocessing (`render_secrets`) resolving through the Vault provider (§4.2) |
| 4 | Credit | All sources are credited publicly, including SIF, ADELL and BYERS (`ACKNOWLEDGMENTS.md`) |

## 7. Records to update when this is approved

- Handover §3 (decisions), §4 (phases), §7 (versions), §10 (start point)
- `status.json` and the landing page (eight phases)
- `01-topology.md`, `standards/versions.md`, `00-design-references.md` (add NAF, NIST-DNS, STIG, RFCs, SIF, ADELL)
