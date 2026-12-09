# Runbook

How to build the lab, start it, recover it, check it and run its routine operations.
Each section names the design doc that holds the decisions and the detail; this page
holds the order. Commands run from the repository's top folder unless a block `cd`s
somewhere first.

Contents: [1 Before you start](#1-before-you-start) ·
[2 First build](#2-first-build-in-the-order-the-lab-was-built) ·
[3 Daily start and stop](#3-daily-start-and-stop) ·
[4 After a power loss](#4-after-a-power-loss) ·
[5 Health checks](#5-health-checks) ·
[6 Routine operations](#6-routine-operations) ·
[7 Credentials and rotation](#7-credentials-and-rotation) ·
[8 Rules that keep the lab safe](#8-rules-that-keep-the-lab-safe) ·
[9 Alerts](#9-alerts)

## 1. Before you start

- Requirements, the host clock and the cEOS image: [README, Run it](../README.md#run-it).
  Check the clock before any push, topology run or wave:
  `sh services/tests/check_host_clock.sh` (PASS under 0.128 s).
- **Written for this lab's host.** The systemd units in `ops/systemd/` name the user,
  home folder and repository path of the machine the lab was built on, and the scripts
  that leave a report file write to that machine's Windows Downloads folder
  (`/mnt/c/Users/tonyt/Downloads`, set in `ops/clock-watch.sh`,
  `orchestrator/scheduled.py`, `collector/compliance.py` and the check scripts). On
  another machine, change those before installing the units.
- **Never in Git:** every `.env` file (`services/.env`, `nautobot/.env`,
  `observability/.env`, `collector.env`, `vault-clients.env`, `vault-snapshot.env`),
  `services/vault/tls/`, `observability/secrets/`, `topology/startup/`, and the keys in
  `~/.config/netops-lab/`. `.gitignore` covers them and gitleaks runs before each commit
  and in CI; check with `git status` and `git check-ignore -v <file>` before committing.
- **Kept offline, not on the host:** the lab root CA's private key, Vault's unseal keys
  (3 shares, any 2 unseal), the Vault admin password and the age private key for the
  lab-state backups.
- **Three Git repositories:** this one (public), `netops-lab-intended` (public,
  Golden Config's intended configs) and `netops-lab-backups` (private, router backups
  and run records). `netops-lab-backups` is cloned beside this one in `~/projects/`;
  `netops-lab-intended` is not cloned on the host (Golden Config keeps its own copy).

## 2. First build, in the order the lab was built

This is the order the lab was built and proven in, one phase at a time. It has not been
rehearsed end to end on an empty machine; each step's doc has the decisions, the exact
procedure and the proof. The lab's own state can be restored from its backup instead
(`labstate`, step 11).

| Step | What | Commands (outline) | Detail |
|---|---|---|---|
| 1 | **Vault**, its audit log, AppRoles and the lab CA hierarchy | `sh services/vault/make-certs.sh`; `cd services/vault && docker compose up -d`; `vault operator init` (3 shares, threshold 2) and unseal; `bootstrap.sh` inside the container; `sh services/vault/load-secrets.sh`; `sh services/vault/setup-pki.sh` (the offline root signs the intermediate `pki_int`); `load-bgp-keys.sh`; `issue-host-approles.sh`; `issue-nautobot-approle.sh` | docs/02 §4.2, §4.13 |
| 2 | **Routers on the bootstrap config** (one local account, management only) | `uv run --with hvac==1.0.2 python topology/bootstrap.py render`, then `containerlab deploy -t topology/lab.clab.yml`, then `bootstrap.py verify --set-staged` | docs/02 §4.8 |
| 3 | **Nautobot** (custom image with Golden Config and the other apps) and the intent | `cd nautobot && docker compose up -d`; `uv run python nautobot/seed/seed.py` (twice: the second run shows `0 created, 0 updated`); `nautobot/setup/git_repos.py`; `nautobot/setup/golden_config.py`, then `--run`; `sh nautobot/tests/check_apps.sh` | docs/02 §4.1-§4.5 |
| 4 | **TACACS+, NTP, syslog** | `services/.env` from `services/.env.example`; `setup-syslog-pki.sh`, `issue-syslog-approle.sh`; `cd services && docker compose up -d --build tacacs-01 tacacs-02 ntp-01 ntp-02 syslog-01 syslog-02`; `check_tacacs.py`, `check_ntp.sh`, `check_syslog.py` | docs/02 §4.8, docs/05 |
| 5 | **Every router from intent**: br1, the other branches, then dc-core-01, then dc-core-02, one at a time | `uv run python -m executor precheck`; `uv run python -m orchestrator push <router>` (installs the router's certificate on its first run; type the run ID to approve) | docs/02 §4.7, §4.12 |
| 6 | **Server addresses and DNS** for both planes | `uv run python -m orchestrator hosts`; `setup-dns-vault.sh`, `load-dns-keys.sh` and `issue-dns-approles.sh` for `mgmt` then `data`; `uv run python -m executor dns render mgmt` and `data`; start the name servers; `uv run python -m orchestrator dns mgmt`, then `data`; `check_dns.sh mgmt` and `data` | docs/02 §5.9, §5.10 |
| 7 | **Kea DHCP pair and DDNS**, then the branch hosts' DHCP clients | `setup-kea-vault.sh`, `issue-kea-approle.sh`, `setup-ddns-vault.sh`, `issue-ddns-approles.sh`; `uv run python -m executor kea render`; start `kea-*` and `d2-*`; `uv run python -m orchestrator hosts` (branch hosts); `check_kea.sh` | docs/02 §5.11-§5.13 |
| 8 | **RADIUS and 802.1X** | `setup-radius-vault.sh`, `issue-radius-approle.sh`; `uv run python -m executor radius render`; start `radius-01/02` and the four supplicants; `uv run python -m orchestrator supplicants`; `check_radius.py`; push the branches with `dot1x.enabled` | docs/02 §5.16 |
| 9 | **Router backups** | TACACS+ user `svc-backup`; `setup-backup-vault.sh`; Golden Config backup settings; `uv run python -m orchestrator backup-schedule`; `uv run python -m collector backups` | docs/06 |
| 10 | **Observability and evidence** | `setup-telemetry-vault.sh`, `issue-telemetry-approle.sh`, `load-grafana-admin.sh`; `uv run python -m collector targets`; `cd observability && docker compose up -d`; `nautobot/setup/collector_user.py`; `sh ops/backups-read-key.sh create` and `sh ops/backups-write-key.sh create` (add each to `netops-lab-backups` as a deploy key, read-only and read/write); install the collector units (section 6); `nautobot/setup/compliance_rules.py --apply`, `golden_config.py --compliance`, `uv run python -m orchestrator compliance-schedule`; the syslog reader's folder (root-owned) and `docker compose up -d --build syslog-reader`; install `netops-collector-alerts.service`; `docker compose up -d --force-recreate alertmanager` | docs/07 §13-§17 |
| 11 | **The lab's own state backed up** | `setup-snapshot-vault.sh`, `issue-snapshot-approle.sh`, `load-r2-key.sh`; `sh ops/install-rclone.sh`; install `netops-lab-backup.*`; `uv run python -m labstate restore-test` | docs/06 §6 |
| 12 | **Scheduled renewal and the clock watch** | install `netops-cert-renewal.*` and `netops-clock-watch.*` | docs/02 §4.13, README |

Every `setup-*-vault.sh` is a root ceremony (two unseal keys) and ends by revoking the
admin login with its temporary root token: log in as admin again before any `issue-*`
or `load-*` script. Log in as admin only from inside the container:
`docker exec -it netops-vault-vault-1 vault login -no-print -method=userpass username=netops`.

## 3. Daily start and stop

**Start order:** lab → Vault (unseal) → Nautobot → services → observability. The syslog
receivers, name servers, Kea, RADIUS and gnmic each take a certificate, key or login
from Vault at start, so Vault must be unsealed before them.

```
containerlab deploy -t topology/lab.clab.yml
cd ~/projects/netops-reference-lab/services/vault && docker compose up -d
docker exec -it netops-vault-vault-1 vault operator unseal     # twice, two different keys
cd ~/projects/netops-reference-lab/nautobot && docker compose up -d
cd ~/projects/netops-reference-lab/services && docker compose up -d
cd ~/projects/netops-reference-lab/observability && docker compose up -d
cd ~/projects/netops-reference-lab
```

The collector exporter and every timer start with the host; the exporter retries every
30 s until the management network exists.

**Stop:** observability, services, Nautobot, Vault, then the lab (README, Stop it).

## 4. After a power loss

No container has a restart policy and Vault always comes back sealed. The redeploy in
step 2 replaces the `netops-mgmt` network, so every stopped container on it points at a
network that no longer exists ("network ... not found"): start each one with
`--force-recreate`, never a plain `docker compose up -d`. Nothing is lost; the data is in
volumes. A router push verifies the hosts behind the router too, so the hosts come back
before any push (proven 2026-12-09, docs/07 section 17, findings 3-6). In this order:

1. `git status` in this repository and in `netops-lab-backups`.
2. The lab without `--cleanup`, so every router keeps its saved config:
   `sudo containerlab redeploy -t topology/lab.clab.yml`. Wait about 2 minutes.
3. Vault: `docker compose up -d --force-recreate` in `services/vault`, unseal twice,
   `uv run --with hvac==1.0.2 python services/tests/check_vault.py`.
4. Nautobot: `docker compose up -d --force-recreate` in `nautobot/`, wait about 4 minutes,
   then `sh nautobot/tests/check_apps.sh`.
5. Services: `docker compose up -d --force-recreate` in `services/`. Kea and D2 exit
   ("this node has no 10.0.30.10 yet") and the data-plane name servers start without their
   addresses until step 7; that is expected.
6. **Boot drift, read only:** at every boot EOS rejects Management0's `no lldp transmit` and
   `no lldp receive` lines. `uv run python -m executor diff` on all six; expect
   `interface Management0` on each. Do not push yet (step 10). The `tacacs-server key 7`
   and `ntp authentication-key ... 7` lines show in most diffs, before and after a push:
   intent writes both keys in clear (type 0) and EOS stores them re-encrypted, so the
   type-7 text differs from run to run. They are not drift.
7. The DC servers' addresses, then the containers in their namespaces:
   ```
   uv run python -m executor hosts --check
   uv run python -m orchestrator hosts dc-srv-01 dc-srv-02 dc-ns-01
   cd ~/projects/netops-reference-lab/services && docker compose up -d --force-recreate dns-dc-ns-01 dns-dc-srv-01 dns-dc-srv-02 kea-dc-srv-01 kea-dc-srv-02 d2-dc-srv-01 d2-dc-srv-02
   cd ~/projects/netops-reference-lab
   ```
   Then `sh services/tests/check_dns.sh data` (a secondary's serial can lag the primary for
   its first minute) and `sh services/tests/check_kea.sh` (its br1-host-01 lease test fails
   until step 8).
8. The branch hosts' DHCP clients: `uv run python -m orchestrator hosts br1-host-01
   br2-host-01 br3-host-01 br4-host-01`, then `uv run python -m executor hosts --check`.
9. RADIUS and 802.1X:
   ```
   uv run python -m executor radius render
   cd ~/projects/netops-reference-lab/services && docker compose up -d --force-recreate radius-01 radius-02 supplicant-br1-host-01 supplicant-br2-host-01 supplicant-br3-host-01 supplicant-br4-host-01
   cd ~/projects/netops-reference-lab
   ```
   Then `uv run python -m executor supplicants --check`, `uv run python -m collector ddi` and
   `sh services/tests/check_kea.sh` again: all green before any push.
10. **The pushes:** `uv run python -m orchestrator push <router>` for each router that showed
    `interface Management0`, one at a time: br1, br2, br3, br4, then dc-core-02, then
    dc-core-01. Each push verifies the router and the hosts cabled to it, then takes a
    backup and runs compliance, so the backups that went stale in the outage are fresh again.
    A push made before steps 7-9 are green rolls back (verification did not pass); nothing
    changes, and the push works once the hosts are back.
11. Observability: `docker compose up -d --force-recreate` in `observability/`.
12. **The timers that fired during the outage** ran against stopped containers and wrote a
    red report. Run again whichever fell inside it:
    `sudo systemctl start netops-lab-backup.service` (01:43),
    `sudo systemctl start netops-cert-renewal.service` (05:47), and
    `sudo systemctl start netops-collector-backups.service netops-collector-compliance.service`
    (hourly at :23 and :33; run them after the pushes, or the evidence keeps the stale backup
    rows until the next hour and `EvidenceStale` goes pending). Read each journal (section 5).
13. The evidence check and the alerts (section 5): every row green, nothing firing.

A `containerlab deploy --reconfigure` is different: it resets every router to the
bootstrap. After one, run `topology/bootstrap.py verify --set-staged` and push every
router again (step 5 of the first build).

## 5. Health checks

All read-only unless noted. Scripts that write a report put it in the reports folder.

| Check | Expect |
|---|---|
| `sh services/tests/check_host_clock.sh` | PASS |
| `uv run python -m executor diff` | only the known re-encoded TACACS+/NTP key lines |
| `uv run python observability/tests/check_evidence.py` | RESULT PASS, every row green, counts as the fixtures (816 rows) |
| `uv run python observability/tests/check_telemetry.py` | 46 of 46 green |
| `uv run python observability/tests/check_collector.py` | 45 of 45 green |
| `sh observability/tests/check_rules.sh` | promtool SUCCESS (without `--reload` it changes nothing) |
| `uv run python -m collector ddi` / `backups` / `compliance` | 578 / 30 / 54 green |
| `uv run python -m executor hosts --check`, `executor supplicants --check` | 7 green; 4 green, AUTHENTICATED |
| `systemctl is-active netops-collector-exporter netops-collector-alerts` | active, active |
| `docker compose ps syslog-reader` in `services/` | healthy (its counts replaced every 30 s) |
| `uv run python observability/tests/check_alerts.py` | RESULT PASS: nothing firing |
| `systemctl list-timers 'netops-*' --no-pager` | every timer with a LAST time |
| `journalctl -u netops-cert-renewal -n 40 --no-pager -o cat` | the 05:47 run green |
| `journalctl -u netops-lab-backup -n 12 --no-pager -o cat` | the 01:43 run GREEN |
| Service checks: `check_tacacs.py`, `check_ntp.sh`, `check_vault.py`, `check_syslog.py`, `check_dns.sh`, `check_kea.sh`, `check_radius.py` in `services/tests/` | all pass. `check_syslog.py`, `check_dns.sh` and `check_kea.sh` stop and restart a server |
| `uv run python -m labstate restore-test` | GREEN; after any `labstate/` change and at least quarterly. Needs a person: the age key, two unseal keys, the Vault admin password |

## 6. Routine operations

- **A router change:** check the clock, `uv run python -m executor diff <router>`, then
  `uv run python -m orchestrator push <router>`; read the diff and type the run ID.
  Add `--rehearse` to run every step and roll back on purpose.
  Each redacted key pair in the diff is labelled (docs/07 §18): "re-encoded, same secret" is
  only EOS re-encoding a type 7 key; a push whose diff holds nothing else ends `no change`.
- **One feature only, from a plan approved in Nautobot** (docs/07 §19): back up and run compliance
  for the router, generate a remediation plan for the feature in Nautobot (Golden Config -> Config
  Plans), set it Approved, then `uv run python -m orchestrator push <router> --plan <plan id>`.
  It is refused if it would change anything outside the feature or leave the feature short of intent.
- **After any template or config-context change:** commit and push; then
  `nautobot/setup/git_repos.py`, `nautobot/setup/export_fixtures.py` (no diff, or commit
  it), `nautobot/setup/golden_config.py --run` (6 of 6 identical; it also runs compliance),
  then `executor diff` and the pushes. A template that reads a new context value goes in
  two commits: the context first, the template once Nautobot has synced it.
- **Add a node to the running lab:** `uv run python -m orchestrator topology` (one node
  per run; it restarts the router it is cabled to), then push that router.
- **Certificates** renew themselves (05:47 timer, SA-001). By hand:
  `uv run python -m orchestrator renew <router> [--early]`.
- **BGP key rotation, one AS at a time:** Vault admin login,
  `sh services/vault/load-bgp-keys.sh --rotate as6500N`, then
  `uv run python -m orchestrator rekey 6500N`, then `executor diff` on all six.
- **TACACS+ or NTP key rotation:** with an overlap (old and new key together), as in
  docs/02 §5.14.
- **After a change to the TACACS+ profiles:**
  `cd ~/projects/netops-reference-lab/observability && docker compose restart gnmic`.
- **After a change to the Prometheus rules:** `sh observability/tests/check_rules.sh --reload`.
  **After a change to `prometheus.yml`:** promtool check, then
  `docker compose up -d --force-recreate prometheus` in `observability/` (the file is
  mounted on its own). Dashboards reload from the repository within 60 s.
- **After a change to `collector/`:** `sudo systemctl restart netops-collector-exporter`,
  then `systemctl is-active netops-collector-exporter`, in its own block.
- **Install or update the units:** `sudo cp ops/systemd/netops-* /etc/systemd/system/`,
  `sudo systemctl daemon-reload`, then `sudo systemctl enable --now` each timer (and the
  exporter service).
- **After a change to `compliance/arista_eos.yml`:** `nautobot/setup/compliance_rules.py`
  (plan), `--apply`, then `golden_config.py --compliance`.
- **A router becomes Active** (br5 in the demo): `uv run python -m collector targets`,
  commit the file; gnmic rereads it within a minute.
- **A fault proof:** start `check_evidence.py --watch` first and leave it to its RESULT
  line; then the fault with `tests/ceos/bgp_fault_check.py <test> <site> --hold 150`; then
  `executor diff` on the faulted router and a push if it drifted (docs/07 §15, §16).

## 7. Credentials and rotation

| Credential | Lives in | Rotate |
|---|---|---|
| Router and service secrets (TACACS+ and NTP keys, BGP keys, accounts) | Vault | as in section 6 |
| AppRole secret IDs (executor, collector, telemetry, snapshot, services) | git-ignored `.env` files | rerun the matching `issue-*` script (admin login); no expiry |
| Collector's Nautobot token (read-only) | `collector.env` | `nautobot/setup/collector_user.py --new-token`, restart the exporter |
| Deploy keys for `netops-lab-backups`: collector (read-only), orchestrator (read/write) | `~/.config/netops-lab/` | delete the key and its GitHub deploy key, `ops/backups-read-key.sh create` or `ops/backups-write-key.sh create`, add it, then `check` |
| Nautobot's GitHub token | Vault `secret/lab/git/github` | before it expires |
| Cloudflare R2 upload token | Vault `secret/lab/backup/r2` | new token, `load-r2-key.sh --replace`, `services/tests/check_r2.sh` |
| Grafana admin password | Vault, rendered to `observability/secrets/` | docs/07 §13 |
| Standing approval SA-001 | `approvals/certificate-renewal.yml` | review by its date |

## 8. Rules that keep the lab safe

- **Never route from the host or any service into the `10.0.x` data plane.** Services
  reach devices only over `10.255.0.0/16`.
- **Only the executor writes.** The collector never holds a write credential: its
  Nautobot token is write-disabled and its deploy key read-only.
- **Never run a fault test against dc-core-01** (use dc-core-02 or a branch), and run
  `executor diff` after any aborted fault: aborting a committed timed session can drop
  Management0's `no lldp` lines.
- **Rotate one BGP AS key at a time.**
- **Never add a trusted certificate to the `LAB-MGMT` SSL profile** (Arista advisory 0163).
- **Never run gnmic in debug mode** (`-d` prints the password); credentials reach it only
  through `GNMIC_USERNAME` and `GNMIC_PASSWORD`.
- **Never give `svc-collector` view on all Secrets Groups:** Golden Config would resolve
  every secret for it.

## 9. Alerts

Prometheus raises the alerts in `observability/prometheus/rules/alerts.yml` (two of them from the syslog
reader's counts, `services/syslog-reader`); Alertmanager sends
each one to the receiver on the lab host (`netops-collector-alerts`), which leaves
`alert-<time>-<alertname>-<device>-FIRING.txt` in the reports folder, and `-RESOLVED.txt` once every
alert of that group has cleared (up to 5 minutes later). A still-firing alert is sent again once a
day. Each file names the evidence row behind the alert (check, device, item, source); open the
Evidence dashboard for its history. Design: docs/07 §5 and §17.

| Alert | Waits | Means | Do |
|---|---|---|---|
| `BgpSessionDown` | 2 min | an expected BGP session is not Established | `executor diff` on both routers; the port, cable and BFD rows of the same link; a fault test left behind? |
| `BgpUpBfdDown` | 1 min | BGP is up but its BFD session is down: no fast failure detection | check both ends' BFD and the CP-ACL; `executor diff` on both |
| `BootDriftManagement0` | 2 min | Management0 has an LLDP neighbour, or compliance `interfaces` is red: the boot drift | `executor diff`, then push the router (it clears about 4 minutes after the push) |
| `ComplianceDrift` | 5 min | a feature's backup does not match its intended config | `executor diff`; push, or fix intent if the change was wanted |
| `EvidenceStale` | 10 min | a row has had no fresh reading: its source stopped or a result is past its limit | the source rows on the Evidence dashboard; `systemctl is-active netops-collector-exporter`; `docker compose ps` in `observability/` |
| `BackupNotGreen` | 5 min | a backup check failed (login, attempt, age, a secret, or not in Git) | `uv run python -m collector backups`; docs/06 |
| `KeaHaNotHotStandby` | 5 min | the Kea pair is not hot-standby with its partner in touch | `sh services/tests/check_kea.sh`; the Kea containers |
| `DdnsNameMissing` | 5 min | a DHCP client is not named in DNS as intended | `uv run python -m collector ddi`; the D2 containers |
| `DdiCheckRed` | 5 min | another DNS or DHCP check failed (records, serials, reservations, leases) | `uv run python -m collector ddi` |
| `Dot1xPortUnauthorized` | 2 min | an 802.1X port is not Authorized | `uv run python -m executor supplicants --check`; `check_radius.py` |
| `SupplicantNotAuthenticated` | 2 min | a branch host's supplicant is not AUTHENTICATED | as above |
| `SnoopingDrops` | at once | DHCP snooping dropped messages in the last 10 minutes | which VLAN; a DHCP server or relay where none should be |
| `BgpMaxRoutesLimit` | at once | a peer hit its maximum-routes limit (a limit message for that peer in the last 24 h) and that same session is down: EOS leaves it Idle until cleared. The alert names the peer | find what sent too many routes; fix intent or the peer; then `clear ip bgp <peer>` on the router (docs/03 §8) |
| `LoginFailures` | at once | 5 or more failed logins on one router in 10 minutes | the receivers' files for the user and source address (docs/05); TACACS+ accounting |

What an alert should do is proven by fault tests (docs/07 §17): start
`uv run python observability/tests/check_alerts.py --watch <seconds> --expect <Alert>@<device>,...`
first, then the fault; it checks that exactly those alerts fire, leave their files and resolve.
Without `--watch` it lists what is active now and passes when nothing is firing.
