# Phase 6: Backups (design)

Status: **done 2026-12-07** (section 7: every criterion with its evidence). Decisions B1-B13
taken by Tony in session 21; built in session 21 (steps a-h) and closed in session 22 (step i), the same day.

Phase 6 makes two kinds of backup:

1. **Router configurations**, taken by Nautobot's Golden Config backup job and committed to the
   private repository `netops-lab-backups`, every day and after every confirmed push.
2. **The lab's own state**: a Vault Raft snapshot and a Nautobot database dump, copied off the NUC,
   with a restore test for each.

## 1. Where this sits in the framework

| NAF block | Role in Phase 6 | Clause met |
|---|---|---|
| Collector | Golden Config's backup job reads each router's running configuration over eAPI with a read-only account | Collector: "MUST include capabilities for retrieving live data from the network using read interfaces" |
| Observability | Every backup is a Git commit: the configuration history of each router, queryable by Git and by Golden Config | Observability: "MUST support historical data persistence" |
| Intent | The login, its Secrets Group and the replacement rules come from Nautobot; nothing is typed per router | Intent: "SHOULD provide a consistent and unified view of the desired state" |
| Executor | Not involved. Golden Config's deploy stays off; only the executor writes, as `svc-executor` | (read and write paths stay separate, docs/02 §1) |
| Orchestration | After a confirmed push, the orchestrator asks Nautobot to back up that router and records the result | (docs/02 §4.7, evidence after the change) |

NAF says nothing about configuration backups as such. The requirement comes from **DISA
ARST-ND-000820** (back up the configuration when it changes; docs/04 assigns it to Phase 6) and,
for the lab's own state, **NIST SP 800-53 CP-9** (system backup, with restore tested: CP-9(1)).

## 2. How Golden Config takes a backup (read from source, versions in the image)

nautobot-golden-config 3.1.0, nautobot-plugin-nornir 3.4.0, nornir-nautobot 5.0.1, NAPALM 5.2.0,
pyeapi 1.0.4, netutils 1.19.2:

1. The job "Backup Configurations" runs in the Nautobot worker (`10.255.100.11`, on `netops-mgmt`),
   for the devices in the Golden Config setting's scope (dynamic group, platform `arista_eos`).
2. It pulls the backup repository, then for each router:
   - optional connectivity test (`backup_test_connectivity`, on by default): a TCP connect to the
     device's port, **22 unless the device's config context sets `tcp_port`**;
   - the login comes from **the Secrets Group assigned to the device** (`CredentialsNautobotSecrets`):
     access type Generic, secret types `username` and `password`. No group, no login;
   - Golden Config's default framework is NAPALM for every platform: NAPALM's EOS driver runs
     `show running-config` over eAPI;
   - **Config Removals** run first (netutils `clean_config`), then **Config Replaces**
     (netutils `sanitize_config`: `re.sub` with `re.MULTILINE`, backreferences allowed);
   - the result is written to `{{obj.location.name|slugify}}/{{obj.name}}.cfg`.
3. Changed files are committed and pushed. Golden Config also records, per device, the last
   backup attempt and the last success (`backup_last_attempt_date`, `backup_last_success_date`).

### Proven on br1 (session 21, `tests/ceos/collector_read_check.py`)

| Case | Result |
|---|---|
| eAPI, lab certificate verified, `show running-config`, no `enable` | read: 354 lines, hostname present |
| eAPI, `enable` first (pyeapi's default) | refused: TACACS+ command authorization denies `enable`, even at privilege 15 |
| NAPALM `get_config` as Golden Config is installed | refused at `enable` |
| NAPALM with `force_no_enable` and `enforce_verification`, lab root trusted | read: same SHA-256 as the first case |
| The same with only the system trust store | refused: certificate verify failed |

Two facts from source explain the refusals and the fix:
- nautobot-plugin-nornir puts the device secret in NAPALM's `optional_args.secret`; the EOS driver
  reads only `enable_password`, so pyeapi sends a bare `enable` before every command.
- NAPALM's EOS driver takes `force_no_enable`; pyeapi takes `enforce_verification` (without it,
  pyeapi uses an unverified TLS context).

## 3. Decisions (Tony, session 21)

| # | Decision |
|---|---|
| B1 | NAPALM `optional_args` in `nautobot_config.py`: `transport: https`, **`force_no_enable: true`**, **`enforce_verification: true`**. No TACACS+ change: the read-only profile keeps `show` and `terminal` only |
| B2 | The worker trusts the lab root through a **mounted CA bundle** (the image's public CAs plus the lab root) and `SSL_CERT_FILE` on the **worker only**; no image rebuild. Proven on the worker before it is relied on: Git to GitHub and the Vault secrets provider keep working |
| B3 | A **dedicated read-only TACACS+ account `svc-backup`**, used only by Nautobot: same `read-only` profile as `svc-collector`; its own password in Vault (`secret/lab/aaa/accounts/svc-backup`). Accounting shows which system logged in; each account is rotated or revoked alone |
| B4 | Nautobot Secrets `lab-backup-username` / `lab-backup-password` (provider HashiCorp Vault, that path) in **Secrets Group `lab-backup`** (Generic). **The seed sets it as the device Secrets Group of every router** (and of every router it creates later, br5 included). Nautobot's Vault policy gains read on that one path; hosts and servers get no group |
| B5 | **Config Replace rules rewrite every secret value to the reference text the intended configuration already holds** (below). No secret value is stored, compliance (Phase 7) compares the lines equal, and type-7 re-encoding no longer makes a commit |
| B6 | **Config Removals** only for lines seen changing between two backups of an unchanged router, decided from the first runs. **Result (session 21): none needed.** A second backup of all six committed nothing (`dc7fb7f` stayed the head); each backup equals its intended config apart from EOS's two header lines (`! Command: show running-config`, `! device: … EOS-4.34.0F …`), which don't change between reads and record the EOS release, so they stay |
| B7 | A **Nautobot scheduled job, daily**, and **a backup of the router after every confirmed push**, asked for by the orchestrator through Nautobot's job API and recorded in the run record. **As built (session 21):** `orchestrator backup-schedule` creates the scheduled job once, crontab `13 7 * * *` in Nautobot's time zone, UTC (02:13 New York in winter, 03:13 in summer; a crontab in UTC because a New York schedule would need `TIME_ZONE` in the image's `nautobot_config.py`). `orchestrator push` asks for the router's backup once the push is confirmed (`orchestrator/backup.py`): green only when the job succeeded and the router's last success is that run; red or grey goes in the record and never changes the push's outcome. Only a push needs it: a BGP rekey or a certificate renewal changes no backed-up text, because every key in a backup is a reference. **Session 22:** the record also names `file_commit`, the commit on `origin/main` of `netops-lab-backups` that holds the router's file after the job (`git log -1 -- <site>/<router>.cfg` after a fetch), so it names the backup commit even when the job had nothing to commit (criterion 4); a backup whose holding commit can't be read is grey |
| B8 | **No standing approval**: a backup reads routers and writes to Git only |
| B9 | Backups stay in **`netops-lab-backups`** (private: EOS shows keys reversibly), site folders beside `runs/`. The run-record code already pulls with `--rebase` before it pushes. The public repo's empty `backups/` placeholder and its README line are removed |
| B10 | **In scope: the lab's own state.** A Vault Raft snapshot and a Nautobot PostgreSQL dump, on a schedule, encrypted with `age`, kept off the NUC in **Cloudflare R2** (section 6), each with a tested restore |
| B11 | Per-secret SHA-256 in run records moves to **Phase 7**, with compliance |
| B12 | This document; done criteria in section 7 |
| B13 | **No WSL time client** (96 of 96 clock-watch runs green in the 24 hours to 2026-12-07 07:56). The time is still checked: the clock watch keeps running, `check_host_clock.sh` stays required before every push, topology run and wave, and the lab-state backup checks the host clock first, as the renewal run does |

## 4. Secrets in backups: the replacement rules

What EOS shows and what the intended configuration holds (from `tests/expected/`):

| Secret | Running config (EOS) | Intended config (reference) |
|---|---|---|
| Local account hash | `username breakglass … secret sha512 $6$…` | `… secret sha512 {{ "lab-local-account" \| get_secret_by_secret_group_name("secret") }}` |
| TACACS+ key | `tacacs-server key 7 <value>` | `tacacs-server key 0 {{ "lab-tacacs" \| get_secret_by_secret_group_name("key") }}` |
| NTP key | `ntp authentication-key 2 sha1 7 <value>` | `ntp authentication-key 2 sha1 0 {{ "lab-ntp" \| get_secret_by_secret_group_name("key") }}` |
| BGP password | `   neighbor <ip> password 7 <value>` | `   neighbor <ip> password 0 {{ "lab-bgp-as6500N" \| get_secret_by_secret_group_name("password") }}` |

Each rule replaces the whole line's secret part with the intended reference, so the backup line
equals the intended line. **The BGP group depends on the neighbor**, so there is one rule per
neighbor address (18 endpoints today; 20 after br5).

Rules as code, like `compliance/arista_eos.yml` (built session 21):
- `backup_rules/arista_eos.yml` is **generated** by `nautobot/setup/backup_rules.py` from the
  intended configs in `tests/expected/` (rendered from Nautobot intent, so the neighbor → Secrets
  Group mapping comes from BGP Models): one `10-intent-NN` rule per distinct secret line, 21 today.
  Each rule captures the start of the line (indent included) and puts it back with `\1`:
  Nautobot trims leading and trailing spaces from text it stores, so a replacement that began
  with the indent lost it (br1's first backup, session 21; a test now applies the rules trimmed).
  It holds regexes and Secrets Group names only, never a value. `backup_rules.py --apply` loads it
  into Golden Config's Config Replaces (creates, corrects, and removes only its own rules).
- **Catch-all rules** `90-catchall-01/02` run after them (Golden Config applies rules in name
  order): any type-7 value or password hash still left, such as a neighbor or user added by hand,
  becomes `<removed>`. A change outside intent shows as drift, never as a stored secret.
- **CI test** (`tests/backup_rules/`, 16 tests, in `pytest`): the file equals what `tests/expected`
  gives; every router's intended config, with each secret written as EOS writes it (a stand-in
  type-7 value or SHA-512 hash), comes back through the rules equal to the intended config with no
  stand-in left; keys and hashes added by hand are removed; a rule never touches a line already in
  intended form; an unknown secret line stops the generator. Removing one neighbor's rule fails
  three tests.
- **Live check:** the backup check (section 5) fails if any backup file still holds a type-7 value
  or a `$6$` hash.

## 5. Evidence: is every router backed up?

`python -m collector backups` (read-only, the collector package; built session 21, 16 offline
tests), per Active router (checks `login`, `attempt`, `fresh`, `secrets`, `in git`):
- **green**: last success = last attempt, within 26 hours, file present in `netops-lab-backups`,
  no secret value in it;
- **red**: last attempt failed, file missing or different on `origin/main`, a secret value or a
  `<removed>` line found, or the router has no `lab-backup` Secrets Group;
- **grey**: no attempt, a success older than 26 hours (stale), a router not yet Active, or
  Nautobot or Git can't be read. The secret check reports a count, never a value.

Unknown or stale is never green (handover §1). Output to Downloads like `collector ddi`.

## 6. The lab's own state (B10)

### What is backed up

| File | Holds | Why |
|---|---|---|
| Vault Raft snapshot | Every secret (TACACS+, NTP and BGP keys, the four accounts, DNS and DDNS TSIG keys, the GitHub token), the private keys of `pki_int`, `pki_kea` and `pki_8021x`, every policy and AppRole | **Can't be rebuilt**: many keys were generated inside Vault and never printed. Losing it means rotating every key and re-issuing every CA and certificate. Already encrypted by Vault's barrier: useless without the unseal keys |
| Nautobot PostgreSQL dump (`pg_dump`, custom format) | Intent (sites, devices, IPAM, VLANs, BGP, DNS records), Golden Config settings and results, job history, users and API tokens, secret **references** (never values) | Mostly rebuildable from Git (`sites.yaml` + `seed.py`, the synced repositories); the dump saves the rebuild and keeps what the seed does not recreate |

Never in this backup: the unseal keys, the lab root CA key and the `age` private key (Tony's
password manager; a restore needs them, so they must not sit beside the backups); router configs
and run records (`netops-lab-backups`); anything of the blog.

### How

- A systemd timer on the lab host, `netops-lab-backup`, daily at 01:43 New York, like the renewal and
  clock-watch timers. It first checks the host clock (`check_host_clock.sh`) and that Vault is unsealed;
  anything not green leaves a file in Downloads.
- **Vault:** a Raft snapshot with a new AppRole `snapshot` (policy: read
  `sys/storage/raft/snapshot` and read the R2 credentials, nothing else; bound to the lab host).
- **Nautobot:** `pg_dump` inside the PostgreSQL container.
- **Encryption:** each file is encrypted with **`age`** to a public key before it leaves the lab host.
  Only the public key is on the NUC; the private key is in Tony's password manager. The NUC can write
  backups but cannot read them back.
- **Kept:** 14 daily copies on the NUC (`~/backups/lab-state/`), and the copy off the NUC below.

**As built (step h, session 21).** `uv run python -m labstate backup` (`labstate/backup.py`, 29
offline tests), run by `ops/systemd/netops-lab-backup.timer`:
- **h1** `age` 1.0.0 from Ubuntu 22.04's signed archive (`age=1.0.0-1ubuntu0.1`; the file format
  is unchanged since 1.0). Key pair made in RAM (`/dev/shm`), private key copied to the clipboard,
  saved in Tony's password manager and shredded; the saved copy was proved by decrypting a test file
  encrypted to `services/lab-backup/age-recipient.txt` (the public key, committed).
- **h2** policy and AppRole `snapshot` (`setup-snapshot-vault.sh`, root ceremony): 15-minute tokens,
  role and secret ID bound to 10.255.255.254. Proved live with a 2-minute token of that policy only:
  it took a snapshot and was refused an account, a policy write and a PKI read. Taking a snapshot
  needs `read` only (not on Vault's list of root-protected paths). Credentials in
  `vault-snapshot.env` (mode 600, git-ignored), written by `issue-snapshot-approle.sh`; also in
  `bootstrap.sh` for a rebuild.
- **h3** R2 token in Vault at `secret/lab/backup/r2` (`load-r2-key.sh`: hidden prompts, shape
  checks, lengths-only read-back; `bucket` and `expires` beside it). Upload client **rclone
  v1.76.0**, pinned by SHA-256 from rclone's signed `SHA256SUMS` (`ops/install-rclone.sh`),
  configured only from environment variables (`RCLONE_CONFIG=/dev/null`, `no_check_bucket`, which the
  object-only token needs). `services/tests/check_r2.sh` proved the path end to end: upload and
  list work; **delete refused by the bucket lock** (the object stayed); listing the account's buckets
  refused (one-bucket token).
- **h4** the snapshot (HTTPS GET by the AppRole) and `pg_dump -Fc` are **streamed straight into
  `age`**: plain text never touches the disk. Each stream is checked without decrypting it, by its
  first bytes (gzip `1f 8b` for a snapshot, `PGDMP` for a custom-format dump) and a minimum size,
  and is otherwise neither kept nor uploaded. Files go to `~/backups/lab-state/<UTC date>/` (700/600)
  with a manifest of sizes and SHA-256; uploads use unique UTC names (the lock refuses overwrites) under
  `vault/`, `nautobot/` and `manifests/`, and each is listed back at the same size. Every part runs
  on its own: a sealed Vault still lets the dump run and upload.
- **h5** `ops/systemd/netops-lab-backup.{service,timer}`: daily 01:43 New York, `Persistent=true`
  (a run missed while the NUC was off runs at the next start), installed in `/etc/systemd/system/`
  like the renewal and clock-watch timers. Anything not green leaves
  `lab-state-backup-<time>-<STATUS>.txt` in Downloads. First run under systemd 2026-12-07 15:52Z: green.
- **h6** `uv run python -m labstate restore-test` (`labstate/restore.py`, 9 offline tests), by hand,
  with Tony at the keyboard: it restores **from R2**, never from the local copy. The newest manifest
  and its two files are downloaded and checked against the manifest's SHA-256; the `age` private key
  is pasted at a hidden prompt and handed to `age` through a pipe, never written to a file. Both
  restores run in throwaway containers with no network (`--network none`), removed at the end
  whatever happens. Vault: the snapshot is restored with `-force` into a throwaway Vault, which is then
  sealed under the lab's own keys; Tony types 2 of the 3 unseal keys and the admin password at Vault's
  own prompts; pass = unsealed, known paths present (metadata only), and the CA certificates of
  `pki_int`, `pki_kea` and `pki_8021x` identical to live. Nautobot: the dump into a throwaway
  PostgreSQL with `pg_restore --exit-on-error`; pass = the same tables as live and the same row counts
  in the intent tables. Evidence file `restore-test-<time>-<STATUS>.txt` in Downloads.
  **First green run 2026-12-07 16:15Z** (`20261207T161541Z`, from manifest `manifest-20261207T155212Z.json`).
  Learned on the first live runs (four red, each fixed before the green one):
  - the throwaway Vault must be initialised with the **same seal shape** as the source (3 shares,
    threshold 2): a 1-of-1 seal refuses the source's 33-byte shares ("invalid key size 33");
  - it must carry the source's **Raft node ID** (`vault-01`): the snapshot's Raft configuration names
    that node as the only voter;
  - the unseal keys go to **Vault's own CLI prompt** (`docker exec -it … vault operator unseal`):
    `vault write sys/unseal key=-` and a raw POST were both refused with an unexplained 400. The output
    of a `docker exec -it` prompt is never captured: with `-t` the prompt travels on stdout;
  - right after unsealing the restored node reports `standby` and names the live address for a moment
    (harmless with `--network none`); it takes leadership within a second.
- **Measured, first run 2026-12-07 15:46Z (all green):** snapshot 233,059 bytes (233,307
  encrypted), dump 1,683,478 bytes (1,684,078 encrypted): about 1.9 MB a day, about 57 MB for 30
  days in R2 (under 1% of the free 10 GB-month).

### Off the NUC: Cloudflare R2 (decided session 21)

| Setting | Choice | Why |
|---|---|---|
| Bucket | `netops-lab-state`, private (no public access), its own bucket | Separate from the blog's Pages and Workers; the blog is not touched |
| Storage class | **Standard** | The free tier (10 GB-month, 1 million writes, 10 million reads, no egress charge) applies only to Standard; Infrequent Access has a 30-day minimum and retrieval fees |
| Credential | **Account API token, "Object Read & Write", limited to this bucket**, with an expiry date (on the dated list) | Object permissions can read, write and list objects only; changing bucket settings (the lock included) needs Admin. An account token stays valid if a user changes; the secret is shown once and goes straight into Vault |
| Bucket lock | **7 days** on the whole bucket | Locked objects can't be deleted or overwritten; new uploads still work. With the object-only token, a stolen key can add files but can't remove the last week's backups |
| Lifecycle rule | **Delete after 30 days** | Lock rules take precedence over lifecycle rules, so nothing is removed inside its lock |
| Upload client | **rclone v1.76.0**, pinned by SHA-256 (chosen at step h3) | R2 speaks the S3 API; object tokens work only there. One static binary with a Cloudflare provider; settings from environment variables only, so the key never reaches the disk |

**Built 2026-12-07 (Tony, dashboard):** R2 subscription added ($0 due; charged only above the free
tier); bucket `netops-lab-state` (Standard, location Eastern North America, public access disabled);
lock rule `keep-7-days` (whole bucket, 7 days); lifecycle rule `delete-after-30-days` (delete after
30 days, abort incomplete multipart uploads after 1 day, no transition to Infrequent Access); account
token `netops-lab-state-upload` (Object Read & Write, this bucket only, no IP filter) **active until
2027-12-07**. Its values are in Tony's password manager; they go into Vault at step h.

Tony does the Cloudflare dashboard steps (turn on R2 — the checkout may ask for a payment method even
inside the free tier; create the bucket, the lock and lifecycle rules, and the token). The token goes
into Vault without passing through the chat. **The token expires 2027-12-07:** before then, a new
token in the dashboard, then `sh services/vault/load-r2-key.sh --replace`, then
`sh services/tests/check_r2.sh`.

### Restore test (CP-9(1))

A script restores both from **the copy in R2**, not the local one:
- the snapshot into a throwaway Vault container, unsealed with 2 keys Tony types; a known path must read;
- the dump into a throwaway PostgreSQL; object counts must equal the live database.

Decrypting needs the `age` private key, typed or pasted by Tony for that run and never saved. Nothing
touches the live services.

## 7. Done when (evidence, session 22)

1. Every Active router has a backup in `netops-lab-backups` from the scheduled job, taken as
   `svc-backup` over eAPI with the router's lab certificate verified.
   - **Evidence:** a run of the same job through Nautobot's own scheduler, with nobody pressing
     anything: scheduled job `de9d47ce` ("Scheduled backup proof 20261207T1654Z", interval `future`,
     the daily job's data: platform `arista_eos`), job result `361da4b9`, SUCCESS at 16:54:00Z in 2 s;
     every router's last attempt succeeded at 16:54:01Z (`backups-check-20261207T165529Z`, 30 of 30
     green). The daily crontab (`custom 13 7 * * * UTC`, the same job and data) fires for the first time
     on 2026-12-08 at 07:13Z: checked the next morning, it does not hold up the close. Login and TLS: the device
     Secrets Group `lab-backup` (svc-backup) on all six (`login` green in every backup check);
     config context `lab-nornir` sets `transport https`, `force_no_enable` and `enforce_verification`,
     and the worker trusts the image's CAs plus the lab root (B2). The same settings with only the
     system trust store are refused (section 2, `collector_read_check.py` case E).
2. No backup holds a secret value (backup check), and the CI rule test passes for every router.
   - **Evidence:** `collector backups` 2026-12-07T14:51Z, 30 of 30 green, `secrets` green on all six
     (no type-7 value, no hash, no `<removed>` line), and again at 16:55:29Z after the scheduled run,
     30 of 30. `tests/backup_rules/` (17 tests) green in CI on every Phase 6 commit (runs #104-#112).
3. A second run on unchanged routers commits nothing.
   - **Evidence:** the second backup of all six on 2026-12-07 left the backups repository's head at
     `dc7fb7f` (B6: no Config Removals needed).
4. A push is followed by a backup of that router; the run record names the backup commit.
   - **Evidence:** push `R20261207T150745Z-br1-rtr-01-9bc0` (confirmed): backup green, job result
     `7f84b438`, "no change to commit" (br1 unchanged, as criterion 3). That record has no commit to
     name, so the record gained `file_commit` (B7, session 22, `5b93f7e`). Push
     `R20261207T165606Z-br1-rtr-01-3678` (confirmed) after that change: backup green, "no change to
     commit; br1/br1-rtr-01.cfg at dc7fb7f". The new-commit path is also
     proven offline (`test_a_successful_backup_is_green_and_names_the_commit`). The earlier push
     `R20261207T145932Z-br1-rtr-01-eeb3` has no backup field: it ran before step g was committed (15:07Z).
5. A router that can't be reached or logged into shows **red** in the backup check, never green;
   no data shows **grey**.
   - **Evidence:** `services/tests/check_backups_red.py`, 2026-12-07 17:01Z, PASS 14 of 14
     (`backups-red-proof.txt`): br4 without its device Secrets Group showed `login` red; the backup
     asked for as a push asks for it was red ("job SUCCESS; last attempt 17:01:14Z, last success
     16:54:01Z"); Golden Config recorded the failed attempt, so `attempt` turned red too; every other
     router stayed green. With the group back, br4 was backed up green (`br4/br4-rtr-01.cfg at
     dc7fb7f`) and all 30 checks were green again; a seed rerun then showed `0 created, 0 updated`
     (910 unchanged), so the group was put back exactly as the seed sets it. Grey (no attempt, stale, not Active, Nautobot or Git
     unreadable) is proven by the offline tests in `tests/collector/test_backups.py` (16), not live: a
     live grey would mean stopping Nautobot.
6. `svc-backup` can't configure (check_tacacs.py), Nautobot's policy reads only `svc-backup`
   among the accounts (check_vault.py), and Golden Config's deploy is still off.
   - **Evidence:** `check_tacacs.py` 30 of 30 (step a: svc-backup's `show` allowed, `configure` and
     `enable` refused, on both servers); `check_vault.py` and the step b read-back, 10 of 10 (Nautobot
     reads svc-backup and no other account; the executor and the collector can't read it);
     `check_apps.sh` 2026-12-07, 8 of 8, including "Golden Config deploy/plan off, postprocessing on".
7. Vault snapshot and Nautobot dump run on schedule, encrypted, are in R2 under the lock and lifecycle rules, and both restore tests (from R2) pass.
   - **Evidence:** two runs on 2026-12-07, both green: 15:46Z by hand, and 15:52Z as the systemd
     service the timer starts (journal: `20261207T155212Z (UTC): GREEN`). The timer is enabled; its
     first firing is 2026-12-08 at 01:43 New York (`systemctl list-timers`): checked the next morning,
     it does not hold up the close. `check_r2.sh`: upload and list
     work, delete refused by the 7-day lock, bucket listing refused. Restore test from R2
     `20261207T161541Z`: GREEN (Vault and Nautobot, section 6, h6).
8. Docs, README, ACKNOWLEDGMENTS (if a new source), `status.json` phase 6 done, in the same push.
   - **Evidence:** this push: docs/06 (this section, h5-h6 as built, B7 `file_commit`), docs/02 §2,
     README (backups, the layout without the empty `backups/` placeholder, B9), ACKNOWLEDGMENTS
     (age, rclone, Cloudflare R2, NIST SP 800-53 CP-9, RFC 5216 and 6614), `status.json` phase 6 done
     and phase 7 active.

## 8. Build order

| Step | What |
|---|---|
| a | `svc-backup`: TACACS+ user (read-only profile), password into Vault (`load-secrets.sh`), `check_tacacs.py` cases |
| b | Vault: `nautobot` policy reads `svc-backup` (root ceremony); `check_vault.py` cases (Nautobot reads it; reads no other account; collector can't read it) |
| c | Seed: two Secrets, Secrets Group `lab-backup`, device Secrets Group on the six routers; config context `tcp_port: 443` for platform `arista_eos` (with schema), so the connectivity test checks eAPI; seed rerun `0 created, 0 updated` |
| d | Worker: CA bundle and `SSL_CERT_FILE` (worker only), NAPALM options in config context `lab-nornir` (B1, B2; no image rebuild); prove Git sync, TLS to a router and to GitHub, refusal without the lab root |
| e | Replacement rules: generator, catch-alls, CI test, applied to Golden Config; **then the first backup** (br1, then all six), so no secret value ever reaches the backup repository's history; a second run to find lines for B6 |
| f | `collector backups` and its offline tests |
| g | The daily scheduled job in Nautobot; the orchestrator's post-push backup and run-record field |
| h | Vault snapshot and Nautobot dump: `age` key pair (Tony), R2 bucket, lock, lifecycle and token (Tony, dashboard), `snapshot` AppRole (root ceremony), timer, restore tests |
| i | Close: done criteria with evidence, docs, README, `status.json`. Added at the close: the post-push backup names the commit holding the file (criterion 4), and a live red proof (`check_backups_red.py`, criterion 5) |

## Sources

- NAF Framework: https://reference.networkautomation.forum/Framework/Framework/
- Golden Config backups: https://docs.nautobot.com/projects/golden-config/en/latest/user/app_feature_backup/
- nautobot-plugin-nornir credentials: https://docs.nautobot.com/projects/plugin-nornir/en/latest/user/app_feature_credentials/
- Source read, at the image's versions: nautobot-golden-config 3.1.0 (`nornir_plays/config_backup.py`,
  `utilities/helper.py`), nautobot-plugin-nornir 3.4.0 (`plugins/credentials/nautobot_secrets.py`,
  `plugins/inventory/nautobot_orm.py`, `constants.py`), nornir-nautobot 5.0.1
  (`plugins/tasks/dispatcher/default.py`), NAPALM 5.2.0 (`eos/eos.py`), pyeapi 1.0.4
  (`client.py`, `eapilib.py`), netutils 1.19.2 (`config/clean.py`)
- DISA Arista MLS EOS 4.X NDM STIG, ARST-ND-000820 (docs/04)
- NIST SP 800-53 Rev. 5, CP-9 System Backup and CP-9(1) Testing for Reliability and Integrity
- Cloudflare R2: pricing https://developers.cloudflare.com/r2/pricing/, API tokens https://developers.cloudflare.com/r2/api/tokens/,
  bucket locks https://developers.cloudflare.com/r2/buckets/bucket-locks/, get started https://developers.cloudflare.com/r2/get-started/
- age: https://github.com/FiloSottile/age
