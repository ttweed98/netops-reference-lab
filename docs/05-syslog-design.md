# Syslog design: two receivers, mutual TLS

**Status:** approved 2026-12-04 (rsyslog, mutual TLS, 90-day retention). Built in Phase 4, before the first push, so the first change is itself logged.
**Closes:** DISA ARST-ND-000850 (CAT I, central log server) and NSA *Network Infrastructure Security Guidance* §6 (two remote syslog servers). Router-side lines from `docs/04-stig-audit.md`.
**NAF:** syslog is a Collector input. Observability (Phase 7) reads it alongside state, intent and change history.

## 1. What gets built

| | `syslog-01` | `syslog-02` |
|---|---|---|
| Address | `10.255.100.71` | `10.255.100.72` |
| Network | `netops-mgmt` only; no port published on the host | same |
| Listens | TCP 6514, syslog over TLS (RFC 5425) | same |
| Stack | `services/compose.yaml`, project `netops-services`, next to TACACS+ and NTP | same |

Every router sends every message to **both** receivers. There is no active/standby logic: losing one receiver loses nothing.

## 2. Software: rsyslog

rsyslog is the reference implementation of the IETF syslog standards: it supports RFC 5424 (format), 5425 (TLS) and 5426 (UDP), and buffers locally when a receiver is unavailable. Its original author also wrote RFC 5424. syslog-ng does the same job; the deciding factors were the standards lineage and its being the default on the major Linux distributions.

The image is built from a pinned Alpine base with pinned `rsyslog` and TLS-driver packages (versions recorded in `standards/versions.md` when built).

## 3. Transport: mutual TLS

- **RFC 5425 over TCP 6514.** TLS protects log messages against eavesdropping, modification and masquerade between router and receiver. RFC 9662 updates the mandatory cipher suites (ECDHE with AES-GCM preferred over RSA/CBC). TLS 1.2 and 1.3 only (NIST SP 800-52r2).
- **Both sides present a certificate from the lab CA** (Vault `pki_int`, design doc §4.2):
  - **Receivers:** new Vault role `syslog-server`: server authentication only, names `syslog-0N.mgmt.netops.internal` plus the IP SAN, 30 days. Key and CSR generated inside each container; the key never leaves it.
  - **Routers:** the existing `mgmt.crt`. The `router-mgmt` role gains `client_flag=true`, so one router certificate serves eAPI and gNMI (as a server) and syslog (as a client). One admin step in Vault (a role update).
- **Receivers accept only lab routers:** the peer certificate must chain to the lab root and carry a name under `*.mgmt.netops.internal`. A device without a lab certificate cannot send logs, so forged messages from elsewhere are refused.

## 4. Router configuration (syntax proven on cEOS 4.34.0F, 2026-12-04)

```
logging vrf MGMT host 10.255.100.71 6514 protocol tls ssl-profile LAB-SYSLOG
logging vrf MGMT host 10.255.100.72 6514 protocol tls ssl-profile LAB-SYSLOG
logging format rfc5424
!
management security
   ssl profile LAB-SYSLOG
      tls versions 1.2 1.3
      certificate mgmt.crt key mgmt.key
      trust certificate lab-root.crt
```

- `tests/ceos/syslog_check.sh`: every line accepted in an aborted session; running config unchanged.
- The certificate install (design doc §4.13) gains one step: the **lab root certificate** goes on the router as `lab-root.crt`, the trust anchor for the receivers' certificates.
- `logging format hostname fqdn` is also accepted. It waits for Phase 5, when routers get a DNS domain.
- The CP-ACL needs no change: the router opens the connection, and its return traffic is `tracked`.

## 5. Format

**RFC 5424**: structured header, full timestamp with time zone, and high-resolution time (`logging format timestamp high-resolution`, already rendered). Phase 7 lines up events from different devices by these timestamps, so both receivers and all routers keep NTP time.

## 6. Storage and retention

- One file per router per day on each receiver: `/var/log/remote/<source-ip>/<YYYY-MM-DD>.log`, on a named Docker volume per receiver. Files are named by the connection's **source address**, not by the hostname inside the message: the address is what TLS and the network vouch for, while a sender can write any hostname. The addressing plan keeps it readable (`10.255.<site>.1`). (Changed from hostname during the build, 2026-12-04.)
- **Kept 90 days, then deleted** by a daily cleanup job in the container. NIST SP 800-92 leaves retention to organizational policy. 90 days matches the PCI DSS benchmark of the most recent three months immediately available, and is long enough to cover the lab's whole build-and-demo period.
- Files are readable only by the rsyslog process and root inside the container.

## 7. Verification (the "done" test)

1. Both receivers healthy; each presents a certificate the lab root verifies.
2. **Mutual TLS proven both ways:** a test client with a lab certificate is accepted; one without a certificate, and one signed by a different CA, are refused.
3. **Live from a router** (after br1's certificate install): br1 holds TLS sessions to both receivers, and a test message (`send log level informational message …`) appears in both files, in RFC 5424 format.
4. **Failover:** with `syslog-01` stopped, messages still arrive at `syslog-02`; after restart, both receive again.
5. A login, a failed login and a config change on br1 all appear (the STIG accounting lines from `docs/04`).

**Results (all passed):**

| Test | When and how | Result |
|---|---|---|
| 1, 2 | 2026-12-04, `services/tests/check_syslog.py` (16 checks) | Both receivers healthy and verified by the lab root; a lab client accepted, a client without a certificate and one from another CA refused |
| 3 | Every push since 2026-12-04 (orchestrator verification) | `send log` test message stored at both receivers, from each of the six routers |
| 4 | 2026-12-05, `tests/ceos/syslog_live_check.py failover`, br1 sending | syslog-01 stopped: br1's message reached syslog-02 in 0.1 s. syslog-01 back (31 s down, new certificate from Vault): br1's first message reached it 0.2 s after it was healthy, with no action on the router. **EOS does not queue for a receiver that is down:** the message sent during the outage is only at syslog-02. That is what the second receiver is for |
| 5 | 2026-12-05, `… syslog_live_check.py events` on br1 | All at both receivers: `%AAA-5-LOGIN` and `%AAA-5-LOGOUT` (user, source address, `sshd`), `%AAA-4-LOGIN_FAILED` (user, source, reason), and six config-session lines for a timed commit and its abort, ending in "The system configuration has been rolled back" |

## 8. Fallback

If cEOS accepts the TLS lines but cannot hold a TLS session in practice (the container uses the Linux network stack, as with TCP-AO), the routers send RFC 5424 over plain TCP instead, recorded as **DV-9** with compensating controls: an out-of-band management network, and a plain-TCP listener added on the receivers that accepts only `10.255.0.0/16`. The receivers keep TLS for any client that can use it. The config-context schema allows `tls` only, so the fallback needs a recorded DV-9 decision and a schema change; it can't creep in unnoticed.

## 9. Later phases

- **Phase 7:** the log files feed the evidence view (Grafana), next to telemetry and compliance. A log shipper or Loki remains a v2 decision.
- **Phase 5:** `logging format hostname fqdn` once DNS exists; the RADIUS and DHCP servers log here too.
- Receiver certificates: each receiver keeps its key and gets a new 30-day certificate from Vault **at every start**. The healthcheck turns unhealthy when fewer than 7 days remain. Since 2026-12-05 the scheduled renewal (docs/02 §4.13, standing approval SA-001, daily) restarts a receiver when its certificate has 10 or fewer days left, one receiver at a time, only while the other is healthy.

## Sources

- RFC 5424 (syslog protocol), RFC 5425 (TLS transport), RFC 5426 (UDP), RFC 9662 (updated TLS cipher suites for syslog)
- NIST SP 800-92, *Guide to Computer Security Log Management*, and the SP 800-92r1 draft; NIST SP 800-52r2 (TLS)
- NSA *Network Infrastructure Security Guidance* §6; DISA Arista MLS EOS 4.X NDM STIG ARST-ND-000790, -000850
- PCI DSS v4.0 requirement 10.5.1 (retention benchmark)
- Arista EOS: *System Event Logging*; TOI *Syslog with TLS support*
- rsyslog documentation
