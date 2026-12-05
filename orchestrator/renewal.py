"""Renew one router's management certificate (design doc §4.13: renewal keeps the key).

    1  run ID; lock the router (the same lock as a push: never both at once)
    2  Active in Nautobot; pre-check green (reachable, release, no open session or timer)
    3  is renewal due? (the executor reads the router; nothing changes)
    4  show the current certificate; approval by typing the run ID
    5  the executor renews: CSR from the kept key, Vault signs, mgmt.crt replaced, the new
       certificate served and verified; if not, the previous one is put back
    6  syslog: a test message reaches both receivers (LAB-SYSLOG uses the same certificate)
    7  run record, committed and pushed

Scheduled runs (orchestrator/scheduled.py) pass a standing approval (orchestrator/
standing.py, approvals/certificate-renewal.yml) instead of asking: step 4 records it
as the approver. A standing approval never covers --early.

Outcomes: renewed, no change (not due), cancelled, refused, failed (the previous
certificate was put back, or syslog did not arrive), and "restore unconfirmed" when
neither the new nor the previous certificate is proven in service.

Proven on dc-core-02 (tests/ceos/cert_renew_check.py, 2026-12-05): EOS serves a
replaced mgmt.crt by itself, with no config change; eAPI drops for about 2 s.
"""

import time

from executor.accounts import Phase
from executor.precheck import GREEN, GREY, RED
from orchestrator import approval
from orchestrator import standing as sa
from orchestrator import receivers as rx
from orchestrator.lock import Locked, device_lock
from orchestrator.runrecord import RunRecord

SYSLOG_WAIT_S = 30   # proof: the test message reached both receivers in 0.2 s


class Stop(Exception):
    def __init__(self, outcome: str, reason: str):
        super().__init__(reason)
        self.outcome, self.reason = outcome, reason


def run_renewal(device: str, client_factory, store, early: bool = False, read=input, write=print,
                lock_root=None, receivers=rx, poll_s: float = 2.0, standing: dict | None = None,
                keep_no_change: bool = True) -> RunRecord:
    """keep_no_change=False (scheduled runs): a router that was not due gets no run record,
    because nothing changed; the scheduled run's summary still lists it."""
    rec = RunRecord(device, "renew")
    how = " early" if early else (f" scheduled, {standing['id']}" if standing else "")
    write(f"Run {rec.run_id} (renew{how}) on {device}")
    if standing:
        rec.set(scheduled=True)
    if standing and early:
        rec.finish("refused", f"standing approval {standing['id']} does not cover --early")
        rec.data["saved"] = store.save(rec)
        write(f"REFUSED: {rec.data['reason']}")
        return rec
    problem = store.ready()
    if problem:
        rec.finish("refused", f"run records can't be saved: {problem}")
        write(f"REFUSED: {rec.data['reason']}")
        return rec
    lock_kw = {"root": lock_root} if lock_root else {}
    try:
        with device_lock(device, rec.run_id, **lock_kw):
            try:
                _steps(device, rec, client_factory, early, read, write, receivers, poll_s, standing)
            except Stop as stop:
                rec.finish(stop.outcome, stop.reason)
            except Exception as err:   # a bug or an outage in our own code
                rec.finish("failed", f"{type(err).__name__}: {err}")
    except Locked as err:
        rec.finish("refused", str(err))
    if rec.data["outcome"] == "no change" and not keep_no_change:
        saved = {"file": None, "pushed": None, "error": "not due: no run record (scheduled run)"}
    else:
        saved = store.save(rec)
    rec.data["saved"] = saved
    write(f"Outcome: {rec.data['outcome']} ({rec.data.get('reason', '')})")
    write(f"Run record: {saved.get('file')} pushed={saved.get('pushed')} {saved.get('error', '')}")
    return rec


def _steps(device, rec, client_factory, early, read, write, receivers, poll_s, standing=None):
    rec.step(1, "run ID and lock", GREEN, rec.run_id)
    client = client_factory(device)
    rec.set(nautobot_status=client.status, early=early)

    # 2. Active, pre-check
    if client.status != "Active":
        raise Stop("refused", f"Nautobot status {client.status}: renewal is for Active routers "
                              "(a Staged router gets its certificate in its first push)")
    pre = client.precheck()
    rec.step(2, "pre-check", pre["status"], evidence=pre)
    if pre["status"] != GREEN:
        raise Stop("refused", "pre-check not green")

    # 3. due?
    plan = client.renewal(plan=True, early=early)
    rec.step(3, "renewal due", plan["status"], evidence=plan)
    if plan["status"] != GREEN:
        raise Stop("refused", "the installed certificate is not renewable: " +
                   "; ".join(c["detail"] for c in plan["checks"] if c["status"] != GREEN))
    if not plan.get("due"):
        raise Stop("no change", plan["checks"][0]["detail"])

    # 4. approval
    cur = plan["current"]
    write("=" * 78)
    write(f"Run {rec.run_id}: renew the management certificate on {device}")
    write(f"  current: serial {cur['serial']}, expires {cur['not_after']} ({cur['days_left']} days left)")
    write("  new:     30 days from Vault (pki_int, role router-mgmt), same key (mgmt.key kept)")
    write("  effect:  eAPI drops for about 2 s while EOS starts serving it; no config change")
    write("=" * 78)
    decision = sa.decision(standing) if standing else approval.ask(rec.run_id, read)
    rec.set(approval=decision)
    rec.step(4, "approval", GREEN if decision["approved"] else RED, f"by {decision['approver']}")
    if not decision["approved"]:
        raise Stop("cancelled", "not approved")

    # 5. renew
    r = client.renewal(plan=False, early=early)
    rec.step(5, "renew", r["status"], evidence=r)
    if r["status"] != GREEN:
        if r.get("restored") is False:
            raise Stop("restore unconfirmed", "the new certificate is not in service and the previous one is "
                       "not proven back: check eAPI by hand (docs/02 §4.13), before anything else")
        if r.get("restored"):
            raise Stop("failed", "the new certificate was not in service; the previous one is back")
        raise Stop("failed", "renewal stopped before the certificate was replaced; nothing changed")
    rec.set(certificate_before=r.get("previous"), certificate_after=r.get("certificate"))

    # 6. syslog still reaches both receivers (LAB-SYSLOG presents the same certificate)
    # a fresh message each poll until both receivers hold one (EOS drops a message sent while
    # LAB-SYSLOG's TLS session is reopening; docs/05 §7 test 4)
    marker = f"netops-lab-renew-{rec.run_id}"
    sent = client.send_log(Phase.CONFIRMED, marker)
    markers = [marker] if sent.get("ok") else []
    found, t0 = {}, time.monotonic()
    while markers:
        found = {}
        for m in markers:
            for name, (ok, detail) in receivers.check_all(client.router.ip, m).items():
                if found.get(name, (None,))[0] is not True:
                    found[name] = (ok, detail)
        if all(ok for ok, _ in found.values()) or time.monotonic() - t0 >= SYSLOG_WAIT_S:
            break
        time.sleep(poll_s)
        again = client.send_log(Phase.CONFIRMED, f"{marker}-{len(markers) + 1}")
        if again.get("ok"):
            markers.append(f"{marker}-{len(markers) + 1}")
    arrived = bool(found) and all(ok for ok, _ in found.values())
    status = GREEN if arrived else (RED if sent.get("ok") else GREY)
    rec.step(6, "syslog at both receivers", status,
             "; ".join(f"{k}: {d}" for k, (_, d) in found.items()) or sent.get("error", "not sent"))
    if not arrived:
        raise Stop("failed", "renewed, but the syslog test message did not reach both receivers")
    rec.finish("renewed", f"serial {r['previous']['serial']} -> {r['certificate']['serial']}, "
                          f"expires {r['certificate']['not_after']}")
