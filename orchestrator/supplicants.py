"""Give the branch hosts their 802.1X certificates (docs/02 §5.16, step h4, S2), and renew
them (step h7).

    uv run python -m orchestrator supplicants [host ...]
    uv run python -m orchestrator supplicants --early <host>     (a person's proof run, E6)
    renew --scheduled calls this with the standing approval SA-001, one host at a time

Every branch host (Nautobot role `host`) if none named. The orchestrator never touches a host:
the executor (executor/supplicants.py) reads the sidecar, gets a CSR made from the host's key
inside it, has Vault's 802.1X CA sign it and installs the certificate.

  1  run ID; intent from Nautobot (the branch hosts; identity <host>.netops.internal);
     the 802.1X CA from Vault (public); locks on each host
  2  run records can be saved
  3  read each sidecar; plan: a certificate where there is none, or where it does not name the
     host, is not from the 802.1X CA, has RENEW_DAYS or fewer left, or does not match the key.
     A sidecar that is not running or has no key: refused, nothing changed
     A renewal (--early, or the scheduled run) also needs, before anything changes: both
     RADIUS servers healthy, the host's router enforcing 802.1X, the host AUTHENTICATED and
     the router's port Authorized. The scheduled run renews only a certificate whose one
     problem is its days left; --early is never covered by the standing approval
  4  approval: the plan; a person types the run ID (skipped when there is nothing to do), or
     the standing approval in the scheduled run
  5  the executor installs each certificate (the previous one kept for the undo) and has
     wpa_supplicant read it and authenticate with it at once
  6  verify, repeated until green or the window closes: the certificate checks again,
     wpa_supplicant running on eth1, the host's data-plane checks no worse than before; where
     the router enforces 802.1X, the host AUTHENTICATED and the port Authorized (E5); for a
     certificate this run replaced, a new serial and a RADIUS "Login OK" for the host since
     the install (the new certificate is in use)
  7  red after the apply: the executor puts back exactly the previous certificate (or none),
     and the sidecar is read again to prove it
  8  run record

Outcomes: applied, no change, refused, cancelled, rolled back, rollback failed, failed.
Exit code 0 for applied and no change.

Runbook: a new branch host, or a sidecar recreated with a new volume (new key), shows red in
`executor supplicants --check`; this command gives it a certificate. Renewal: step h7.
"""

import datetime as dt
import time
from contextlib import ExitStack

from executor import supplicants as ex_supplicants
from executor import vault
from executor.precheck import GREEN, GREY, RED
from orchestrator import approval
from orchestrator import standing as sa
from orchestrator.lock import Locked, device_lock
from orchestrator.runrecord import RunRecord

CA_MOUNT = "pki_8021x"
VERIFY_WINDOW_S = 90    # the entrypoint looks for a first certificate every 5 s, then starts wpa_supplicant;
                        # a round over four DHCP hosts takes ~11 s (their data-plane checks), measured live;
                        # an 802.1X authentication took 4-23 s (h5: radius-02 alone 22.8 s)
POLL_S = 3


class Stop(Exception):
    def __init__(self, outcome: str, reason: str):
        super().__init__(reason)
        self.outcome, self.reason = outcome, reason


def run_supplicants(names, store, ex=ex_supplicants, ca=lambda: vault.ca_pem(CA_MOUNT),
                    sign=vault.sign_host_csr, read=input, write=print, lock_root=None,
                    sleep=time.sleep, clock=time.monotonic, window_s: float = VERIFY_WINDOW_S,
                    poll_s: float = POLL_S, early: bool = False, standing: dict | None = None,
                    now=lambda: dt.datetime.now(dt.timezone.utc)) -> RunRecord:
    label = names[0] if names and len(names) == 1 else "supplicants"
    rec = RunRecord(label, "supplicants")
    rec.set(early=early, scheduled=standing is not None)
    write(f"Run {rec.run_id} (supplicants{', early' if early else ''}{', scheduled' if standing else ''}): "
          f"{', '.join(names) if names else 'every branch host'}")
    if standing is not None and early:
        rec.finish("refused", "renewing early is never covered by the standing approval")
        return _save(rec, store, write)
    if early and len(names or []) != 1:
        rec.finish("refused", "--early renews exactly one named host per run")
        return _save(rec, store, write)
    try:
        intents = ex.intents(names or None)
        ca_pem = ca()
    except Exception as err:    # IntentError, Nautobot or Vault unreachable
        rec.step(1, "intent", RED, f"{type(err).__name__}: {err}")
        rec.finish("refused", f"intent: {err}")
        return _save(rec, store, write)
    if not intents:
        rec.finish("refused", "no branch host (role host) in Nautobot")
        return _save(rec, store, write)
    rec.set(hosts=[s.identity for s in intents])
    rec.step(1, "intent", GREEN, ", ".join(s.identity for s in intents) + f"; CA from {CA_MOUNT}")
    problem = store.ready()
    if problem:
        rec.finish("refused", f"run records can't be saved: {problem}")
        return _save(rec, store, write)
    rec.step(2, "run records", GREEN, "ready")
    lock_kw = {"root": lock_root} if lock_root else {}
    done: dict = {}
    try:
        with ExitStack() as locks:
            for s in intents:
                locks.enter_context(device_lock(s.name, rec.run_id, **lock_kw))
            try:
                _steps(rec, intents, ex, ca_pem, sign, read, write, sleep, clock, window_s, poll_s, done,
                       early, standing, now)
            except Stop as stop:
                rec.finish(stop.outcome, stop.reason)
            except Exception as err:
                reason = f"{type(err).__name__}: {err}"
                if any(done.values()):
                    outcome, why = _undo(rec, intents, ex, done, write)
                    reason += f"; {outcome}: {why}"
                rec.finish("failed", reason)
    except Locked as err:
        rec.finish("refused", str(err))
    return _save(rec, store, write)


def _save(rec, store, write):
    saved = store.save(rec)
    rec.data["saved"] = saved
    write(f"Outcome: {rec.data['outcome']} ({rec.data.get('reason', '')})")
    write(f"Run record: {saved.get('file')} pushed={saved.get('pushed')} {saved.get('error', '')}")
    return rec


def _steps(rec, intents, ex, ca_pem, sign, read, write, sleep, clock, window_s, poll_s, done,
           early=False, standing=None, now=None):
    plans, problems, dataplane, before, serials = {}, [], {}, {}, {}
    for s in intents:
        st = ex.read_state(s)
        actions, why = ex.plan(s, st, ca_pem, early=early)
        plans[s.name] = actions
        problems += [f"{s.name}: {p}" for p in why]
        rec.step(3, f"plan {s.name}", RED if why else GREEN,
                 "; ".join(why) or ("; ".join(a["what"] for a in actions) or "certificate as intended"))
        if not why:
            dataplane[s.name] = ex.dataplane_problems(s.name)
            before[s.name] = st.get("cert")     # an undo must leave exactly this
            serials[s.name] = ex.serial(st)
    rec.set(plan={n: [a["what"] for a in p] for n, p in plans.items()},
            dataplane_before={n: p for n, p in dataplane.items()}, serial_before=serials)
    if problems:
        raise Stop("refused", "; ".join(problems) + " (nothing changed; start or fix the sidecar first)")

    renewing = [s for s in intents if plans[s.name]] if (early or standing is not None) else []
    if standing is not None:
        wider = [f"{s.name}: {plans[s.name][0]['what']}" for s in renewing if not plans[s.name][0].get("only_due")]
        if wider:
            raise Stop("refused", "not covered by the standing approval (only a certificate whose one problem is "
                                  "its days left): " + "; ".join(wider))
    if renewing:
        pre = _renewal_preconditions(renewing, ex)
        rec.step(3, "renewal pre-conditions", GREEN if not pre else RED,
                 "; ".join(pre) or "both RADIUS servers healthy; each host AUTHENTICATED, its port Authorized")
        if pre:
            raise Stop("refused", "; ".join(pre) + " (nothing changed: a renewal starts only from a working host)")

    todo = {n: p for n, p in plans.items() if p}
    if todo:
        write("=" * 78)
        write(f"Run {rec.run_id}: 802.1X certificates for the branch hosts (CA {CA_MOUNT}, role host-8021x)")
        for s in intents:
            for a in plans[s.name]:
                write(f"  {s.name:<12} {a['what']}")
            if not plans[s.name]:
                write(f"  {s.name:<12} certificate as intended")
        write("  the key stays in each sidecar; no address or DHCP client is touched")
        write("=" * 78)
        decision = sa.decision(standing) if standing is not None else approval.ask(rec.run_id, read)
        rec.set(approval=decision)
        rec.step(4, "approval", GREEN if decision["approved"] else RED, f"by {decision['approver']}")
        if not decision["approved"]:
            raise Stop("cancelled", "not approved")
        since = (now or (lambda: dt.datetime.now(dt.timezone.utc)))() - dt.timedelta(seconds=2)
        rec.set(installed_since=since.strftime("%Y-%m-%dT%H:%M:%SZ"))
        for s in intents:
            if not plans[s.name]:
                continue
            res = ex.apply(s, plans[s.name], sign)
            done[s.name] = {"applied": res["applied"], "before": before.get(s.name)}
            rec.step(5, f"apply {s.name}", GREEN if res["ok"] else RED,
                     "; ".join(a["what"] for a in res["applied"]) + (f"; FAILED {res['error']}" if not res["ok"] else ""))
            if not res["ok"]:
                outcome, why = _undo(rec, intents, ex, done, write)
                raise Stop(outcome, f"apply failed on {s.name}: {res['error']}; {why}")
    else:
        rec.step(4, "approval", GREEN, "nothing to change")
        since = None

    replaced = {n: serials.get(n) for n in todo}
    status, evidence = _verify(intents, ex, ca_pem, dataplane, sleep, clock, window_s, poll_s, replaced, since)
    rec.step(6, "verify", status, evidence=evidence)
    if status == GREEN:
        rec.set(serial_after={n: c["detail"].split("serial ")[-1].split(" ")[0]
                              for n in todo for c in evidence["checks"] if c["check"] == f"{n} new certificate"})
        rec.finish("applied" if todo else "no change",
                   "every host's certificate names it, is from the 802.1X CA and matches its key; "
                   "wpa_supplicant runs; the data plane is as before"
                   + ("; each replaced certificate is new and logged in over RADIUS" if todo else ""))
        return
    if not todo:
        raise Stop("failed", "nothing to change, but verification is not green: read the checks")
    outcome, why = _undo(rec, intents, ex, done, write)
    raise Stop(outcome, f"verification not green; {why}")


def _renewal_preconditions(hosts, ex) -> list[str]:
    """Why a renewal must not start (empty when it may): it changes a host that works, so it
    starts only from one that does, with both servers able to answer its re-authentication."""
    out = []
    bad = {sv: h for sv, h in ex.radius_health().items() if h != "healthy"}
    if bad:
        out.append("RADIUS not ready: " + ", ".join(f"{sv} {h}" for sv, h in bad.items()))
    for s in hosts:
        d = ex.dot1x_state(s)
        if d.get("enforced") is None:
            out.append(f"{s.name}: 802.1X enforcement unknown ({d.get('error')})")
            continue
        if not d["enforced"]:
            out.append(f"{s.name}: its router does not enforce 802.1X ({d.get('why')}); use the install run")
            continue
        pae = ((ex.read_state(s).get("wpa")) or {}).get("Supplicant PAE state")
        if pae != "AUTHENTICATED":
            out.append(f"{s.name}: supplicant {pae}, not AUTHENTICATED")
        if d.get("port_status") != "authorized":
            out.append(f"{s.name}: {d['router']} {d['port']} Port status {d.get('port_status')} "
                       f"{d.get('port_error') or ''}".rstrip())
    return out


def _verify(intents, ex, ca_pem, dataplane, sleep, clock, window_s, poll_s, replaced=None, since=None):
    replaced = replaced or {}
    t0, n = clock(), 0
    while True:
        n += 1
        checks = []
        for s in intents:
            st = ex.read_state(s)
            d = ex.dot1x_state(s)
            checks += [{**c, "check": f"{s.name} {c['check']}"} for c in ex.conformance(s, st, ca_pem, dot1x=d)]
            new = sorted(set(ex.dataplane_problems(s.name)) - set(dataplane.get(s.name, [])))
            checks.append({"check": f"{s.name} data plane as before", "status": GREEN if not new else RED,
                           "detail": "no new problem" if not new else "; ".join(new)})
            if s.name in replaced:
                now_serial, old = ex.serial(st), replaced[s.name]
                checks.append({"check": f"{s.name} new certificate",
                               "status": GREEN if now_serial and now_serial != old else RED,
                               "detail": f"serial {now_serial} (was {old})"})
                if d.get("enforced"):
                    servers = ex.logins_since(s.identity, since)
                    checks.append({"check": f"{s.name} RADIUS login since the install",
                                   "status": GREEN if servers else RED,
                                   "detail": f"Login OK on {', '.join(servers)}" if servers
                                   else "no Login OK for it yet on either server"})
        blocking = [c for c in checks if c.get("blocking", True) and c["status"] != GREEN]
        if not blocking or clock() - t0 >= window_s:
            break
        sleep(poll_s)
    status = GREEN if not blocking else (GREY if all(c["status"] == GREY for c in blocking) else RED)
    checks.append({"check": "rounds", "status": status, "detail": f"{n} round(s), {clock() - t0:.0f} s"})
    return status, {"checks": checks}


def _undo(rec, intents, ex, done, write) -> tuple[str, str]:
    """The executor puts back exactly the certificate each host had before this run (or none).
    Proof: the sidecar is read again and holds that certificate."""
    problems = []
    for s in intents:
        entry = done.get(s.name)
        if not entry or not entry["applied"]:
            continue
        res = ex.undo(s, entry["applied"])
        st = ex.read_state(s)
        back = st.get("ok") and (st.get("cert") or None) == (entry["before"] or None)
        errs = [f"{s.name}: {e}" for e in res["errors"]]
        if not back:
            errs.append(f"{s.name}: the certificate is not the one it had before")
        problems += errs
        rec.step(7, f"undo {s.name}", GREEN if not errs else RED,
                 ("previous certificate back" if entry["before"] else "certificate removed (it had none)")
                 + (f"; {errs}" if errs else ""))
    if problems:
        reason = ("undo incomplete: " + "; ".join(problems)
                  + " (fix by hand with `docker exec`, then run `executor supplicants --check`)")
        write(f"ROLLBACK FAILED: {reason}")
        return "rollback failed", reason
    return "rolled back", "every certificate this run installed was taken back"
