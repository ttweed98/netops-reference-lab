"""Publish Nautobot's DNS records to a plane's name servers (design doc §5.10).

    uv run python -m orchestrator dns [view]          (default view: mgmt)

The orchestrator never talks to a name server itself: the executor (executor/dns.py)
reads and updates the zones, signed with its own TSIG key.

  1  run ID; intent from Nautobot: the view's zones, its hidden primary and secondaries
  2  run records can be saved; the executor's TSIG key from Vault; lock on the view
  3  read each zone from the hidden primary (zone transfer signed with the executor's
     key) and work out what differs from intent for A, PTR and the apex NS set. Other
     record types are left alone and reported. Names Kea DDNS owns (data view,
     docs/02 §5.12) are set aside: counted, never deleted, never reported as stray
  4  approval: every add and delete, per zone; a person types the run ID (skipped when
     nothing differs)
  5  one signed RFC 2136 update per zone to the hidden primary
  6  verify, repeated until green or the window closes: the primary's zone equals
     intent; each secondary's SOA serial equals the primary's (NOTIFY and transfer
     done); every record in intent is answered, forward and reverse, by every secondary
  7  red after an update: the orchestrator decides to undo; the executor sends the
     inverse update (deletes what this run added, adds back what it deleted) and the
     zones are read again to prove it
  8  run record

Outcomes: published, no change, refused, cancelled, rolled back, rollback failed, failed.
Exit code 0 for published and no change.
"""

import time

from executor import dns as ex_dns
from executor.precheck import GREEN, GREY, RED
from orchestrator import approval
from orchestrator.lock import Locked, device_lock
from orchestrator.runrecord import RunRecord

VERIFY_WINDOW_S = 60    # NOTIFY, then each secondary transfers; seen at 0.1 s on first start
POLL_S = 3


class Stop(Exception):
    def __init__(self, outcome: str, reason: str):
        super().__init__(reason)
        self.outcome, self.reason = outcome, reason


def run_dns(view, store, ex=ex_dns, read=input, write=print, lock_root=None, sleep=time.sleep,
            clock=time.monotonic, window_s: float = VERIFY_WINDOW_S, poll_s: float = POLL_S) -> RunRecord:
    rec = RunRecord(f"dns-{view}", "dns")
    write(f"Run {rec.run_id} (dns): publish Nautobot's records for view {view}")
    try:
        zones = ex.zones(view)
        srv = ex.servers(zones)
        ctrl = ex.control_addresses(srv)
        owned = ex.ddns_ownership(view)["zones"]
    except ex.DNSIntentError as err:
        rec.step(1, "intent", RED, str(err))
        rec.finish("refused", f"intent: {err}")
        return _save(rec, store, write)
    # The executor reaches the servers at their control addresses (the management address
    # for a data-plane server: the lab host has no route into the data plane, docs/02 §5.10)
    primary, secondaries = ctrl["primary"][1], [ip for _, ip in ctrl["secondaries"]]
    want = {z.name: ex.intended(z) for z in zones}
    rec.set(view=view, primary=srv["primary"], secondaries=srv["secondaries"], control=ctrl,
            intent={z.name: len(want[z.name]) for z in zones},
            ddns_owned={z: e["subdomains"] for z, e in owned.items()})
    rec.step(1, "intent", GREEN, f"{len(zones)} zones, {sum(len(w) for w in want.values())} records; primary "
                                 f"{srv['primary'][0]} {srv['primary'][1]} (reached at {primary}), secondaries "
                                 f"{', '.join(f'{n} {ip}' for n, ip in srv['secondaries'])} "
                                 f"(reached at {', '.join(secondaries)})")
    problem = store.ready()
    if problem:
        rec.finish("refused", f"run records can't be saved: {problem}")
        return _save(rec, store, write)
    try:
        key = ex.tsig_key(view)
    except Exception as err:
        rec.finish("refused", f"the executor's TSIG key could not be read from Vault: {type(err).__name__}: {err}")
        return _save(rec, store, write)
    rec.step(2, "run records and TSIG key", GREEN, f"key {key.name.to_text().rstrip('.')}")
    lock_kw = {"root": lock_root} if lock_root else {}
    sent: dict = {}
    try:
        with device_lock(f"dns-{view}", rec.run_id, **lock_kw):
            try:
                _steps(rec, zones, want, primary, secondaries, key, ex, read, write, sleep, clock, window_s, poll_s, sent,
                       owned)
            except Stop as stop:
                rec.finish(stop.outcome, stop.reason)
            except Exception as err:
                reason = f"{type(err).__name__}: {err}"
                if sent:
                    outcome, why = _undo(rec, zones, want, primary, key, ex, sent, write, owned)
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


def _read(ex, zone, primary, key, owned=None):
    try:
        return ex.read_live(zone, primary, key, owned=(owned or {}).get(zone))
    except Exception as err:
        return {"error": f"{type(err).__name__}: {err}"}


def _steps(rec, zones, want, primary, secondaries, key, ex, read, write, sleep, clock, window_s, poll_s, sent,
           owned=None):
    plans, before = {}, {}
    for z in zones:
        live = _read(ex, z.name, primary, key, owned)
        if "error" in live:
            rec.step(3, f"read {z.name}", GREY, live["error"])
            raise Stop("refused", f"{z.name} could not be read from the hidden primary {primary}: {live['error']}")
        before[z.name] = live
        plans[z.name] = ex.diff(want[z.name], live["records"])
        p = plans[z.name]
        rec.step(3, f"plan {z.name}", GREEN, f"serial {live['serial']}: +{len(p['add'])} -{len(p['delete'])}"
                 + (f"; left alone (DDNS-owned): {live['ddns']} records" if live.get("ddns") else "")
                 + (f"; left alone (not managed here): {live['other']}" if live["other"] else ""))
    rec.set(plan={n: {k: [" ".join(r) for r in v] for k, v in p.items()} for n, p in plans.items()},
            serial_before={n: b["serial"] for n, b in before.items()})

    todo = {n: p for n, p in plans.items() if p["add"] or p["delete"]}
    if todo:
        write("=" * 78)
        write(f"Run {rec.run_id}: DNS records from Nautobot to the hidden primary {primary}")
        for name, p in todo.items():
            write(f"  zone {name}: +{len(p['add'])} -{len(p['delete'])}")
            for r in p["delete"]:
                write(f"    - {r[0]} {r[1]} {r[2]}")
            for r in p["add"]:
                write(f"    + {r[0]} {r[1]} {r[2]}")
        write("  the SOA serial is raised by BIND; nothing else in the zones is touched")
        write("=" * 78)
        decision = approval.ask(rec.run_id, read)
        rec.set(approval=decision)
        rec.step(4, "approval", GREEN if decision["approved"] else RED, f"by {decision['approver']}")
        if not decision["approved"]:
            raise Stop("cancelled", "not approved")
        for z in zones:
            p = plans[z.name]
            if not (p["add"] or p["delete"]):
                continue
            ok, rcode = ex.send_update(z.name, primary, key, z.ttl, p["add"], p["delete"])
            rec.step(5, f"update {z.name}", GREEN if ok else RED, f"+{len(p['add'])} -{len(p['delete'])}: {rcode}")
            if not ok:
                if sent:
                    outcome, why = _undo(rec, zones, want, primary, key, ex, sent, write, owned)
                    raise Stop(outcome, f"update of {z.name} refused ({rcode}); {why}")
                raise Stop("failed", f"update of {z.name} refused ({rcode}); nothing was changed")
            sent[z.name] = {**p, "before": before[z.name]["records"]}
    else:
        rec.step(4, "approval", GREEN, "nothing differs")

    status, evidence = _verify(zones, want, primary, secondaries, key, ex, sleep, clock, window_s, poll_s, owned)
    rec.step(6, "verify", status, evidence=evidence)
    if status == GREEN:
        rec.finish("published" if todo else "no change",
                   "the hidden primary holds intent and both secondaries answer every record, serials equal")
        return
    if not todo:
        raise Stop("failed", "nothing differs at the primary, but verification is not green: read the checks")
    outcome, why = _undo(rec, zones, want, primary, key, ex, sent, write, owned)
    raise Stop(outcome, f"verification not green; {why}")


def _verify(zones, want, primary, secondaries, key, ex, sleep, clock, window_s, poll_s, owned=None):
    t0, n = clock(), 0
    while True:
        n += 1
        checks = []
        for z in zones:
            live = _read(ex, z.name, primary, key, owned)
            if "error" in live:
                checks.append({"check": f"{z.name} at the primary", "status": GREY, "detail": live["error"]})
                continue
            d = ex.diff(want[z.name], live["records"])
            checks.append({"check": f"{z.name} at the primary", "status": GREEN if not (d["add"] or d["delete"]) else RED,
                           "detail": f"serial {live['serial']}, {len(live['records'])} records"
                                     + (f"; missing {d['add'][:3]}, extra {d['delete'][:3]}" if d["add"] or d["delete"] else "")})
            groups = {}
            for owner, rtype, value in want[z.name]:
                groups.setdefault((owner, rtype), set()).add(value)
            for ip in secondaries:
                s = ex.serial_at(ip, z.name)
                checks.append({"check": f"{z.name} serial at {ip}",
                               "status": GREEN if s == live["serial"] else (GREY if s is None else RED),
                               "detail": f"{s} (primary {live['serial']})"})
                wrong = []
                for (owner, rtype), values in sorted(groups.items()):
                    got = ex.answers(ip, owner, rtype)
                    if got != values:
                        wrong.append(f"{owner} {rtype}: {sorted(got) if got is not None else 'no answer'}")
                checks.append({"check": f"{z.name} answered by {ip}", "status": GREEN if not wrong else RED,
                               "detail": f"{len(groups)} names" + (f"; wrong {wrong[:3]}" if wrong else "")})
        blocking = [c for c in checks if c["status"] != GREEN]
        if not blocking or clock() - t0 >= window_s:
            break
        sleep(poll_s)
    status = GREEN if not blocking else (GREY if all(c["status"] == GREY for c in blocking) else RED)
    checks.append({"check": "rounds", "status": status, "detail": f"{n} round(s), {clock() - t0:.0f} s"})
    return status, {"checks": checks}


def _undo(rec, zones, want, primary, key, ex, sent, write, owned=None) -> tuple[str, str]:
    """The inverse of what this run sent, zone by zone; proved by reading the zones again:
    each must hold exactly what it held before the run."""
    problems = []
    by_name = {z.name: z for z in zones}
    for name, p in sent.items():
        ok, rcode = ex.send_update(name, primary, key, by_name[name].ttl, p["delete"], p["add"])
        live = _read(ex, name, primary, key, owned)
        back = "error" not in live and live["records"] == p["before"]
        if not ok:
            problems.append(f"{name}: inverse update refused ({rcode})")
        if not back:
            problems.append(f"{name}: " + (live["error"] if "error" in live else "does not hold what it held before"))
        rec.step(7, f"undo {name}", GREEN if ok and back else RED, f"-{len(p['add'])} +{len(p['delete'])}: {rcode}")
    if problems:
        reason = "undo incomplete: " + "; ".join(problems) + " (read the zone with check_dns.sh and fix by hand)"
        write(f"ROLLBACK FAILED: {reason}")
        return "rollback failed", reason
    return "rolled back", "every record this run changed is back as it was"
