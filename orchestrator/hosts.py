"""Give Linux nodes their data-plane addresses from Nautobot (design doc §5.9).

    uv run python -m orchestrator hosts [node ...]

Every DC server (role `server`) and branch host (role `host`) if none named. The
orchestrator never touches a node itself: the executor (executor/hosts.py, and
executor/dhcp_hosts.py for branch hosts) reads and changes it.

Servers get a static address (§5.9). Branch hosts get one DHCP client per VLAN
(§5.13): the executor starts the clients; the leases (Kea, from Nautobot) give the
addresses, and verification proves each lease is Nautobot's reservation.

  1  run ID; intent from Nautobot for each node (address, gateway from the cabled
     core's SVI, route 10.0.0.0/8); locks on each node
  2  run records can be saved
  3  read each node; plan what intent needs and the node lacks. Anything on eth1 that
     intent does not hold is a conflict: refused, nothing changed
  4  approval: the plan; a person types the run ID (skipped when there is nothing to do)
  5  the executor applies the plan
  6  verify, repeated until green or the window closes: each node holds its intent, its
     management default route is the one it had before, it reaches its gateway, and it
     reaches every other node in the run (two nodes on different cores cross the iBGP
     routes between them). A branch host: every VLAN holds its reservation by lease,
     reaches its gateway from its own address, and its name and PTR answer on both
     data-plane secondaries (DDNS)
  7  red after the apply: the orchestrator decides to undo, the executor takes back
     exactly what this run added, and the nodes are read again to prove it
  8  run record

Outcomes: applied, no change, refused, cancelled, rolled back, rollback failed, failed.
Exit code 0 for applied and no change.

Addresses set with `ip` are lost when a container restarts (power loss, redeploy).
Runbook: after `containerlab redeploy`, run `executor hosts --check`; when it is red,
run this command. Nautobot stays the only copy of the addresses.
"""

import time
from contextlib import ExitStack

from executor import hosts as ex_hosts
from executor.precheck import GREEN, GREY, RED
from orchestrator import approval
from orchestrator.lock import Locked, device_lock
from orchestrator.runrecord import RunRecord

VERIFY_WINDOW_S = 30    # ARP and the first ping across the cores; no routing protocol on the node
DHCP_WINDOW_S = 90      # a branch host: 8 leases through the relay (each ~1 s, measured in step d) and DDNS
POLL_S = 3


class Stop(Exception):
    def __init__(self, outcome: str, reason: str):
        super().__init__(reason)
        self.outcome, self.reason = outcome, reason


def run_hosts(names, store, ex=ex_hosts, read=input, write=print, lock_root=None,
              sleep=time.sleep, clock=time.monotonic, window_s: float | None = None,
              poll_s: float = POLL_S) -> RunRecord:
    label = names[0] if names and len(names) == 1 else "hosts"
    rec = RunRecord(label, "hosts")
    write(f"Run {rec.run_id} (hosts): {', '.join(names) if names else 'every DC server and branch host'}")
    try:
        intents = ex.hosts(names or None)
    except ex.IntentError as err:
        rec.step(1, "intent", RED, str(err))
        rec.finish("refused", f"intent: {err}")
        return _save(rec, store, write)
    if not intents:
        rec.finish("refused", "no Linux node with a role handled here (server, host)")
        return _save(rec, store, write)
    if window_s is None:
        window_s = DHCP_WINDOW_S if any(ex.is_dhcp(h) for h in intents) else VERIFY_WINDOW_S
    rec.set(hosts=[ex.describe(h) for h in intents])
    rec.step(1, "intent", GREEN, "; ".join(ex.summary(h) for h in intents))
    problem = store.ready()
    if problem:
        rec.finish("refused", f"run records can't be saved: {problem}")
        return _save(rec, store, write)
    rec.step(2, "run records", GREEN, "ready")
    lock_kw = {"root": lock_root} if lock_root else {}
    done: dict = {}
    try:
        with ExitStack() as locks:
            for h in intents:
                locks.enter_context(device_lock(h.name, rec.run_id, **lock_kw))
            try:
                _steps(rec, intents, ex, read, write, sleep, clock, window_s, poll_s, done)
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


def _steps(rec, intents, ex, read, write, sleep, clock, window_s, poll_s, done):
    before, plans, conflicts = {}, {}, []
    for h in intents:
        st = ex.read_state(h)
        if not st.get("ok"):
            rec.step(3, f"read {h.name}", GREY, st.get("error", "unreadable"))
            raise Stop("refused", f"{h.name} could not be read: {st.get('error')}")
        actions, problems = ex.plan(h, st)
        before[h.name] = {k: st[k] for k in ("up", "addresses", "routes")}
        plans[h.name] = actions
        conflicts += [f"{h.name}: {p}" for p in problems]
        rec.step(3, f"plan {h.name}", RED if problems else GREEN,
                 "; ".join(problems) or ("; ".join(a["what"] for a in actions) or "nothing to do"))
    rec.set(before=before, plan={n: [a["what"] for a in p] for n, p in plans.items()})
    if conflicts:
        raise Stop("refused", "the nodes hold things intent does not: " + "; ".join(conflicts)
                   + " (nothing changed; a person decides)")

    todo = {n: p for n, p in plans.items() if p}
    if todo:
        write("=" * 78)
        write(f"Run {rec.run_id}: data-plane addresses from Nautobot (branch hosts: DHCP clients, Kea's reservations)")
        for h in intents:
            for a in plans[h.name]:
                write(f"  {h.name:<10} {a['what']}")
            if not plans[h.name]:
                write(f"  {h.name:<10} already as intended")
        write("  never touched: eth0, the management default route via 10.255.255.254")
        write("=" * 78)
        decision = approval.ask(rec.run_id, read)
        rec.set(approval=decision)
        rec.step(4, "approval", GREEN if decision["approved"] else RED, f"by {decision['approver']}")
        if not decision["approved"]:
            raise Stop("cancelled", "not approved")
        for h in intents:
            if not plans[h.name]:
                continue
            res = ex.apply(h, plans[h.name])
            done[h.name] = res["applied"]
            rec.step(5, f"apply {h.name}", GREEN if res["ok"] else RED,
                     "; ".join(a["what"] for a in res["applied"]) + (f"; FAILED {res['error']}" if not res["ok"] else ""))
            if not res["ok"]:
                outcome, why = _undo(rec, intents, ex, done, write)
                raise Stop(outcome, f"apply failed on {h.name}: {res['error']}; {why}")
    else:
        rec.step(4, "approval", GREEN, "nothing to change")

    status, evidence = _verify(rec, intents, ex, before, sleep, clock, window_s, poll_s)
    rec.step(6, "verify", status, evidence=evidence)
    if status == GREEN:
        rec.finish("applied" if todo else "no change",
                   "every node holds its intent and reaches its gateway and the other nodes")
        return
    if not todo:
        raise Stop("failed", "nothing to change, but verification is not green: read the checks")
    outcome, why = _undo(rec, intents, ex, done, write)
    raise Stop(outcome, f"verification not green; {why}")


def _verify(rec, intents, ex, before, sleep, clock, window_s, poll_s):
    t0, n = clock(), 0
    while True:
        n += 1
        checks = []
        for h in intents:
            st = ex.read_state(h)
            own = [{**c, "check": f"{h.name} {c['check']}"} for c in ex.conformance(h, st)]
            checks += own
            if st.get("ok"):
                was, now = before[h.name]["routes"].get("default"), st["routes"].get("default")
                checks.append({"check": f"{h.name} mgmt default unchanged", "status": GREEN if was == now else RED,
                               "detail": f"before {was}, now {now}"})
            peers = [(o.ip, o.name) for o in intents if o is not h]
            if ex.is_dhcp(h):
                # each VLAN's gateway from its own address, and its names (DDNS); peers only
                # once every lease is in place, so a slow lease costs a round, not timeouts
                if st.get("ok"):
                    checks += [{**c, "check": f"{h.name} {c['check']}"} for c in ex.reach(h, st)]
                targets = peers if st.get("ok") and all(c["status"] == GREEN for c in own) else []
            else:
                targets = [(h.gateway, "gateway")] + peers
            for target, label in targets:
                ok, detail = ex.ping(h, target)
                checks.append({"check": f"{h.name} reaches {label}", "status": GREEN if ok else RED,
                               "detail": f"{target}: {detail}"})
        blocking = [c for c in checks if c["status"] != GREEN]
        if not blocking or clock() - t0 >= window_s:
            break
        sleep(poll_s)
    status = GREEN if not blocking else (GREY if all(c["status"] == GREY for c in blocking) else RED)
    checks.append({"check": "rounds", "status": status, "detail": f"{n} round(s), {clock() - t0:.0f} s"})
    return status, {"checks": checks}


def _undo(rec, intents, ex, done, write) -> tuple[str, str]:
    """The orchestrator decides to undo; the executor takes back exactly what this run applied.
    Returns (outcome, reason). Proof: after the undo, every action this run applied is
    needed again, i.e. a fresh plan lists it."""
    problems = []
    for h in intents:
        applied = done.get(h.name) or []
        if not applied:
            continue
        res = ex.undo(h, applied)
        problems += [f"{h.name}: {e}" for e in res["errors"]]
        st = ex.read_state(h)
        if not st.get("ok"):
            still = ["(unreadable after undo)"]
        else:
            left = {a["what"] for a in ex.plan(h, st)[0]}
            still = [a["what"] for a in applied if a["what"] not in left]
        problems += [f"{h.name}: still has {w}" for w in still]
        rec.step(7, f"undo {h.name}", GREEN if not res["errors"] and not still else RED,
                 "; ".join(a["what"] for a in reversed(applied))
                 + (f"; errors {res['errors']}" if res["errors"] else "") + (f"; still {still}" if still else ""))
    if problems:
        reason = ("undo incomplete: " + "; ".join(problems)
                  + " (fix by hand with `docker exec`, then run `executor hosts --check`)")
        write(f"ROLLBACK FAILED: {reason}")
        return "rollback failed", reason
    return "rolled back", "every change this run made was taken back"
