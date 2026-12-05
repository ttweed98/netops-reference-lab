"""Add one node to the running lab (Phase 5 onward: dc-srv-02, dc-ns-01; Phase 8: br5's host).

    uv run python -m orchestrator topology

One step per run: the next node in topology/lab.clab.yml that isn't running, with its
cables. containerlab restarts each cEOS router that gets a new cable, so a step that
would restart two routers is refused (the two cores are never restarted together,
design doc §4.7 "Waves").

  1  run ID; the plan: which node, which cables, which routers restart
  2  run records can be saved; locks on the node and on each router to restart
  3  topology/lab.clab.yml is committed and unchanged since (the change is in Git first)
  4  intent: Nautobot already holds every new cable, both ends (Intent before Executor)
  5  each router to restart: Active, pre-check green, running config and BGP baseline taken
  6  containerlab dry-run; its plan must equal the expected one exactly (no recreate,
     no other node); otherwise refused with nothing changed
  7  approval: the plan and its effect; a person types the run ID
  8  the executor applies it (containerlab deploy, the staged file for this step)
  9  verify: the new node runs; each restarted router serves eAPI with the lab
     certificate, its running config equals the snapshot, every BGP session that was
     Established is again, NTP synchronised, and a syslog test message reaches both
     receivers (a new message each round: EOS drops messages sent before its TLS
     sessions are back, docs/05 §7 test 4). Repeated until green or the window closes
 10  run record

Known boot drift (docs/02 §4.11, 2026-12-05): cEOS 4.34.0F rejects `no lldp transmit`
and `no lldp receive` under Management0 when it reads its startup config at boot
(`show startup-config errors`: "Invalid input", "Incomplete command"). A restarted
router therefore comes back without those two lines. When that is the only
difference, the outcome is "applied, push required": run `orchestrator push <router>`.

Outcomes: applied, applied (push required), no change (nothing to add), cancelled,
refused (nothing changed), failed. There is no automatic rollback: removing the
node would restart the router again; the decision is the operator's.
"""

import difflib
import subprocess
import time
from contextlib import ExitStack

from executor import topology as ex_topology
from executor.accounts import Phase
from executor.precheck import GREEN, GREY, RED
from orchestrator import approval
from orchestrator import intent as intent_mod
from orchestrator import receivers as rx
from orchestrator.lock import Locked, device_lock
from orchestrator.runrecord import RunRecord

READY_WAIT_S = 300     # br4's restart: BGP back 27 s after containerlab returned; cores carry more sessions
VERIFY_WINDOW_S = 180
POLL_S = 5
BOOT_DRIFT = ["   no lldp receive", "   no lldp transmit"]   # under interface Management0
APPLIED_PUSH = "applied (push required)"


class Stop(Exception):
    def __init__(self, outcome: str, reason: str):
        super().__init__(reason)
        self.outcome, self.reason = outcome, reason


def new_ports(router: str, links: list) -> list[str]:
    """EOS names of the router's ports that this step cables ("dc-core-01:eth8" -> "Ethernet8")."""
    return [f"Ethernet{end.split(':eth')[1]}" for link in links for end in link if end.startswith(f"{router}:eth")]


def _drop_bare_ports(lines: list[str], ports: list[str]) -> list[str]:
    """Remove "interface <port>" blocks with nothing under them, for the given ports only.
    A port containerlab has just created appears like that in EOS's running config: it
    did not exist before the restart, so its empty block is expected (docs/02 4.15)."""
    out, i = [], 0
    while i < len(lines):
        if lines[i] in {f"interface {p}" for p in ports} and (i + 1 == len(lines) or not lines[i + 1].startswith(" ")):
            i += 2 if i + 1 < len(lines) and lines[i + 1] == "!" else 1
            continue
        out.append(lines[i])
        i += 1
    return out


def config_drift(before: str, after: str, ports: list[str] = ()) -> tuple[str, list[str], list[str]]:
    """('identical' | 'boot drift' | 'changed', removed lines, added lines).
    'boot drift' is what a cEOS restart always produces: Management0's two LLDP lines
    lost (§4.11), plus an empty block for each port this step created (`ports`). Both
    are expected; a push restores intent. Anything else is 'changed'."""
    keep = lambda t: [l for l in t.splitlines() if not l.startswith("! Command:")]  # noqa: E731
    expected_new = [p for p in ports if f"interface {p}" not in keep(before)]
    diff = list(difflib.ndiff(keep(before), _drop_bare_ports(keep(after), expected_new)))
    removed = sorted(l[2:] for l in diff if l.startswith("- "))
    added = sorted(l[2:] for l in diff if l.startswith("+ "))
    if not removed and not added:
        return "identical", removed, added
    if not added and removed == BOOT_DRIFT:
        return "boot drift", removed, [f"interface {p} (new, empty)" for p in expected_new
                                       if f"interface {p}" in keep(after)]
    return "changed", removed, added


def established(bgp: dict) -> set[str]:
    peers = ((bgp.get("vrfs") or {}).get("default") or {}).get("peers") or {}
    return {ip for ip, p in peers.items() if p.get("peerState") == "Established"}


def topology_committed(run=subprocess.run) -> tuple[bool, str]:
    rel = "topology/lab.clab.yml"
    root = str(ex_topology.ROOT)
    if run(["git", "-C", root, "status", "--porcelain", "--", rel], capture_output=True, text=True).stdout.strip():
        return False, f"{rel} has uncommitted changes: commit the topology change first"
    commit = run(["git", "-C", root, "log", "-1", "--format=%H", "--", rel], capture_output=True, text=True).stdout.strip()
    return (bool(commit), f"{rel} at {commit[:7]}" if commit else f"{rel} is not committed")


def run_topology(client_factory, store, ex=ex_topology, intent=intent_mod, receivers=rx, read=input, write=print,
                 lock_root=None, committed=topology_committed, sleep=time.sleep, clock=time.monotonic,
                 ready_wait_s: float = READY_WAIT_S, window_s: float = VERIFY_WINDOW_S,
                 poll_s: float = POLL_S) -> RunRecord | None:
    topo = ex.load()
    step = ex.next_step(topo, ex.running())
    if step is None:
        write("No change: every node in topology/lab.clab.yml is running.")
        return None
    rec = RunRecord(step["node"], "topology")
    rec.set(step={k: v for k, v in step.items() if k != "stage"})
    write(f"Run {rec.run_id} (topology): add {step['node']}; restarts {', '.join(step['restart']) or 'nothing'}")
    problem = store.ready()
    if problem:
        rec.finish("refused", f"run records can't be saved: {problem}")
        write(f"REFUSED: {rec.data['reason']}")
        return rec
    lock_kw = {"root": lock_root} if lock_root else {}
    staged: dict = {}
    try:
        with ExitStack() as locks:
            for d in [step["node"], *step["restart"]]:
                locks.enter_context(device_lock(d, rec.run_id, **lock_kw))
            try:
                _steps(rec, step, topo, client_factory, ex, intent, receivers, read, write, committed,
                       sleep, clock, ready_wait_s, window_s, poll_s, staged)
            except Stop as stop:
                rec.finish(stop.outcome, stop.reason)
            except Exception as err:
                rec.finish("failed", f"{type(err).__name__}: {err}")
    except Locked as err:
        rec.finish("refused", str(err))
    finally:
        path = staged.get("path")
        if path is not None and path != ex.TOPOLOGY:
            path.unlink(missing_ok=True)
    saved = store.save(rec)
    rec.data["saved"] = saved
    write(f"Outcome: {rec.data['outcome']} ({rec.data.get('reason', '')})")
    write(f"Run record: {saved.get('file')} pushed={saved.get('pushed')} {saved.get('error', '')}")
    return rec


def _steps(rec, step, topo, client_factory, ex, intent, receivers, read, write, committed,
           sleep, clock, ready_wait_s, window_s, poll_s, staged):
    rec.step(1, "plan", GREEN, f"add {step['node']}, cables {step['links']}, restart {step['restart']}"
             + (f"; later runs add {step['later']}" if step["later"] else ""))
    rec.step(2, "run ID and locks", GREEN, rec.run_id)
    if len(step["restart"]) > 1:
        raise Stop("refused", f"this step would restart {step['restart']} together: cable the node to one router "
                              "per step (design doc §4.7 waves)")

    ok, detail = committed()
    rec.step(3, "topology committed", GREEN if ok else RED, detail)
    if not ok:
        raise Stop("refused", detail)

    results = []
    for link in step["links"]:
        a, b = (ex.interface_name(topo, e) for e in link)
        results.append(intent.cabled(*a, *b))
    ok = all(r[0] for r in results)
    rec.step(4, "intent: cables in Nautobot", GREEN if ok else RED, "; ".join(d for _, d in results))
    if not ok:
        raise Stop("refused", "the new cables are not in Nautobot yet: seed the intent first (nautobot/seed/seed.py)")

    clients, before = {}, {}
    for router in step["restart"]:
        c = client_factory(router)
        if c.status != "Active":
            raise Stop("refused", f"{router} is {c.status}: only Active routers are restarted by this command")
        pre = c.precheck()
        if pre["status"] != GREEN:
            rec.step(5, f"pre-check {router}", pre["status"], evidence=pre)
            raise Stop("refused", f"{router}: pre-check not green")
        snap = c.snapshot(Phase.CONFIRMED)
        bgp = c.collect(Phase.CONFIRMED, ["show ip bgp summary"])
        if "config" not in snap or not bgp.get("ok"):
            raise Stop("refused", f"{router}: could not take the running config and BGP baseline")
        before[router] = {"config": snap["config"], "sha256": snap["sha256"],
                          "bgp": sorted(established(bgp["results"][0]))}
        clients[router] = c
        rec.step(5, f"pre-check and baseline {router}", GREEN,
                 f"config {snap['sha256'][:12]}, {len(before[router]['bgp'])} BGP sessions Established")
    rec.set(before={r: {k: v for k, v in b.items() if k != "config"} for r, b in before.items()},
            snapshots_before={r: b["config"] for r, b in before.items()})

    if not ex.authorize():
        raise Stop("refused", "sudo was not authorized: containerlab needs it")
    path = staged["path"] = ex.write_stage(step["stage"], rec.run_id)
    ok, text = ex.deploy(path, dry_run=True)
    plan, want = ex.parse_plan(text), ex.expected_plan(step)
    rec.set(dry_run=text[-4000:])
    if not ok or plan != want:
        rec.step(6, "dry-run plan", RED, f"containerlab plans {plan}, expected {want}")
        raise Stop("refused", "containerlab's plan is not the expected one; nothing changed" + ("" if ok else " (dry-run failed)"))
    rec.step(6, "dry-run plan", GREEN, f"{plan}")

    write("=" * 78)
    write(f"Run {rec.run_id}: add {step['node']} to the lab ({path.name})")
    for link in step["links"]:
        write(f"  cable:   {link[0]} -- {link[1]}")
    for router in step["restart"]:
        write(f"  restart: {router} (containerlab restarts it to add the port). Its {len(before[router]['bgp'])} BGP "
              "sessions drop for about 30 s; br4's test restart was back in 27 s")
    write("  after:   expect 'applied (push required)': cEOS drops Management0's two LLDP lines at boot")
    write("=" * 78)
    decision = approval.ask(rec.run_id, read)
    rec.set(approval=decision)
    rec.step(7, "approval", GREEN if decision["approved"] else RED, f"by {decision['approver']}")
    if not decision["approved"]:
        raise Stop("cancelled", "not approved")

    t0 = clock()
    ok, text = ex.deploy(path, dry_run=False)
    rec.set(apply_output=text[-4000:])
    rec.step(8, "containerlab apply", GREEN if ok else RED, f"{clock() - t0:.1f} s")
    if not ok:
        raise Stop("failed", "containerlab apply failed: check `containerlab inspect` and each router before anything else")

    up = step["node"] in ex.running()
    rec.step(9, f"{step['node']} running", GREEN if up else RED, "container up" if up else "container not running")
    worst, drift = (GREEN if up else RED), []
    for router, c in clients.items():
        status, checks, kind = _verify_router(rec, router, c, before[router], receivers, sleep, clock,
                                              ready_wait_s, window_s, poll_s, new_ports(router, step["links"]))
        rec.step(9, f"verify {router}", status, evidence={"checks": checks})
        if status != GREEN:
            worst = RED
        if kind == "boot drift":
            drift.append(router)
    if worst != GREEN:
        raise Stop("failed", "applied, but verification is not green: read the checks in the run record; "
                             "nothing is rolled back automatically")
    rec.set(next_runs=step["later"])
    if drift:
        rec.finish(APPLIED_PUSH, f"{step['node']} added; now push {', '.join(drift)} (Management0 LLDP lines lost at boot"
                   + (", new port empty" if any(new_ports(r, step["links"]) for r in drift) else "") + ")"
                   + (f"; then run topology again for {', '.join(step['later'])}" if step["later"] else ""))
    else:
        rec.finish("applied", f"{step['node']} added" + (f"; run topology again for {', '.join(step['later'])}"
                                                         if step["later"] else ""))


def _verify_router(rec, router, c, before, receivers, sleep, clock, ready_wait_s, window_s, poll_s, ports=()):
    ready = c.wait_ready(Phase.CONFIRMED, ready_wait_s, lab_tls=True)
    if ready["status"] != GREEN:
        return RED, ready.get("checks", []), None
    t0, n = clock(), 0
    while True:
        n += 1
        checks, kind = [], None
        snap = c.snapshot(Phase.CONFIRMED)
        if "config" in snap:
            kind, removed, added = config_drift(before["config"], snap["config"], ports)
            st = GREEN if kind == "identical" else (GREY if kind == "boot drift" else RED)
            checks.append({"check": "running config", "status": st,
                           "detail": kind + (f": removed {removed}, added {added}" if kind != "identical" else "")})
        else:
            checks.append({"check": "running config", "status": GREY, "detail": "unreadable"})
        reads = c.collect(Phase.CONFIRMED, ["show ip bgp summary", "show ntp status"])
        if reads.get("ok"):
            missing = sorted(set(before["bgp"]) - established(reads["results"][0]))
            checks.append({"check": "bgp", "status": GREEN if not missing else RED,
                           "detail": f"{len(before['bgp']) - len(missing)} of {len(before['bgp'])} Established"
                                     + (f"; not yet {missing}" if missing else "")})
            ntp = reads["results"][1].get("status")
            checks.append({"check": "ntp", "status": GREEN if ntp == "synchronised" else RED, "detail": str(ntp)})
        else:
            checks.append({"check": "reads", "status": GREY, "detail": reads.get("error", "unreadable")})
        marker = f"netops-lab-topology-{rec.run_id}-{n}"
        sent = c.send_log(Phase.CONFIRMED, marker)
        sleep(min(poll_s, 2))
        found = receivers.check_all(c.router.ip, marker) if sent.get("ok") else {}
        got = bool(found) and all(ok for ok, _ in found.values())
        checks.append({"check": "syslog", "status": GREEN if got else RED,
                       "detail": "; ".join(f"{k}: {d}" for k, (_, d) in found.items()) or sent.get("error", "not sent")})
        # boot drift is expected and reported, not waited out: it never clears by itself
        blocking = [x for x in checks if x["status"] != GREEN and not (x["check"] == "running config" and kind == "boot drift")]
        if not blocking or clock() - t0 >= window_s:
            break
        sleep(poll_s)
    status = GREEN if not blocking else RED
    checks.append({"check": "rounds", "status": status, "detail": f"{n} round(s), {clock() - t0:.0f} s"})
    return status, checks, kind
