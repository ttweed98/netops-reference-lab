"""A single-feature push from an approved Golden Config plan (docs/07 M12, J1-J10, section 19).

    uv run python -m orchestrator push <router> --plan <plan id> [--feature <name>]

The same ten steps as a full push (workflow.py), with the plan as the change:

  1  run ID; lock the router
  2  the plan read from Nautobot and checked (plans.refusals, J3); intended equals the golden
     file; intent hash
  3  pre-check, certificate, snapshot
  4  the plan's text MERGED in an EOS config session, then two checks on the session (J5):
     scope (nothing outside the plan's feature changes) and result (the feature equals intent).
     Either red: the session is aborted, nothing is committed, the plan is marked Failed with
     a note saying why
  5  the session diff shown with who approved the plan in Nautobot; the run ID typed (J6);
     intent hash checked again
  6  the plan In Progress, its Change Control ID = the run ID (J8); timed commit
  7  eAPI ready     8  verify: the plan's feature equals intent and nothing else changed since
                       the snapshot (J7), plus the usual BGP, ports, NTP, TACACS+, syslog
  9  confirm (plan Completed) or roll back (plan Failed)
 10  run record (mode "plan"), then the post-push backup and compliance, as a full push

Golden Config's own deploy stays off: plans are an input to the executor, never deployed by
Nautobot. The router must be Active (its first push is always a full replace).
"""

import time

from executor.accounts import Phase
from executor.commit import CONFIRM_MARGIN
from executor.precheck import GREEN, GREY, RED
from orchestrator import approval
from orchestrator.keydiff import password_changes
from orchestrator.lock import Locked, device_lock
from orchestrator.runrecord import RunRecord
from orchestrator.workflow import TIMER_S, Stop, _clean_up, _safe

J5 = ("scope", "result")


def run_plan(device: str, plan_id: str, feature_arg, client_factory, intent, nautobot, store, verify,
             timer: int = TIMER_S, read=input, write=print, lock_root=None, backup=None, compliance=None) -> RunRecord:
    rec = RunRecord(device, "plan")
    write(f"Run {rec.run_id} (plan {plan_id}) on {device}")
    problem = store.ready()
    if problem:
        rec.finish("refused", f"run records can't be saved: {problem}")
        write(f"REFUSED: {rec.data['reason']}")
        return rec

    state = {"session": None, "committed": False, "client": None, "deadline": None, "deadline_utc": None,
             "plan_id": plan_id, "mark": None}
    lock_kw = {"root": lock_root} if lock_root else {}
    try:
        with device_lock(device, rec.run_id, **lock_kw):
            try:
                _steps(device, plan_id, feature_arg, rec, state, client_factory, intent, nautobot, verify,
                       timer, read, write)
            except Stop as stop:
                rec.finish(stop.outcome, stop.reason)
            except Exception as err:   # a bug or an outage in our own code: never leave a commit behind
                rec.finish("failed", f"{type(err).__name__}: {err}")
            finally:
                _clean_up(rec, state)
    except Locked as err:
        rec.finish("refused", str(err))
    _mark_plan(rec, state, nautobot, write)
    if backup is not None and rec.data.get("outcome") == "confirmed":
        write("Backup: asking Nautobot to back up the router (docs/06 B7)")
        b = backup(device)
        rec.set(backup=b)
        write(f"Backup: {b.get('status')}  {b.get('detail', '')}")
        if compliance is not None:
            write("Compliance: asking Golden Config to compare the new backup with intent (docs/07 M7)")
            cp = compliance(device, backup=b)
            rec.set(compliance=cp)
            write(f"Compliance: {cp.get('status')}  {cp.get('detail', '')}")
    saved = store.save(rec)
    rec.data["saved"] = saved
    write(f"Outcome: {rec.data['outcome']} ({rec.data.get('reason', '')})")
    write(f"Run record: {saved.get('file')} pushed={saved.get('pushed')} {saved.get('error', '')}")
    return rec


def _steps(device, plan_id, feature_arg, rec, state, client_factory, intent, nautobot, verify, timer, read, write):
    from orchestrator import plans
    rec.step(1, "run ID and lock", GREEN, rec.run_id)

    # 2. the plan, checked before anything touches the router (J3)
    plan = nautobot.plan(plan_id)
    comp = None
    feature, _ = plans.refusals(plan, device, feature_arg, None)
    if feature:
        comp = nautobot.compliance(device, feature)
    feature, refused = plans.refusals(plan, device, feature_arg, comp)
    rec.set(plan={"id": plan.id, "type": plan.plan_type, "feature": feature, "features": plan.features,
                  "created": plan.created.isoformat(), "approver": plan.approver,
                  "status_before": plan.status, "lines": len(plan.text.splitlines())})
    if refused:
        rec.step(2, "plan", RED, " | ".join(r.reason for r in refused))
        if any(r.mark_failed for r in refused):
            state["mark"] = ("Failed", "Refused by " + rec.run_id + ": " + "; ".join(r.reason for r in refused))
        raise Stop("refused", refused[0].reason)
    rec.step(2, "plan", GREEN, f"{plan.plan_type} plan for feature {feature}, approved in Nautobot by "
             f"{plan.approver['user']} at {plan.approver['time']}")
    client = state["client"] = client_factory(device)
    rec.set(nautobot_status_before=client.status)
    if client.status != "Active":
        raise Stop("refused", f"{device} is {client.status}: a router's first push is a full replace (docs/02 §4.14)")
    matches, detail = intent.golden_check(device)
    rec.step(2, "intended equals golden file", GREEN if matches else RED, detail)
    if not matches:
        raise Stop("refused", "Golden Config's intended config is not what the templates render now")
    h1 = intent.intended_hash(device)
    rec.set(intent_hash=h1, template_commit=intent.template_commit(), timer_s=timer)

    # 3. pre-checks, certificate, snapshot
    pre = client.precheck()
    rec.step(3, "pre-check", pre["status"], evidence=pre)
    if pre["status"] != GREEN:
        raise Stop("refused", "pre-check not green")
    cert = client.certificate()
    rec.step(3, "certificate", cert["status"], evidence=cert)
    if cert["status"] != GREEN:
        raise Stop("refused", "router certificate not in place (design doc §4.13)")
    snap = client.snapshot()
    rec.set(snapshot_before=snap)
    rec.step(3, "snapshot", GREEN, f"{snap['lines']} lines, sha256 {snap['sha256'][:16]}")

    # 4. merge the plan; scope and result checked on the session (J4-J5)
    config = client.postprocessed_config()            # held in memory only
    loaded = client.load_plan(config, plan.text, feature)
    del config
    rec.step(4, "merge and diff", loaded["status"], evidence={k: v for k, v in loaded.items() if k != "diff"})
    rec.set(diff=loaded.get("diff", ""), diff_summary=loaded.get("summary"))
    j5 = [c for c in loaded.get("checks", []) if c["check"] in J5 and c["status"] == RED]
    if j5:
        state["mark"] = ("Failed", f"Refused by {rec.run_id}: " + "; ".join(c["detail"] for c in j5))
        raise Stop("refused", "; ".join(c["detail"] for c in j5))
    if loaded["status"] != GREEN or not loaded.get("session"):
        raise Stop("refused", "the plan did not load cleanly")
    state["session"] = loaded["session"]
    if not loaded.get("diff"):
        raise Stop("no change", "the running config already holds the plan's lines")
    if password_changes(loaded["diff"]):
        raise Stop("refused", "the plan changes a BGP key: that is 'orchestrator rekey' (docs/02 §5.15)")

    # 5. approval at the terminal (J6), then intent re-checked
    approval.present(rec.run_id, device, loaded["summary"], loaded["diff"], write,
                     kind=f"plan {plan.id} ({plan.plan_type}, feature {feature}) merged")
    write(f"Plan approved in Nautobot by {plan.approver['user']} at {plan.approver['time']}; "
          f"scope and result checked: only {feature} changes, and it equals intent")
    decision = approval.ask(rec.run_id, read)
    rec.set(approval=decision)
    rec.step(5, "approval", GREEN if decision["approved"] else RED, f"by {decision['approver']}")
    if not decision["approved"]:
        raise Stop("cancelled", "not approved at the terminal (the plan stays Approved in Nautobot)")
    if intent.intended_hash(device) != h1:
        raise Stop("refused", "intent changed after the diff was approved")

    # 6. plan In Progress with the run ID, then the timed commit
    try:
        nautobot.set_status(plan.id, "In Progress", change_control_id=rec.run_id)
    except Exception as err:
        raise Stop("refused", f"could not set the plan In Progress in Nautobot: {err}") from err
    rec.step(6, "plan in progress", GREEN, f"Change Control ID {rec.run_id}")
    state["mark"] = ("Failed", f"{rec.run_id} did not complete")   # replaced by Completed on confirm
    write(f"Committing with a {timer} s timer ...")
    state["committed"] = True
    c = client.commit(state["session"], timer)
    rec.step(6, "commit", c["status"], evidence={k: v for k, v in c.items() if k != "deadline_monotonic"})
    if c["status"] != GREEN:
        raise Stop("failed", "commit not completed by the executor")
    deadline = state["deadline"] = c["deadline_monotonic"]
    state["deadline_utc"] = c.get("deadline_utc")

    # 7. eAPI ready (the plan can't touch management, but the step is the same as a full push)
    w = client.wait_ready(Phase.PENDING, max(0.0, deadline - time.monotonic() - 2 * CONFIRM_MARGIN), lab_tls=True)
    rec.step(7, "eAPI ready", w["status"], evidence=w)
    if w["status"] != GREEN:
        raise Stop("rolled back", "eAPI did not answer svc-executor after the commit")

    # 8. verify, in plan mode (J7: rec.data["plan"])
    v = verify(client, rec, deadline)
    rec.step(8, "verify", v["status"], evidence=v)
    if not v["ok"]:
        raise Stop("rolled back", "verification did not pass")

    # 9. confirm
    conf = client.confirm(state["session"], deadline)
    rec.step(9, "confirm", conf["status"], evidence=conf)
    if conf["status"] != GREEN:
        raise Stop("failed", "confirm did not complete")
    state["committed"] = False
    state["session"] = None
    state["mark"] = ("Completed", f"Pushed by {rec.run_id}: feature {feature} at intent, verified and confirmed")
    rec.set(snapshot_after=client.snapshot(Phase.CONFIRMED))
    rec.finish("confirmed", "verified and confirmed")


def _mark_plan(rec, state, nautobot, write) -> None:
    """J8: Completed after a confirm; Failed after a commit that did not hold, or a refusal that makes
    the plan unusable (stale, already compliant, a secret, or J5). A cancel or a refusal about the
    run (another router, not approved) leaves the plan as it was."""
    if not state.get("mark"):
        return
    status, text = state["mark"]
    if status == "Failed" and rec.data.get("outcome") in ("rolled back", "failed", "rollback unconfirmed"):
        text = f"{rec.run_id}: {rec.data['outcome']} ({rec.data.get('reason', '')})"
    r = _safe(lambda: (nautobot.set_status(state["plan_id"], status), nautobot.note(state["plan_id"], text),
                       {"status": GREEN})[-1])
    rec.set(plan_status_after=status if r.get("status") == GREEN else None)
    rec.step(10, f"plan {status}", r.get("status", GREY), text if r.get("status") == GREEN else
             f"could not set the plan {status} in Nautobot; set it by hand: {text}")
    write(f"Plan: {status}" + ("" if r.get("status") == GREEN else " (NOT set in Nautobot: set it by hand)"))
