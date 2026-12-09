"""The ten-step change workflow for one router (design doc §4.7). The orchestrator decides;
the executor acts.

  1  run ID; lock the router                 6  timed commit (executor)
  2  intent hash and template commit          7  convergence wait  } verify.py
  3  pre-check, certificate, snapshot          8  verify            }
  4  load the full replace, diff (executor)   9  confirm, or roll back (orchestrator decides)
  5  show the diff; approval by run ID;       10 run record, committed and pushed
     intent hash checked again

Safety:
  - anything wrong before step 6 stops the run with nothing committed (an open session
    is aborted);
  - from step 6 on, anything wrong ends in a rollback, including an unexpected error in
    this code; if this process dies, EOS rolls the change back when the timer runs out;
  - rehearse=True runs every step and always rolls back (used before O2 exists, and to
    practise a push);
  - the record is saved whatever happens; the run refuses to start if it can't be saved;
  - step 4 records each secret's SHA-256 (never a value) and labels every key line of the diff
    against the newest confirmed push of the router (docs/07 M11, I1-I5): a diff of only type 7
    keys re-encoded with the same secret ends "no change" with nothing committed, but only while
    the running config equals that push's snapshot after;
  - after a confirmed push, `backup` (when given) asks Nautobot to back up the router
    (docs/06 B7); then `compliance` (when given) asks for Golden Config's compliance on that
    backup (docs/07 M7, G3). Both results go in the record and never change the outcome.
"""

import time

from executor.accounts import Phase
from executor.commit import CONFIRM_MARGIN
from executor.precheck import GREEN, GREY, RED
from executor import secrethash
from orchestrator import approval
from orchestrator.keydiff import password_changes
from orchestrator.lock import Locked, device_lock
from orchestrator.runrecord import RunRecord

TIMER_S = 120   # commit-confirm timer from br1's measured runs (commit to verified ~11 s; design doc §4.7)


class Stop(Exception):
    def __init__(self, outcome: str, reason: str):
        super().__init__(reason)
        self.outcome, self.reason = outcome, reason


def run_change(device: str, client_factory, intent, store, verify, rehearse: bool = False,
               timer: int = TIMER_S, read=input, write=print, lock_root=None,
               allow_bgp_key: bool = False, backup=None, compliance=None) -> RunRecord:
    rec = RunRecord(device, "rehearse" if rehearse else "push")
    write(f"Run {rec.run_id} ({rec.data['mode']}) on {device}")
    problem = store.ready()
    if problem:
        rec.finish("refused", f"run records can't be saved: {problem}")
        write(f"REFUSED: {rec.data['reason']}")
        return rec

    state = {"session": None, "committed": False, "client": None, "deadline": None, "deadline_utc": None}
    lock_kw = {"root": lock_root} if lock_root else {}
    try:
        with device_lock(device, rec.run_id, **lock_kw):
            try:
                _steps(device, rec, state, client_factory, intent, verify, rehearse, timer, read, write,
                       allow_bgp_key, store)
            except Stop as stop:
                rec.finish(stop.outcome, stop.reason)
            except Exception as err:   # a bug or an outage in our own code: never leave a commit behind
                rec.finish("failed", f"{type(err).__name__}: {err}")
            finally:
                _clean_up(rec, state)  # still holding the lock
    except Locked as err:
        rec.finish("refused", str(err))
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


def _steps(device, rec, state, client_factory, intent, verify, rehearse, timer, read, write, allow_bgp_key=False,
           store=None):
    rec.step(1, "run ID and lock", GREEN, rec.run_id)
    client = state["client"] = client_factory(device)
    rec.set(nautobot_status_before=client.status)

    # 2. intent: the stored intended config must be the one the current templates render
    matches, detail = intent.golden_check(device)
    rec.step(2, "intended equals golden file", GREEN if matches else RED, detail)
    if not matches:
        raise Stop("refused", "Golden Config's intended config is not what the templates render now")
    h1 = intent.intended_hash(device)
    rec.set(intent_hash=h1, template_commit=intent.template_commit(), timer_s=timer)
    rec.step(2, "intent", GREEN, f"intended config sha256 {h1[:16]}")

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

    # 4. load and diff, session kept open
    config = client.postprocessed_config()          # held in memory only
    loaded = client.load(config)
    rec.step(4, "load and diff", loaded["status"], evidence={k: v for k, v in loaded.items() if k != "diff"})
    rec.set(diff=loaded.get("diff", ""), diff_summary=loaded.get("summary"))
    if loaded["status"] != GREEN or not loaded.get("session"):
        raise Stop("refused", "candidate did not load cleanly")
    session = state["session"] = loaded["session"]
    reencoded = _secret_hashes(device, rec, intent, store, config, loaded.get("diff", ""), snap, write)
    del config
    if not loaded.get("diff"):
        raise Stop("no change", "the running config already matches intent")
    if reencoded:
        raise Stop("no change", reencoded)
    # A BGP key changes on both ends at once or not at all (docs/02 §5.15 K4): a push would
    # change one end and the session would drop at its hold timer
    keys = sorted(password_changes(loaded["diff"]))
    if keys and not allow_bgp_key:
        rec.step(4, "BGP key change", RED, f"the diff changes the MD5 key of {', '.join(keys)}")
        raise Stop("refused", "the diff changes an existing BGP key: that is 'orchestrator rekey <asn>' "
                              "(docs/02 §5.15); '--bgp-key' only to repair a router a rekey left behind")
    if keys:
        rec.step(4, "BGP key change", GREEN, f"allowed by --bgp-key: {', '.join(keys)}")
        rec.set(bgp_key_override=keys)

    # 5. approval, then intent re-checked
    approval.present(rec.run_id, device, loaded["summary"], loaded["diff"], write)
    for line in secrethash.describe(rec.data.get("secret_lines") or []):
        write(f"Key line: {line}")       # docs/07 M11: what each redacted key pair is
    decision = approval.ask(rec.run_id, read)
    rec.set(approval=decision)
    rec.step(5, "approval", GREEN if decision["approved"] else RED, f"by {decision['approver']}")
    if not decision["approved"]:
        raise Stop("cancelled", "not approved")
    if intent.intended_hash(device) != h1:
        raise Stop("refused", "intent changed after the diff was approved")

    # 6. timed commit
    write(f"Committing with a {timer} s timer ...")
    state["committed"] = True   # from here, anything wrong ends in a rollback
    c = client.commit(session, timer)
    rec.step(6, "commit", c["status"], evidence={k: v for k, v in c.items() if k != "deadline_monotonic"})
    if c["status"] != GREEN:
        raise Stop("failed", "commit not completed by the executor")
    deadline = state["deadline"] = c["deadline_monotonic"]
    state["deadline_utc"] = c.get("deadline_utc")

    # 7. eAPI restarts when its SSL profile changes, a moment after the commit. Wait until it
    # serves the lab certificate (TLS verified against the lab root: §4.13 step 8, closes DV-8)
    # and accepts the account for the AAA now live (svc-executor), leaving time to confirm.
    w = client.wait_ready(Phase.PENDING, max(0.0, deadline - time.monotonic() - 2 * CONFIRM_MARGIN), lab_tls=True)
    rec.step(7, "eAPI ready", w["status"], evidence=w)
    if w["status"] != GREEN:
        raise Stop("rolled back", "eAPI did not answer svc-executor after the commit")

    # 8. verify
    v = verify(client, rec, deadline)
    rec.step(8, "verify", v["status"], evidence=v)

    # 9. decide
    if rehearse:
        raise Stop("rehearsed", "rehearsal: always rolled back")
    if not v["ok"]:
        raise Stop("rolled back", "verification did not pass")
    conf = client.confirm(session, deadline)
    rec.step(9, "confirm", conf["status"], evidence=conf)
    if conf["status"] != GREEN:
        raise Stop("failed", "confirm did not complete")
    state["committed"] = False
    state["session"] = None
    if client.status in ("Planned", "Staged"):
        rec.set(nautobot_status_after=intent.set_status(device, "Active"))
        client.refresh()
    rec.set(snapshot_after=client.snapshot(Phase.CONFIRMED))
    rec.finish("confirmed", "verified and confirmed")


def _secret_hashes(device, rec, intent, store, config, diff, snap, write) -> str | None:
    """docs/07 M11 (I1-I5): record each secret's SHA-256 and judge the diff's key lines against
    the newest confirmed push of this router. Returns the 'no change' reason when the diff holds
    only keys re-encoded with the same secret AND the running config equals that push's snapshot
    after (the router still holds exactly what it pushed); otherwise None and the run goes on.
    Never stops a run by itself: no hashes means the key lines are labelled 'no earlier hash'."""
    try:
        intended = intent.intended_config(device)
        now = secrethash.hashes(intended, config)
    except Exception as err:     # SecretMatchError, or Nautobot unreachable: label only, push as before
        rec.step(4, "secret hashes", GREY, f"not available: {err}")
        return None
    last = getattr(store, "last_confirmed", lambda d: None)(device)
    before, since = (last or {}).get("secrets"), (last or {}).get("run_id")
    entries = secrethash.classify(diff, intended, now, before, since if before else None)
    rec.set(secrets=now, secret_lines=entries, secrets_compared_with=since if before else None)
    rec.step(4, "secret hashes", GREEN, f"{len(now)} secret(s) hashed; "
             + (f"compared with {since}" if before else "no earlier confirmed push with hashes"))
    if not secrethash.only_reencoded(diff, intended, entries):
        return None                      # the labels are shown with the diff, before approval
    for line in secrethash.describe(entries):
        write(f"Key line: {line}")
    after = ((last or {}).get("snapshot_after") or {}).get("sha256")
    if after and after == snap.get("sha256"):
        rec.step(4, "re-encoded keys only", GREEN, f"running config equals the snapshot after {since}; "
                 "nothing to commit")
        return f"re-encoded, same secret: only the type 7 key lines differ, and the router still holds {since}"
    rec.step(4, "re-encoded keys only", GREEN, f"same secrets as {since}, but the running config changed since "
             "that push, so the push goes ahead (I5)")
    return None


def _clean_up(rec, state):
    """Undo whatever is left on the router. Runs inside the lock."""
    client, session = state["client"], state["session"]
    if client is None or not session:
        return
    if state["committed"]:
        # Keep trying while eAPI restarts, until past EOS's own deadline: by then either our
        # rollback or EOS's timer has put the previous config back, and the proof can be read.
        left = (state["deadline"] - time.monotonic()) if state["deadline"] else 0
        rb = _safe(client.rollback, session, max(30.0, left + 60))
        rec.step(9, "rollback", rb.get("status", GREY), evidence=rb)
    if state["committed"]:   # eAPI restarts again after a rollback: wait before reading anything
        rd = _safe(client.wait_ready, Phase.ROLLED_BACK, 120.0)
        rec.step(9, "eAPI ready after rollback", rd.get("status", GREY), evidence=rd)
    ab = _safe(client.abort, session)          # an uncommitted session left open, if any
    rec.step(9 if state["committed"] else 5, "abort open session", ab.get("status", GREY), evidence=ab)
    if state["committed"]:
        after = _safe(client.snapshot, Phase.ROLLED_BACK)
        same = "sha256" in after and after["sha256"] == rec.data.get("snapshot_before", {}).get("sha256")
        if "sha256" in after:
            rec.set(snapshot_after=after)
        rec.step(9, "back to previous config", GREEN if same else (RED if "sha256" in after else GREY),
                 "running config identical to the snapshot" if same else
                 ("running config differs from the snapshot" if "sha256" in after else "could not read it"))
        if rb.get("status") != GREEN or not same:
            # Never report a rollback that wasn't proven. EOS's timer is the backstop.
            rec.data["outcome_intended"] = rec.data["outcome"]
            rec.data["outcome"] = "rollback unconfirmed"
            rec.data["reason"] = (f"{rec.data.get('reason', '')}; the rollback could not be proven. EOS rolls a "
                                  f"pending commit back by itself at {state['deadline_utc']}: run "
                                  "'python -m executor precheck' after that, before anything else")


def _safe(fn, *args) -> dict:  # noqa: E302
    try:
        return fn(*args)
    except Exception as err:
        return {"status": GREY, "checks": [{"check": "task", "status": GREY, "detail": f"{type(err).__name__}: {err}"}]}
