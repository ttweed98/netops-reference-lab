"""BGP MD5 key rotation for one peer AS (docs/02 §5.15, K1-K3). The orchestrator decides;
the executor acts.

    uv run python -m orchestrator rekey <asn>        (65000-65004)

EOS has one MD5 key per neighbor and no overlap (TCP-AO's lifetimes need a kernel this host
lacks, DV-1), and a one-sided change ends a session at its hold timer (180 s eBGP, 9 s iBGP).
So every router holding the AS's key changes in one run, back to back:

  1  run ID; the routers holding the key (Nautobot: endpoints whose Secret is lab-bgp-as<asn>),
     all Active, branch first, dc-core-01 last; every router's lock
  2  per router: intended config equals the golden file; intent hash
  3  per router: pre-check, certificate, snapshot; each session's negotiated hold time sets the
     commit timer (hold + 20 s watch + 40 s to verify and confirm; at least 120 s)
  4  per router: load the full replace, diff (kept open). Every diff may hold only this AS's
     key lines, as a -/+ pair for every one of the router's sessions of this AS (plus the
     re-encoded TACACS+/NTP key lines and Management0's "no lldp" lines); nothing else
  5  all diffs shown, one typed run ID; intent hashes checked again; every session
     Established (the baseline: up/down time, messages received)
  6  timed commits back to back
  7  eAPI ready on each
  8  verify: each router's usual verification (config, ports, BGP, TACACS+, NTP, syslog,
     DNS), then the hold watch: until hold + 20 s after the last commit, every session
     stays Established with the same up/down time (within 1 s; EOS reports a float), and at
     the end each end has received at least 2 more messages (it accepts the other end's
     segments under the new key). Established right after the commit proves nothing: a
     wrong key holds a session until the hold timer
  9  all green: confirm back to back. Anything else: every router rolled back, back to back
     (all or none, K3); Vault still holds the new key, so a person sets it back
 10  run record, committed and pushed

Proven first: tests/ceos/bgp_fault_check.py rekey (docs/03 §8, 2026-12-06).
"""

import time
from contextlib import ExitStack

from executor.accounts import Phase
from executor.precheck import GREEN, GREY, RED
from orchestrator import approval, keydiff
from orchestrator.lock import LOCKS, Locked, device_lock
from executor import secrethash
from orchestrator.runrecord import RunRecord
from orchestrator.workflow import TIMER_S, Stop, _safe

LIVE_ASNS = (65000, 65001, 65002, 65003, 65004)   # as65005 never left the NUC (K5)
HOLD_MARGIN_S = 20        # watch this long past the hold time
SPARE_S = 40              # after the watch: final reads and the confirms, with CONFIRM_MARGIN
UPDOWN_SLACK_S = 1.0      # EOS's upDownTime is a float that moves by microseconds between reads
MIN_MESSAGES = 2          # messages each end must receive after the change
WATCH_POLL_S = 10.0
DEFAULT_HOLD_S = 180      # EOS's eBGP default, used only if the hold time can't be read

# load-bgp-keys.sh --rotate leaves one marker per AS here and refuses to rotate a second AS while
# one is pending: the cores hold every AS's key, so two rotated keys put both into each core's
# full-replace diff and every rekey refuses (2026-12-06). A rekey removes its AS's marker once
# routers and Vault agree (confirmed, or no change); a rollback keeps it.
ROTATIONS = LOCKS.parent / "bgp-rotation"

_now = time.monotonic     # replaced in the offline tests
_sleep = time.sleep


def holders(asn: int, names: list[str], sotagg) -> dict[str, dict]:
    """{router: {"neighbors", "role", "status"}} for every router with an endpoint keyed by this AS."""
    secret = f"lab-bgp-as{asn}"
    out = {}
    for name in names:
        s = sotagg(name)
        nbrs = sorted(ep["peer"]["source_ip"]["host"] for ri in s.get("bgp_routing_instances") or []
                      for ep in ri["endpoints"] if (ep.get("secret") or {}).get("name") == secret)
        if nbrs:
            out[name] = {"neighbors": nbrs, "role": (s.get("role") or {}).get("name"),
                         "status": (s.get("status") or {}).get("name")}
    return out


def order(h: dict[str, dict]) -> list[str]:
    """Branches first, then the cores, dc-core-01 last (K1)."""
    return sorted(h, key=lambda n: (h[n]["role"] != "branch-router", n == "dc-core-01", n))


def peers(client, phase: Phase) -> dict | None:
    r = client.collect(phase, ["show ip bgp summary"])
    if not r.get("ok"):
        return None
    return ((r["results"][0].get("vrfs") or {}).get("default") or {}).get("peers") or {}


def hold_time(client, nbr: str) -> int | None:
    import re
    r = client.collect(Phase.BEFORE_COMMIT, [f"show ip bgp neighbors {nbr}"], "text")
    if not r.get("ok"):
        return None
    m = re.search(r"Hold time is (\d+),", r["results"][0].get("output", ""))
    return int(m.group(1)) if m else None


def read_sessions(clients: dict, sessions: list[tuple[str, str]], phase: Phase) -> dict:
    """{(router, neighbor): (state, upDownTime, msgReceived)}; None for a router that can't be read."""
    out, cache = {}, {}
    for name, nbr in sessions:
        if name not in cache:
            cache[name] = peers(clients[name], phase)
        p = cache[name]
        if p is None:
            out[(name, nbr)] = None
        else:
            x = p.get(nbr) or {}
            out[(name, nbr)] = (x.get("peerState"), x.get("upDownTime"), x.get("msgReceived"))
    return out


def label(k) -> str:
    return f"{k[0]} {k[1]}"


def run_rekey(asn: int, client_factory, intent, store, verify, router_names,
              read=input, write=print, lock_root=None, rotation_root=None) -> RunRecord:
    rec = RunRecord(f"as{asn}", "rekey")
    write(f"Run {rec.run_id} (rekey) for AS {asn}")
    problem = store.ready()
    if problem:
        rec.finish("refused", f"run records can't be saved: {problem}")
        write(f"REFUSED: {rec.data['reason']}")
        return rec
    if asn not in LIVE_ASNS:
        rec.finish("refused", f"AS {asn}: only {', '.join(map(str, LIVE_ASNS))} are rotated (docs/02 §5.15 K5)")
        write(f"REFUSED: {rec.data['reason']}")
        store.save(rec)
        return rec

    state = {"clients": {}, "sessions": {}, "committed": [], "confirmed": [], "deadline": {}, "deadline_utc": {}}
    lock_kw = {"root": lock_root} if lock_root else {}
    try:
        h = holders(asn, router_names(), intent.sotagg)
        names = order(h)
        rec.set(routers=names, neighbors={n: h[n]["neighbors"] for n in names})
        with ExitStack() as locks:
            for n in names:
                locks.enter_context(device_lock(n, rec.run_id, **lock_kw))
            try:
                _steps(asn, h, names, rec, state, client_factory, intent, verify, read, write)
            except Stop as stop:
                rec.finish(stop.outcome, stop.reason)
            except Exception as err:   # a bug or an outage in our own code: never leave a commit behind
                rec.finish("failed", f"{type(err).__name__}: {err}")
            finally:
                _clean_up(asn, rec, state, names)
    except Locked as err:
        rec.finish("refused", str(err))
    if rec.data["outcome"] in ("confirmed", "no change"):
        marker = (rotation_root or ROTATIONS) / f"as{asn}"
        if marker.exists():
            marker.unlink()
            rec.set(rotation_marker_cleared=str(marker))
    saved = store.save(rec)
    rec.data["saved"] = saved
    write(f"Outcome: {rec.data['outcome']} ({rec.data.get('reason', '')})")
    write(f"Run record: {saved.get('file')} pushed={saved.get('pushed')} {saved.get('error', '')}")
    return rec


def _steps(asn, h, names, rec, state, client_factory, intent, verify, read, write):
    # 1. who holds the key
    if not names:
        raise Stop("refused", f"no router holds lab-bgp-as{asn} in Nautobot")
    not_active = [n for n in names if h[n]["status"] != "Active"]
    if not_active:
        raise Stop("refused", f"not Active in Nautobot: {', '.join(not_active)} (a rekey changes live sessions only)")
    rec.step(1, "run ID, routers and locks", GREEN, f"{', '.join(names)}; neighbors " +
             "; ".join(f"{n}: {', '.join(h[n]['neighbors'])}" for n in names))
    clients = state["clients"]
    for n in names:
        clients[n] = client_factory(n)
    sessions = [(n, nbr) for n in names for nbr in h[n]["neighbors"]]

    # 2. intent
    hashes = {}
    for n in names:
        ok, detail = intent.golden_check(n)
        rec.step(2, f"{n}: intended equals golden file", GREEN if ok else RED, detail)
        if not ok:
            raise Stop("refused", f"{n}: Golden Config's intended config is not what the templates render now")
        hashes[n] = intent.intended_hash(n)
    rec.set(intent_hashes=hashes, template_commit=intent.template_commit())

    # 3. pre-check, certificate, snapshot; hold times set the timer
    holds = {}
    for n in names:
        c = clients[n]
        pre = c.precheck()
        rec.step(3, f"{n}: pre-check", pre["status"], evidence=pre)
        if pre["status"] != GREEN:
            raise Stop("refused", f"{n}: pre-check not green")
        cert = c.certificate()
        rec.step(3, f"{n}: certificate", cert["status"], evidence=cert)
        if cert["status"] != GREEN:
            raise Stop("refused", f"{n}: router certificate not in place (design doc §4.13)")
        snap = c.snapshot()
        state.setdefault("snapshots", {})[n] = snap
        rec.step(3, f"{n}: snapshot", GREEN, f"{snap['lines']} lines, sha256 {snap['sha256'][:16]}")
        for nbr in h[n]["neighbors"]:
            holds[(n, nbr)] = hold_time(c, nbr)
    hold_s = max((x for x in holds.values() if x), default=None)
    if hold_s is None:
        hold_s = DEFAULT_HOLD_S
        rec.step(3, "hold time", GREY, f"could not read it; using EOS's eBGP default {hold_s} s")
    timer = max(TIMER_S, hold_s + HOLD_MARGIN_S + SPARE_S)
    rec.set(hold_s={label(k): v for k, v in holds.items()}, timer_s=timer, watch_s=hold_s + HOLD_MARGIN_S)
    rec.step(3, "hold time and timer", GREEN, f"hold {hold_s} s; watch {hold_s + HOLD_MARGIN_S} s after the "
             f"last commit; commit timer {timer} s")

    # 4. load and diff on every router, sessions kept open; scope check
    diffs, changed_all = {}, {}
    for n in names:
        config = clients[n].postprocessed_config()     # held in memory only
        loaded = clients[n].load(config)
        try:                                           # docs/07 M11, I6: each router's secret hashes
            state.setdefault("secrets", {})[n] = secrethash.hashes(intent.intended_config(n), config)
        except Exception as err:
            rec.step(4, f"{n}: secret hashes", GREY, f"not available: {err}")
        del config
        rec.set(secrets=state.get("secrets", {}))
        rec.step(4, f"{n}: load and diff", loaded["status"], evidence={k: v for k, v in loaded.items() if k != "diff"})
        if loaded["status"] != GREEN or not loaded.get("session"):
            raise Stop("refused", f"{n}: candidate did not load cleanly")
        state["sessions"][n] = loaded["session"]
        diffs[n] = loaded.get("diff", "")
        rec.set(diffs=diffs)                  # kept before the scope check (redacted), so a refusal shows why
        changed, outside = keydiff.scope(diffs[n], set(h[n]["neighbors"]))
        changed_all[n] = sorted(changed)
        if outside:
            rec.step(4, f"{n}: scope", RED, f"{len(outside)} line(s) outside this AS's keys: " + " | ".join(outside[:6]))
            others = sorted({m.group(1) for m in (keydiff.PASSWORD.match(l[1:]) for l in outside) if m})
            if others and all(keydiff.PASSWORD.match(l[1:]) for l in outside):
                raise Stop("refused", f"{n}: the diff also changes the BGP key of {', '.join(others)}: another "
                                      "AS's key is rotated in Vault but not rekeyed. One AS at a time: rekey that "
                                      "AS first, or set its Vault key back (docs/02 §5.15)")
            raise Stop("refused", f"{n}: the diff holds more than AS {asn}'s key lines; push that first "
                                  "(orchestrator push), then rekey")
    rec.set(diffs=diffs, key_changes=changed_all)
    if not any(changed_all.values()):
        raise Stop("no change", f"no router's key for AS {asn} differs from Vault's: rotate it first "
                                f"(services/vault/load-bgp-keys.sh --rotate as{asn})")
    missing = [f"{n} {nbr}" for n in names for nbr in h[n]["neighbors"] if nbr not in changed_all[n]]
    if missing:
        rec.step(4, "every session changes on both ends", RED, f"unchanged: {', '.join(missing)}")
        raise Stop("refused", f"the key would change on one end only ({', '.join(missing)} unchanged): "
                              "those sessions would drop at the hold timer")
    rec.step(4, "every session changes on both ends", GREEN, f"{len(sessions)} session ends")

    # 5. one approval for the whole AS
    write("=" * 78)
    write(f"Run {rec.run_id}: BGP key rotation for AS {asn} on {len(names)} routers, committed back to back,"
          f" timer {timer} s, verified for {hold_s + HOLD_MARGIN_S} s after the last commit")
    for n in names:
        loaded_summary = keydiff_summary(diffs[n])
        approval.present(rec.run_id, n, loaded_summary, diffs[n], write)
    decision = approval.ask(rec.run_id, read)
    rec.set(approval=decision)
    rec.step(5, "approval", GREEN if decision["approved"] else RED, f"by {decision['approver']}")
    if not decision["approved"]:
        raise Stop("cancelled", "not approved")
    changed_intent = [n for n in names if intent.intended_hash(n) != hashes[n]]
    if changed_intent:
        raise Stop("refused", f"intent changed after the diff was approved: {', '.join(changed_intent)}")
    base = read_sessions(clients, sessions, Phase.BEFORE_COMMIT)
    down = [label(k) for k, v in base.items() if v is None or v[0] != "Established"]
    rec.set(baseline={label(k): v for k, v in base.items()})
    if down:
        raise Stop("refused", f"not Established before the change: {', '.join(down)}")
    rec.step(5, "baseline", GREEN, f"{len(base)} session ends Established")

    # 6. timed commits, back to back: nothing but the commit between them
    write(f"Committing on {len(names)} routers back to back, {timer} s timer ...")
    results, stamps = {}, []
    for n in names:
        state["committed"].append(n)      # from here, anything wrong ends in a rollback of all
        results[n] = clients[n].commit(state["sessions"][n], timer)
        stamps.append(_now())
        if results[n]["status"] != GREEN:
            break
    gap = round(stamps[-1] - stamps[0], 3)
    rec.set(commit_gap_s=gap)
    for n, c in results.items():
        rec.step(6, f"{n}: commit", c["status"], evidence={k: v for k, v in c.items() if k != "deadline_monotonic"})
        if c["status"] == GREEN:
            state["deadline"][n] = c["deadline_monotonic"]
            state["deadline_utc"][n] = c.get("deadline_utc")
    bad = [n for n, c in results.items() if c["status"] != GREEN]
    if bad:
        raise Stop("failed", f"commit not completed on {', '.join(bad)}")
    t_last = stamps[-1]

    # 7. eAPI ready (a key change doesn't restart eAPI; this proves svc-executor still logs in)
    for n in names:
        w = clients[n].wait_ready(Phase.PENDING, 30.0, lab_tls=True)
        rec.step(7, f"{n}: eAPI ready", w["status"], evidence=w)
        if w["status"] != GREEN:
            raise Stop("rolled back", f"{n}: eAPI did not answer svc-executor after the commit")
    first = read_sessions(clients, sessions, Phase.PENDING)

    # 8. verify: each router as a push does, then the hold watch
    for n in names:
        v = verify(clients[n], rec, state["deadline"][n])
        rec.step(8, f"{n}: verify", v["status"], evidence=v)
        if not v["ok"]:
            raise Stop("rolled back", f"{n}: verification did not pass")
    watch = hold_watch(clients, sessions, base, first, t_last + hold_s + HOLD_MARGIN_S, write)
    rec.set(watch=watch["evidence"])
    rec.step(8, "hold watch", watch["status"], watch["detail"])
    if watch["status"] != GREEN:
        raise Stop("rolled back", f"hold watch: {watch['detail']}")

    # 9. confirm, back to back
    confs = {}
    for n in names:
        confs[n] = clients[n].confirm(state["sessions"][n], state["deadline"][n])
        if confs[n]["status"] == GREEN:
            state["confirmed"].append(n)
    for n, c in confs.items():
        rec.step(9, f"{n}: confirm", c["status"], evidence=c)
    bad = [n for n in names if n not in state["confirmed"]]
    if bad:
        raise Stop("failed", f"confirm did not complete on {', '.join(bad)} (confirmed: "
                             f"{', '.join(state['confirmed']) or 'none'}). EOS rolls the unconfirmed back to the old "
                             "key, so their sessions to the confirmed routers drop at the hold timer: push each "
                             f"unconfirmed router with 'orchestrator push <router> --bgp-key' now (docs/02 §5.15)")
    for n in names:
        rec.step(9, f"{n}: snapshot after", GREEN, evidence=clients[n].snapshot(Phase.CONFIRMED))
    rec.finish("confirmed", f"AS {asn} key changed on {len(names)} routers, {len(sessions)} session ends "
                            f"held through the hold time; commits {gap} s apart")


def keydiff_summary(diff: str) -> dict:
    from executor.candidate import summarize
    return summarize(diff)


def hold_watch(clients, sessions, base, first, until, write) -> dict:
    """Every WATCH_POLL_S until `until` (monotonic): Established with the baseline up/down time.
    At the end, messages received rose by MIN_MESSAGES on every session end since `first`."""
    write(f"Watching {len(sessions)} session ends until the hold time has passed "
          f"({max(0, round(until - _now()))} s) ...")
    reads, problems, unread = 0, [], 0
    last = first
    while True:
        cur = read_sessions(clients, sessions, Phase.PENDING)
        reads += 1
        for k, v in cur.items():
            if v is None:
                unread += 1
                continue
            st, ud, _ = v
            b = base[k][1]
            if st != "Established" or ud is None or b is None or abs(float(ud) - float(b)) > UPDOWN_SLACK_S:
                problems.append(f"{label(k)}: {st}, upDownTime {ud} (was {b})")
        last = cur
        if problems or _now() >= until:
            break
        _sleep(WATCH_POLL_S)
    ev = {"reads": reads, "unreadable_reads": unread,
          "first": {label(k): v for k, v in first.items()}, "last": {label(k): v for k, v in last.items()}}
    if problems:
        return {"status": RED, "detail": "re-established or down: " + "; ".join(problems[:4]), "evidence": ev}
    if any(v is None for v in last.values()):
        return {"status": GREY, "detail": "the last read failed: no proof", "evidence": ev}
    short = []
    for k in sessions:
        f, l = first.get(k), last.get(k)
        rise = (int(l[2]) - int(f[2])) if f and l and f[2] is not None and l[2] is not None else None
        ev.setdefault("messages_received_rise", {})[label(k)] = rise
        if rise is None or rise < MIN_MESSAGES:
            short.append(f"{label(k)} +{rise}")
    if short:
        return {"status": RED, "detail": f"too few messages received under the new key: {', '.join(short)}",
                "evidence": ev}
    return {"status": GREEN, "detail": f"{len(sessions)} session ends Established through the hold time, same "
            f"up/down time, at least +{MIN_MESSAGES} messages each; {reads} reads", "evidence": ev}


def _clean_up(asn, rec, state, names):
    """Roll back every committed, unconfirmed router, back to back; then prove each. Inside the locks."""
    clients, sessions = state["clients"], state["sessions"]
    pending = [n for n in state["committed"] if n not in state["confirmed"] and sessions.get(n)]
    rolled = {}
    for n in pending:                     # back to back first: the AS is split until all are done
        left = state["deadline"].get(n, _now()) - _now()
        rolled[n] = _safe(clients[n].rollback, sessions[n], max(30.0, left + 60))
    for n in pending:
        rec.step(9, f"{n}: rollback", rolled[n].get("status", GREY), evidence=rolled[n])
        rd = _safe(clients[n].wait_ready, Phase.ROLLED_BACK, 120.0)
        rec.step(9, f"{n}: eAPI ready after rollback", rd.get("status", GREY), evidence=rd)
    for n in names:
        if n in state["confirmed"] or not sessions.get(n) or n not in clients:
            continue
        ab = _safe(clients[n].abort, sessions[n])
        rec.step(9 if n in pending else 5, f"{n}: abort open session", ab.get("status", GREY), evidence=ab)
    unproven = []
    for n in pending:
        after = _safe(clients[n].snapshot, Phase.ROLLED_BACK)
        before = (state.get("snapshots") or {}).get(n, {})
        same = "sha256" in after and after["sha256"] == before.get("sha256")
        rec.step(9, f"{n}: back to previous config", GREEN if same else (RED if "sha256" in after else GREY),
                 "running config identical to the snapshot" if same else
                 ("running config differs from the snapshot (dc-core-01 and br4 can lose Management0's "
                  "'no lldp' lines on an abort: docs/02 §4.11; a push restores them)" if "sha256" in after
                  else "could not read it"))
        if rolled[n].get("status") != GREEN or not same:
            unproven.append(n)
    if pending:
        note = (f" Vault still holds the NEW key for as{asn}, which no router now has: before any push of "
                f"{', '.join(names)}, set it back: docker exec -it netops-vault-vault-1 vault kv metadata get "
                f"secret/lab/bgp/as{asn} (current_version), then vault kv rollback -version=<current - 1> "
                f"secret/lab/bgp/as{asn}; or run the rekey again.")
        rec.data["reason"] = (rec.data.get("reason") or "") + note
    if unproven:
        rec.data["outcome_intended"] = rec.data["outcome"]
        rec.data["outcome"] = "rollback unconfirmed"
        rec.data["reason"] = (f"{rec.data.get('reason', '')} Rollback not proven on {', '.join(unproven)}: "
                              "run 'python -m executor diff' on them after EOS's timer, before anything else.")
