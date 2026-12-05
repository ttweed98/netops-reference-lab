"""Scheduled certificate renewal (design doc §4.13), run daily by a systemd timer.

    uv run python -m orchestrator renew --scheduled

Approved once by standing approval SA-001 (approvals/certificate-renewal.yml); nothing
else is approved. In order:

  1  the standing approval is loaded and checked (committed, in date, same scope)
  2  Vault is unsealed (routers need it to sign; a receiver started while it is sealed exits)
  3  the host clock against the public pool (DV-10): shown, never blocking
  4  every router in Nautobot, one at a time: Active ones go through the normal renewal
     (orchestrator/renewal.py) with the standing approval; it renews only when due
  5  the two syslog receivers, one at a time: restarted only when due, and the second
     only once the first is healthy with its new certificate

Every router renewal and every receiver restart gets a run record; a router that was
not due ("no change") gets only a line in the summary, so the backups repo holds
changes, not a daily heartbeat. The summary goes to the journal (journalctl -u
netops-cert-renewal) and, whenever anything is not green, to a file in Downloads.
Exit code 0 only when everything is green.
"""

import datetime
import json
import subprocess
import time
from pathlib import Path

from executor.certificate import MIN_DAYS
from executor.precheck import GREEN, GREY, RED
from orchestrator import standing as sa
from orchestrator.receivers import RECEIVERS
from orchestrator.runrecord import RunRecord

ROOT = Path(__file__).resolve().parent.parent
DOWNLOADS = Path("/mnt/c/Users/tonyt/Downloads")
VAULT = "netops-vault-vault-1"
RECEIVER_CERT = "/run/syslog-tls/server-chain.pem"   # the leaf comes first; the healthcheck reads the same file
HEALTHY_WAIT_S = 180                                  # healthcheck every 30 s; a start asks Vault for a certificate
ROUTER_OK = ("renewed", "no change")


def docker(*args: str, timeout: int = 60) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)


def never_asked(prompt: str) -> str:
    raise RuntimeError(f"an unattended run must not ask for input: {prompt}")


# --- facts about the services (read-only) -------------------------------------------

def vault_unsealed(run=docker) -> tuple[bool | None, str]:
    r = run("exec", VAULT, "vault", "status", "-format=json")
    try:
        sealed = json.loads(r.stdout)["sealed"]
    except (ValueError, KeyError):
        return None, (r.stderr.strip() or "no answer from Vault")[:200]
    return (not sealed), ("unsealed" if not sealed else "SEALED: unseal with 2 keys, then rerun")


def receiver_days_left(container: str, run=docker, now: float | None = None) -> float | None:
    r = run("exec", container, "openssl", "x509", "-enddate", "-noout", "-in", RECEIVER_CERT)
    if r.returncode or "notAfter=" not in r.stdout:
        return None
    end = datetime.datetime.strptime(r.stdout.strip().split("=", 1)[1], "%b %d %H:%M:%S %Y %Z")
    end = end.replace(tzinfo=datetime.timezone.utc).timestamp()
    return round((end - (time.time() if now is None else now)) / 86400, 1)


def health(container: str, run=docker) -> str:
    r = run("inspect", "-f", "{{.State.Health.Status}}", container)
    return r.stdout.strip() or "unknown"


def host_clock(run=subprocess.run) -> tuple[str, str]:
    """(status, line) from services/tests/check_host_clock.sh. Visibility only (DV-10)."""
    try:
        r = run(["sh", "services/tests/check_host_clock.sh"], cwd=ROOT, capture_output=True, text=True, timeout=60)
    except subprocess.TimeoutExpired:
        return GREY, "no answer within 60 s: host clock unknown"
    line = (r.stdout.strip().splitlines() or ["no output"])[-1]
    return (GREEN if line.startswith("PASS") else RED), line


# --- receivers -----------------------------------------------------------------------

def renew_receiver(name: str, container: str, other: str, store, run=docker, sleep=time.sleep,
                   wait_s: int = HEALTHY_WAIT_S, poll_s: float = 5) -> tuple[str, str]:
    """Restart one receiver when its certificate is due. Returns (status, detail)."""
    days = receiver_days_left(container, run)
    if days is None:
        return RED, "certificate unreadable (is the receiver running?)"
    if days > MIN_DAYS:
        return GREEN, f"no change: {days} days left"
    rec = RunRecord(name, "renew-receiver")
    rec.set(scheduled=True, days_left_before=days)
    try:
        rec.step(1, "due", GREEN, f"{days} days left; due at {MIN_DAYS} or fewer")
        other_health = health(other, run)
        if other_health != "healthy":
            raise _Stop("refused", f"the other receiver is {other_health}: never restart both")
        rec.step(2, "other receiver healthy", GREEN, other)
        ok, detail = vault_unsealed(run)
        if not ok:
            raise _Stop("refused", f"Vault: {detail}")
        rec.step(3, "Vault unsealed", GREEN, detail)
        r = run("restart", container, timeout=120)
        if r.returncode:
            raise _Stop("failed", f"docker restart: {r.stderr.strip()[:200]}")
        rec.step(4, "restart", GREEN, container)
        waited, state = 0.0, "unknown"
        while waited < wait_s:
            sleep(poll_s)
            waited += poll_s
            state = health(container, run)
            if state == "healthy":
                break
        if state != "healthy":
            raise _Stop("failed", f"{container} is {state} {waited:.0f} s after the restart: check it before anything else")
        rec.step(5, "healthy", GREEN, f"after about {waited:.0f} s")
        after = receiver_days_left(container, run)
        if after is None or after <= MIN_DAYS:
            raise _Stop("failed", f"healthy, but the certificate still has {after} days left")
        rec.step(6, "new certificate", GREEN, f"{after} days left")
        rec.finish("renewed", f"{days} -> {after} days left")
    except _Stop as stop:
        rec.finish(stop.outcome, stop.reason)
    except Exception as err:
        rec.finish("failed", f"{type(err).__name__}: {err}")
    saved = store.save(rec)
    status = GREEN if rec.data["outcome"] == "renewed" else RED
    return status, f"{rec.data['outcome']}: {rec.data['reason']} (record {saved.get('file')})"


class _Stop(Exception):
    def __init__(self, outcome: str, reason: str):
        super().__init__(reason)
        self.outcome, self.reason = outcome, reason


# --- the run -------------------------------------------------------------------------

def run_scheduled(routers_fn, renew_fn, store, approval_fn=sa.load, run=docker, clock=host_clock,
                  write=print, downloads: Path = DOWNLOADS, sleep=time.sleep) -> tuple[str, list]:
    """Returns (overall status, [(item, status, detail)]). Never asks for input."""
    started = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    lines: list[tuple[str, str, str]] = []

    def note(item, status, detail):
        lines.append((item, status, detail))
        write(f"{status:<5}  {item:<12} {detail}")

    try:
        approval = approval_fn()
        note("approval", GREEN, f"{approval['id']} by {approval['approved_by']}, commit {approval['commit'][:7]}, "
                                f"review by {approval['review_by']}")
    except sa.NotApproved as err:
        note("approval", RED, f"not usable, nothing done: {err}")
        return _finish(started, lines, write, downloads)

    problem = store.ready()
    if problem:
        note("run records", RED, f"can't be saved, nothing done: {problem}")
        return _finish(started, lines, write, downloads)

    ok, detail = vault_unsealed(run)
    note("vault", GREEN if ok else RED, detail if ok else f"{detail}; nothing done")
    if not ok:
        return _finish(started, lines, write, downloads)

    note("host clock", *clock())

    try:
        routers = routers_fn()
    except Exception as err:
        note("nautobot", RED, f"router list unavailable, routers skipped: {type(err).__name__}: {err}")
        routers = []
    for r in routers:
        if r.status != "Active":
            note(r.name, GREY, f"{r.status}: not covered by the standing approval (its first push installs the certificate)")
            continue
        rec = renew_fn(r.name, approval)
        outcome, reason = rec.data["outcome"], rec.data.get("reason", "")
        note(r.name, GREEN if outcome in ROUTER_OK else RED, f"{outcome}: {reason}")

    names = list(RECEIVERS)
    for i, name in enumerate(names):
        other = RECEIVERS[names[1 - i]]
        status, detail = renew_receiver(name, RECEIVERS[name], other, store, run, sleep)
        note(name, status, detail)
        if status != GREEN:
            for rest in names[i + 1:]:
                note(rest, GREY, "not checked: receivers stop at the first one that is not green")
            break
    return _finish(started, lines, write, downloads)


def _finish(started: str, lines: list, write, downloads: Path) -> tuple[str, list]:
    statuses = {s for _, s, _ in lines}
    overall = RED if RED in statuses else (GREY if GREY in statuses else GREEN)
    write(f"Scheduled renewal {started}: {overall}")
    if overall != GREEN:
        text = [f"Scheduled certificate renewal {started}: {overall.upper()}", ""]
        text += [f"{s:<5}  {i:<12} {d}" for i, s, d in lines]
        text += ["", "Runbook: docs/02-phase4-5-design.md §4.13. Journal: journalctl -u netops-cert-renewal"]
        path = downloads / f"scheduled-renewal-{started}-{overall.upper()}.txt"
        try:
            path.write_text("\n".join(text) + "\n")
            write(f"Wrote {path}")
        except OSError as err:
            write(f"could not write {path}: {err}")
    return overall, lines
