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
  6  the two Kea DHCP servers (docs/02 §5.11, amended SA-001), standby first: each gets a
     new certificate from the Kea CA at every start, so renewal is a restart, made only
     when due and only while both servers report hot-standby; done when the server is
     healthy, both are hot-standby again and the certificate is new. While the primary
     restarts (about 25 s) new clients wait; clients holding a lease keep it
  7  the two RADIUS servers (docs/02 §5.16 h7, E1-E3), radius-02 first (the routers try
     radius-01 first): each gets a new certificate from Vault at every start, so renewal is a
     restart, made only when due and only while the other is healthy; done when the server is
     healthy, its certificate has a new serial, and one EAP-TLS login against it alone
     succeeds with that certificate presented (eapol_test -o)
  8  the branch hosts' 802.1X certificates (E1, E4), one host at a time, only once both
     RADIUS servers are green here: a certificate due (10 or fewer days) and with no other
     problem is renewed with the same key by orchestrator/supplicants.py under the standing
     approval; done when it is new, the host AUTHENTICATED, the router's port Authorized, a
     RADIUS "Login OK" since the install and the data plane as before; otherwise the previous
     certificate is put back

Every router renewal and every receiver restart gets a run record; a router that was
not due ("no change") gets only a line in the summary, so the backups repo holds
changes, not a daily heartbeat. A record that could not be pushed to GitHub (or not
committed) adds one grey line, "run records", naming each run (docs/07 W3): the renewal
itself stands and the order of the run is unchanged, but the evidence is not where it
belongs yet. The summary goes to the journal (journalctl -u netops-cert-renewal) and,
whenever anything is not green, to a file in Downloads.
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
KEA_CERT = "/run/kea/tls/kea.crt"                      # written at every start by services/kea/entrypoint.sh
KEA_SERVERS = ROOT / "services" / "kea" / "rendered" / "servers.txt"
HA_WAIT_S = 180                                       # both back in hot-standby: 23-24 s measured (docs/02 §5.11)
ROUTER_OK = ("renewed", "no change")
RADIUS_ORDER = ("radius-02", "radius-01")             # the routers ask radius-01 first: restart it last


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


def receiver_days_left(container: str, run=docker, now: float | None = None, cert: str = RECEIVER_CERT) -> float | None:
    r = run("exec", container, "openssl", "x509", "-enddate", "-noout", "-in", cert)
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


# --- Kea servers ----------------------------------------------------------------------

def cert_serial(container: str, cert: str, run=docker) -> str | None:
    """The certificate's serial number, or None: a new certificate always has a new serial,
    whereas its days left can read the same twice on one day."""
    r = run("exec", container, "openssl", "x509", "-serial", "-noout", "-in", cert)
    return r.stdout.strip().split("=", 1)[1] if r.returncode == 0 and "serial=" in r.stdout else None


def kea_servers(path: Path = KEA_SERVERS) -> list[dict]:
    """The HA pair from the rendered intent, in renewal order: standby first."""
    out = []
    for line in path.read_text().splitlines():
        role, name, _data, mgmt = line.split()
        out.append({"name": name, "role": role, "mgmt": mgmt, "container": f"netops-services-kea-{name}-1"})
    if sorted(k["role"] for k in out) != ["primary", "standby"]:
        raise ValueError(f"{path}: not one primary and one standby")
    return sorted(out, key=lambda k: k["role"] != "standby")


def kea_state(server: dict, run=docker) -> str:
    """'<local state> <partner in touch>' from the server's own API, over mutual TLS with
    its own certificate (as its healthcheck asks), or 'unknown'."""
    probe = ('T=/run/kea/tls; curl -sS --max-time 5 --cacert $T/kea-ca.pem --cert $T/kea.crt '
             '--key /var/lib/kea-tls/kea.key -H "Content-Type: application/json" '
             '-d \'{"command":"status-get"}\' "https://$1:8004/" | jq -r '
             '\'.[0].arguments["high-availability"][0]["ha-servers"] | "\\(.local.state) \\(.remote["in-touch"])"\'')
    r = run("exec", server["container"], "sh", "-c", probe, "sh", server["mgmt"])
    return r.stdout.strip() if r.returncode == 0 and r.stdout.strip() else "unknown"


def renew_kea(server: dict, partner: dict, store, run=docker, sleep=time.sleep, wait_s: int = HEALTHY_WAIT_S,
              ha_wait_s: int = HA_WAIT_S, poll_s: float = 5, approval: dict | None = None,
              due_at: float = MIN_DAYS) -> tuple[str, str]:
    """Restart one Kea server when its certificate is due (due_at days or fewer left; the
    scheduled run always uses MIN_DAYS, a person's proof run may set more). Returns (status, detail)."""
    days = receiver_days_left(server["container"], run, cert=KEA_CERT)
    if days is None:
        return RED, "certificate unreadable (is the server running?)"
    if days > due_at:
        return GREEN, f"no change: {days} days left"
    rec = RunRecord(server["name"], "renew-kea")
    serial_before = cert_serial(server["container"], KEA_CERT, run)
    rec.set(scheduled=approval is not None, proof=due_at != MIN_DAYS, role=server["role"], days_left_before=days,
            serial_before=serial_before, approval=sa.decision(approval) if approval else None)
    try:
        rec.step(1, "due", GREEN, f"{days} days left; due at {due_at} or fewer")
        mine, theirs = kea_state(server, run), kea_state(partner, run)
        if mine != "hot-standby true" or theirs != "hot-standby true":
            raise _Stop("refused", f"HA not settled ({server['name']} '{mine}', {partner['name']} '{theirs}'): "
                                   "restart only while both are hot-standby and in touch")
        rec.step(2, "both hot-standby", GREEN, f"{server['name']} and {partner['name']}")
        ok, detail = vault_unsealed(run)
        if not ok:
            raise _Stop("refused", f"Vault: {detail}")
        rec.step(3, "Vault unsealed", GREEN, detail)
        r = run("restart", server["container"], timeout=120)
        if r.returncode:
            raise _Stop("failed", f"docker restart: {r.stderr.strip()[:200]}")
        rec.step(4, "restart", GREEN, server["container"])
        waited, state = 0.0, "unknown"
        while waited < wait_s:
            sleep(poll_s)
            waited += poll_s
            state = health(server["container"], run)
            if state == "healthy":
                break
        if state != "healthy":
            raise _Stop("failed", f"{server['container']} is {state} {waited:.0f} s after the restart: check it before anything else")
        rec.step(5, "healthy", GREEN, f"after about {waited:.0f} s")
        settled = 0.0
        while True:
            mine, theirs = kea_state(server, run), kea_state(partner, run)
            if mine == theirs == "hot-standby true":
                break
            if settled >= ha_wait_s:
                raise _Stop("failed", f"HA not back within {ha_wait_s} s ({server['name']} '{mine}', "
                                      f"{partner['name']} '{theirs}'): run check_kea.sh")
            sleep(poll_s)
            settled += poll_s
        rec.step(6, "both hot-standby again", GREEN, f"about {waited + settled:.0f} s after the restart")
        after = receiver_days_left(server["container"], run, cert=KEA_CERT)
        serial = cert_serial(server["container"], KEA_CERT, run)
        if after is None or after <= MIN_DAYS or serial is None or serial == serial_before:
            raise _Stop("failed", f"healthy, but no new certificate: {after} days left, serial "
                                  f"{serial} (before {serial_before})")
        rec.set(serial_after=serial)
        rec.step(7, "new certificate", GREEN, f"{after} days left, serial {serial} (was {serial_before})")
        rec.finish("renewed", f"{days} -> {after} days left")
    except _Stop as stop:
        rec.finish(stop.outcome, stop.reason)
    except Exception as err:
        rec.finish("failed", f"{type(err).__name__}: {err}")
    saved = store.save(rec)
    status = GREEN if rec.data["outcome"] == "renewed" else RED
    return status, f"{rec.data['outcome']}: {rec.data['reason']} (record {saved.get('file')})"


# --- RADIUS servers (docs/02 §5.16 h7) ---------------------------------------------------

def probe_identity() -> str:
    """A branch host's EAP identity from Nautobot, for the probe login (the servers accept only
    Nautobot's hosts)."""
    from executor import supplicants
    hosts = supplicants.intents()
    if not hosts:
        raise ValueError("no branch host (role host) in Nautobot")
    return hosts[0].identity


def renew_radius(name: str, other: str, store, run=docker, sleep=time.sleep, wait_s: int = HEALTHY_WAIT_S,
                 poll_s: float = 5, approval: dict | None = None, due_at: float = MIN_DAYS,
                 probe=None, identity_fn=probe_identity, read=None, write=print) -> tuple[str, str]:
    """Restart one RADIUS server when its certificate is due (due_at days or fewer left; a
    person's proof run sets more and types the run ID through read). Returns (status, detail)."""
    from executor import radius as ex_radius
    probe = probe or ex_radius.eap_probe
    container, other_c = ex_radius.container(name), ex_radius.container(other)
    days = receiver_days_left(container, run, cert=ex_radius.LEAF)
    if days is None:
        return RED, "certificate unreadable (is the server running?)"
    if days > due_at:
        return GREEN, f"no change: {days} days left"
    rec = RunRecord(name, "renew-radius")
    serial_before = cert_serial(container, ex_radius.LEAF, run)
    rec.set(scheduled=approval is not None, proof=due_at != MIN_DAYS, days_left_before=days,
            serial_before=serial_before)
    try:
        if approval is not None:
            rec.set(approval=sa.decision(approval))
        elif read is not None:
            from orchestrator import approval as typed
            write(f"Run {rec.run_id}: restart {name} for a new certificate ({days} days left, serial {serial_before}); "
                  f"{other} answers alone meanwhile")
            decision = typed.ask(rec.run_id, read)
            rec.set(approval=decision)
            if not decision["approved"]:
                raise _Stop("cancelled", "not approved")
        else:
            raise _Stop("refused", "no approval: a standing approval, or a person typing the run ID")
        rec.step(1, "due", GREEN, f"{days} days left; due at {due_at} or fewer")
        other_health = health(other_c, run)
        if other_health != "healthy":
            raise _Stop("refused", f"{other} is {other_health}: never restart both (the routers fail closed, R8)")
        rec.step(2, "other server healthy", GREEN, other)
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
        after = receiver_days_left(container, run, cert=ex_radius.LEAF)
        serial = cert_serial(container, ex_radius.LEAF, run)
        if after is None or after <= MIN_DAYS or serial is None or serial == serial_before:
            raise _Stop("failed", f"healthy, but no new certificate: {after} days left, serial "
                                  f"{serial} (before {serial_before})")
        rec.set(serial_after=serial)
        rec.step(6, "new certificate", GREEN, f"{after} days left, serial {serial} (was {serial_before})")
        try:
            identity = identity_fn()
        except Exception as err:
            raise _Stop("failed", f"no host identity for the probe: {type(err).__name__}: {err}")
        res = probe(name, identity)
        served = res.get("served_serial")
        if not res.get("ok") or _hex(served) != _hex(serial):
            raise _Stop("failed", f"new certificate on disk, but the probe login says: {res.get('detail')} "
                                  f"(file serial {serial}): run check_radius.py")
        rec.step(7, "EAP-TLS login with the new certificate", GREEN, res.get("detail", ""))
        rec.finish("renewed", f"{days} -> {after} days left, serial {serial_before} -> {serial}")
    except _Stop as stop:
        rec.finish(stop.outcome, stop.reason)
    except Exception as err:
        rec.finish("failed", f"{type(err).__name__}: {err}")
    saved = store.save(rec)
    status = GREEN if rec.data["outcome"] == "renewed" else RED
    return status, f"{rec.data['outcome']}: {rec.data['reason']} (record {saved.get('file')})"


def _hex(serial) -> str | None:
    """openssl's serial (hex, maybe colons, maybe leading zeros) and cryptography's, compared."""
    if not serial:
        return None
    try:
        return format(int(str(serial).replace(":", ""), 16), "X")
    except ValueError:
        return None


# --- branch hosts' 802.1X certificates (docs/02 §5.16 h7) -----------------------------------

def host_days() -> list[tuple[str, float | None]]:
    """(host, days left on its 802.1X certificate) for every branch host in Nautobot."""
    from executor import supplicants
    return [(s.name, supplicants.days_left(supplicants.read_state(s))) for s in supplicants.intents()]


def renew_host(name: str, approval: dict, store) -> tuple[str, str]:
    """One host through orchestrator/supplicants.py with the standing approval (never asks)."""
    from orchestrator.supplicants import run_supplicants
    rec = run_supplicants([name], store, standing=approval, read=never_asked, write=lambda *_: None)
    outcome = rec.data["outcome"]
    return (GREEN if outcome in ("applied", "no change") else RED), f"{outcome}: {rec.data.get('reason', '')}"


class _Stop(Exception):
    def __init__(self, outcome: str, reason: str):
        super().__init__(reason)
        self.outcome, self.reason = outcome, reason


# --- run records that did not reach GitHub (docs/07 W3) ---------------------------------------

def record_problem(saved) -> str | None:
    """Why a saved run record is not on GitHub, or None when it is (or was never meant to be saved)."""
    if not isinstance(saved, dict) or saved.get("pushed") is True:
        return None
    if saved.get("file") is None and saved.get("pushed") is None:     # "not due: no run record"
        return None
    return saved.get("error") or "not pushed"


class _WatchedStore:
    """The run's store, noting every record that did not reach GitHub; everything else unchanged."""

    def __init__(self, store, missing: list):
        self._store, self._missing = store, missing

    def ready(self):
        return self._store.ready()

    def save(self, rec):
        saved = self._store.save(rec)
        problem = record_problem(saved)
        if problem:
            self._missing.append((rec.run_id, problem))
        return saved


# --- the run -------------------------------------------------------------------------

def run_scheduled(routers_fn, renew_fn, store, approval_fn=sa.load, run=docker, clock=host_clock,
                  write=print, downloads: Path = DOWNLOADS, sleep=time.sleep, kea_fn=kea_servers,
                  radius_fn=renew_radius, hosts_fn=host_days, host_fn=renew_host) -> tuple[str, list]:
    """Returns (overall status, [(item, status, detail)]). Never asks for input."""
    started = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    lines: list[tuple[str, str, str]] = []
    missing: list[tuple[str, str]] = []           # (run ID, why) for records not on GitHub (W3)
    store = _WatchedStore(store, missing)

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
        problem = record_problem(rec.data.get("saved"))     # router renewals save through their own store
        if problem:
            missing.append((getattr(rec, "run_id", r.name), problem))

    names = list(RECEIVERS)
    for i, name in enumerate(names):
        other = RECEIVERS[names[1 - i]]
        status, detail = renew_receiver(name, RECEIVERS[name], other, store, run, sleep)
        note(name, status, detail)
        if status != GREEN:
            for rest in names[i + 1:]:
                note(rest, GREY, "not checked: receivers stop at the first one that is not green")
            break

    try:
        pair = kea_fn()
    except Exception as err:
        note("kea", RED, f"servers unknown, not checked: {type(err).__name__}: {err}")
        pair = []
    for i, server in enumerate(pair):
        status, detail = renew_kea(server, pair[1 - i], store, run, sleep, approval=approval)
        note(f"kea {server['name']}", status, detail)
        if status != GREEN:
            for rest in pair[i + 1:]:
                note(f"kea {rest['name']}", GREY, "not checked: Kea servers stop at the first one that is not green")
            break

    radius_green = True
    for i, name in enumerate(RADIUS_ORDER):
        status, detail = radius_fn(name, RADIUS_ORDER[1 - i], store, run, sleep, approval=approval)
        note(name, status, detail)
        if status != GREEN:
            radius_green = False
            for rest in RADIUS_ORDER[i + 1:]:
                note(rest, GREY, "not checked: RADIUS servers stop at the first one that is not green")
            break

    try:
        hosts = hosts_fn()
    except Exception as err:
        note("802.1X hosts", RED, f"unknown, not checked: {type(err).__name__}: {err}")
        hosts = []
    for i, (name, days) in enumerate(hosts):
        if not radius_green:
            note(name, GREY, "not checked: a host renewal needs both RADIUS servers green here")
            continue
        if days is None:
            note(name, RED, "802.1X certificate unreadable: run executor supplicants --check")
            status = RED
        elif days > MIN_DAYS:
            note(name, GREEN, f"no change: {days} days left")
            continue
        else:
            status, detail = host_fn(name, approval, store)
            note(name, status, detail)
        if status != GREEN:
            for rest, _ in hosts[i + 1:]:
                note(rest, GREY, "not checked: hosts stop at the first one that is not green")
            break
    if missing:
        runs = ", ".join(run_id for run_id, _ in missing)
        note("run records", GREY, f"{len(missing)} not on GitHub ({runs}): {missing[0][1]}. The renewals stand; "
                                  "the next save that pushes carries them (or push the clone by hand)")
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
