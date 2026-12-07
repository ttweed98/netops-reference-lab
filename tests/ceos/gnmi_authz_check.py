"""Does EOS authorize each gNMI call through TACACS+, and under what names? Phase 7 step a, part 2
(docs/07 M3).

Today the gNMI transport has no `authorization requests`: any account that logs in may send any
gNMI call, and TACACS+ command authorization (which keeps svc-collector and svc-backup to `show`
and `terminal`) is not consulted for OpenConfig calls. M3 renders `authorization requests` and
`accounting requests`, and a new TACACS+ profile permits only the read calls. That profile needs
the exact names EOS sends, which this script reads from the TACACS+ servers' logs.

  A  today (nothing changed), as svc-collector:
       A1 Get              measured (part 1: served)
       A2 Set, a NO-OP     measured: Ethernet1's description rewritten to the value it already
                           has. If EOS accepts it, a read-only account can write over gNMI today
                           (recorded as a finding); the running config must be unchanged
  B  one EOS timed commit, never confirmed, adding under management api gnmi / transport grpc
     default: `authorization requests` and `accounting requests`; then:
       B1 Capabilities, B2 Get, B3 Subscribe ONCE, B4 the same no-op Set   as svc-collector
       B5 Get                                                               as svc-executor
     each measured; then the TACACS+ authorization and accounting lines for the calls are read
     from both servers' container logs (the names EOS sends: the evidence for the M3 profile)
  then the session is aborted (EOS's own timer removes it if the script dies).

Checks after: running and startup config hashes as before, no session pending, gNMI answering
again. A committed-then-aborted session dropped Management0's `no lldp` lines on dc-core-01 and
br4 before (handover N, U); br3 showed none twice (session 19), so br3 is the default. If the
running hash differs afterwards, the script says so: `orchestrator push <router>` restores intent.

Logs in to eAPI as svc-executor (TLS verified) for the session; gnmic for the gNMI calls, the
password through the environment only. Writes gnmi-authz-check-<router>.txt and .json to Downloads.

Usage (repo top folder):
    uv run python tests/ceos/gnmi_authz_check.py [router]      # default br3-rtr-01
"""

import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import importlib.util  # noqa: E402

from collector.vault import collector_client  # noqa: E402
from executor import eapi  # noqa: E402
from executor.accounts import EXECUTOR, read_accounts  # noqa: E402
from executor.eapi import LAB_ROOT_CA  # noqa: E402
from executor.inventory import routers  # noqa: E402

spec = importlib.util.spec_from_file_location("bootstrap", ROOT / "topology" / "bootstrap.py")
bootstrap = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bootstrap)

DOWNLOADS = Path("/mnt/c/Users/tonyt/Downloads")
GNMI_PORT = 6030
TIMER_S = 600
TACACS = ["netops-services-tacacs-01-1", "netops-services-tacacs-02-1"]
BGP_STATE = ("/network-instances/network-instance[name=default]/protocols/protocol[identifier=BGP]"
             "[name=BGP]/bgp/neighbors/neighbor/state/session-state")
DESC = "/interfaces/interface[name=Ethernet1]/config/description"
GNMI_LINES = ["management api gnmi", "transport grpc default", "authorization requests",
              "accounting requests", "exit", "exit"]

lines: list[str] = []
record: dict = {"checks": [], "cases": {}}


def log(text=""):
    lines.append(str(text))
    print(text, flush=True)


def check(name, ok, detail=""):
    record["checks"].append({"check": name, "ok": ok, "detail": detail})
    log(f"  {'PASS' if ok else 'FAIL'}  {name}{': ' + detail if detail else ''}")
    return ok


def utc(t=None) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t or time.time()))


def startup_hash(name):
    import hashlib
    body = "\n".join(l for l in bootstrap.cli(name, "show startup-config").splitlines()
                     if not l.startswith(("! Command:", "! Startup-config last modified")))
    return hashlib.sha256(body.encode()).hexdigest()[:16]


def error_line(p) -> str:
    text = [ln.strip() for ln in ((p.stderr or "") + "\n" + (p.stdout or "")).splitlines() if ln.strip()]
    reasons = [ln for ln in text if "rpc error" in ln or "desc =" in ln]
    return " | ".join(reasons or text[-1:] or [f"exit {p.returncode}"])[:500]


def description_value(text: str):
    """The one string value in a gnmic Get answer (an array of notifications with updates)."""
    try:
        notes = json.loads(text)
        values = [v for n in notes for u in (n.get("updates") or []) for v in (u.get("values") or {}).values()]
    except (ValueError, AttributeError, TypeError):
        return None
    return values[0] if len(values) == 1 else None


class Gnmi:
    """gnmic as one account against one router; the password only in the child's environment."""

    def __init__(self, gnmic, router, ip, username, password):
        self.base = [gnmic, "-a", f"{ip}:{GNMI_PORT}", "--tls-ca", str(LAB_ROOT_CA),
                     "--tls-server-name", f"{router}.mgmt.netops.internal", "--timeout", "15s"]
        self.env = {**os.environ, "GNMIC_USERNAME": username, "GNMIC_PASSWORD": password}
        self.user = username

    def __call__(self, *args):
        t0 = time.monotonic()
        p = subprocess.run([*self.base, *args], env=self.env, capture_output=True, text=True, timeout=60)
        return p, time.monotonic() - t0


def case(key, label, g, *args):
    p, dt = g(*args)
    ok = p.returncode == 0
    detail = (p.stdout.strip().replace("\n", " ")[:200] if ok else error_line(p))
    record["cases"][key] = {"label": label, "user": g.user, "accepted": ok, "seconds": round(dt, 2), "detail": detail}
    log(f"{key:<3} {'accepted' if ok else 'refused '}  ({dt:.1f} s)  {label}  [as {g.user}]")
    log(f"     {detail}")
    return ok, p


def tacacs_lines(since: str) -> list[str]:
    """Authorization and accounting lines both servers logged since `since` for the two service
    accounts. tac_plus-ng logs neither keys nor passwords."""
    out = []
    for c in TACACS:
        p = subprocess.run(["docker", "logs", "--since", since, c], capture_output=True, text=True, timeout=30)
        for ln in (p.stdout + p.stderr).splitlines():
            if "svc-collector" in ln or "svc-executor" in ln:
                out.append(f"{c.split('-')[2]}-{c.split('-')[3]}: {ln.strip()}")
    return out


def main():
    router = sys.argv[1] if len(sys.argv) > 1 else "br3-rtr-01"
    gnmic = shutil.which("gnmic") or str(Path.home() / ".local/bin/gnmic")
    if not Path(gnmic).exists():
        sys.exit("gnmi_authz_check: gnmic not installed; run: sh ops/install-gnmic.sh")
    x = next((r for r in routers() if r.name == router), None)
    if x is None or x.status != "Active":
        sys.exit(f"refused: {router} is not an Active router in Nautobot")
    exe = read_accounts()[EXECUTOR]
    with collector_client() as client:
        col = client.secrets.kv.v2.read_secret_version(
            path="lab/aaa/accounts/svc-collector", mount_point="secret")["data"]["data"]
    g_col = Gnmi(gnmic, router, x.ip, col["username"], col["password"])
    g_exe = Gnmi(gnmic, router, x.ip, exe.username, exe.password)

    def run(cmds, fmt="json"):
        return eapi.run(x.ip, exe, cmds, x.status, fmt)

    def pending():
        s = run(["show configuration sessions detail"])[0]
        return bool(s.get("commitTimerSessionName")) or any(
            "pending" in str(v.get("state", "")).lower() for v in (s.get("sessions") or {}).values())

    def gnmi_answers(wait_s=60):
        t0 = time.monotonic()
        while time.monotonic() - t0 < wait_s:
            if g_exe("capabilities")[0].returncode == 0:
                return round(time.monotonic() - t0, 1)
            time.sleep(2)
        return None

    record.update(router=router, started=utc())
    log(f"gnmi_authz_check {utc()} router {router} ({x.ip})")
    log("### before")
    if pending():
        sys.exit(f"refused: {router} has a config session pending")
    if gnmi_answers(10) is None:
        sys.exit(f"refused: {router}'s gNMI does not answer svc-executor")
    p, _ = g_col("get", "--type", "CONFIG", "--encoding", "json_ietf", "--format", "json", "--path", DESC)
    if p.returncode != 0:
        sys.exit(f"refused: could not read Ethernet1's description as svc-collector: {error_line(p)}")
    current = description_value(p.stdout)
    if not isinstance(current, str) or not current:
        sys.exit(f"refused: Ethernet1's description reads as {current!r}; the no-op Set needs a value")
    before = (bootstrap.running_hash(router), startup_hash(router))
    record.update(hashes_before=before, description=current)
    log(f"  Ethernet1 description {current!r}; config hashes {before}")
    noop = ["set", "--encoding", "json_ietf", "--update-path", DESC, "--update-value", json.dumps(current)]

    log("### A: today, no change to the router")
    t_a = utc(time.time() - 1)
    case("A1", "Get (BGP session state)", g_col, "get", "--type", "STATE", "--encoding", "json_ietf",
         "--path", BGP_STATE)
    a2, _ = case("A2", "Set, no-op (Ethernet1 description to its own value)", g_col, *noop)
    time.sleep(2)
    after_a = bootstrap.running_hash(router)
    check("A2 changed nothing in the running config", after_a == before[0], f"{before[0]} -> {after_a}")
    record["finding_set_today"] = ("a read-only account CAN run gNMI Set today" if a2
                                   else "gNMI Set refused for the read-only account today")
    log(f"  finding: {record['finding_set_today']}")
    record["tacacs_A"] = tacacs_lines(t_a)
    log(f"  TACACS+ lines for A: {len(record['tacacs_A'])}")
    for ln in record["tacacs_A"][-10:]:
        log(f"     {ln[:240]}")

    session = f"gnmi-authz-{time.strftime('%H%M%S')}"
    committed = False
    try:
        timer = time.strftime("%H:%M:%S", time.gmtime(TIMER_S))
        log(f"### B: session {session}, EOS timer {timer}")
        run([f"configure session {session}", *GNMI_LINES, "end"])
        diff = run([f"show session-config named {session} diffs"], "text")[0]["output"].rstrip()
        log(diff)
        record["diff"] = diff
        if "authorization requests" not in diff or "accounting requests" not in diff:
            raise RuntimeError("the session diff does not show both lines")
        run([f"configure session {session} commit timer {timer}"])
        committed = True
        log(f"  committed with timer; EOS removes it by itself after {TIMER_S} s")
        waited = gnmi_answers()
        log(f"  gNMI answering svc-executor again after {waited} s" if waited is not None
            else "  gNMI not answering svc-executor within 60 s")
        record["gnmi_back_s"] = waited
        t_b = utc(time.time() - 1)
        case("B1", "Capabilities", g_col, "capabilities")
        case("B2", "Get (BGP session state)", g_col, "get", "--type", "STATE", "--encoding", "json_ietf",
             "--path", BGP_STATE)
        case("B3", "Subscribe ONCE (BGP session state)", g_col, "subscribe", "--mode", "once",
             "--encoding", "json_ietf", "--path", BGP_STATE)
        case("B4", "Set, no-op (Ethernet1 description to its own value)", g_col, *noop)
        case("B5", "Get (BGP session state)", g_exe, "get", "--type", "STATE", "--encoding", "json_ietf",
             "--path", BGP_STATE)
        time.sleep(3)
        record["tacacs_B"] = tacacs_lines(t_b)
        names = sorted({m.group(0) for ln in record["tacacs_B"]
                        for m in re.finditer(r"(OpenConfig|gnmi|gNMI|gnoi|gNOI)[\w./-]*", ln)})
        record["call_names"] = names
        log(f"  TACACS+ lines for B: {len(record['tacacs_B'])}; call names seen: {', '.join(names) or 'none'}")
        for ln in record["tacacs_B"]:
            log(f"     {ln[:240]}")
    except Exception as err:  # noqa: BLE001 - reported, then the clean-up runs
        check("test ran to the end", False, f"{type(err).__name__}: {err}")
    finally:
        log("### clean-up")
        try:
            run([f"configure session {session} abort"])
            log(f"  aborted {session}" + ("" if committed else " (never committed)"))
        except Exception as err:  # noqa: BLE001
            log(f"  abort failed ({err}); waiting for EOS's timer instead")
            t0 = time.monotonic()
            while pending() and time.monotonic() - t0 < TIMER_S + 30:
                time.sleep(5)
        log("### after")
        waited = gnmi_answers()
        check("gNMI answers svc-executor again", waited is not None, f"after {waited} s")
        p, _ = g_col("get", "--type", "STATE", "--encoding", "json_ietf", "--path", BGP_STATE)
        check("svc-collector Get works again (authorization requests gone)", p.returncode == 0,
              "" if p.returncode == 0 else error_line(p))
        check(f"no config session left pending on {router}", not pending())
        after = (bootstrap.running_hash(router), startup_hash(router))
        record["hashes_after"] = after
        same = check(f"{router} running and startup config as before", after == before, f"{before} -> {after}")
        if not same:
            log(f"  -> restore intent with: uv run python -m orchestrator push {router}")

    measured = [k for k in ("B1", "B2", "B3", "B4", "B5") if k in record["cases"]]
    complete = len(measured) == 5 and bool(record.get("tacacs_B"))
    check("all five B cases ran and TACACS+ logged them", complete,
          f"{len(measured)} cases, {len(record.get('tacacs_B', []))} TACACS+ lines")
    passed = all(c["ok"] for c in record["checks"])
    record["result"] = "pass" if passed else "fail"
    log()
    log(f"Result: {record['result'].upper()} (checks: config unchanged, clean-up, evidence complete); "
        "A2 and B1-B5 are measurements for docs/07 M3")
    if DOWNLOADS.is_dir():
        base = DOWNLOADS / f"gnmi-authz-check-{router}"
        base.with_suffix(".txt").write_text("\n".join(lines) + "\n")
        base.with_suffix(".json").write_text(json.dumps(record, indent=2) + "\n")
        print(f"Wrote {base}.txt and .json")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
