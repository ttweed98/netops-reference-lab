"""Prove which account the executor must use after the first push commits (design doc §4.8, §4.11).

The first push commits the AAA block, after which logins go to TACACS+ first and
EOS tries the local account only when no TACACS+ server answers. breakglass is
not a TACACS+ account, and eAPI authenticates every request. If that holds on
cEOS, the confirm after the timed commit must come from svc-executor, not from
breakglass. This script commits ONLY the AAA lines of br1's intended config, with
a timer, and checks on the live router:

  A  breakglass over eAPI is refused while the AAA lines are committed
     (proves the credential switch is necessary)
  B  svc-executor over eAPI runs at privilege 15 with no "enable"
  C  svc-executor through NAPALM (as the executor will) sees the pending commit by
     its recorded session name and can act on it: it rolls it back. Rollback uses
     the same commands as a confirm ("configure session <name> ...", then
     "write memory"), so this proves the confirm path without keeping the change.
  D  after the rollback, breakglass works again and svc-executor is refused again
     (the router is back on local AAA: the account follows the AAA that is live)
  E  whether "docker exec ... Cli" (our read-only check tools) still works under
     TACACS+ command authorization (recorded, not a pass/fail)

The AAA lines come from Golden Config's postprocessed config for this router
(the same text the executor will push), so the TACACS+ key is the real one. The
key is never printed: every "key <type> <value>" is shown as "key <type> <redacted>".

WHAT IT CHANGES ON THE ROUTER, AND HOW IT UNDOES IT
  - Running config: tacacs-server key and hosts, aaa group server LAB-TACACS,
    "aaa authentication login", "aaa authorization exec" and "aaa authorization
    commands" from the intended config, and "ip tacacs ... source-interface", committed
    with a 180 s timer. Rolled back by test C; if anything fails, EOS rolls it
    back by itself when the timer runs out (proven by commit_confirm_check.py T3).
    No lockout and no accounting lines are pushed.
  - Startup config: NAPALM saves it on rollback and copies it to flash:rollback-0
    before the timed commit, so the script copies startup-config to
    flash:chk-startup.cfg first and puts it back at the end.
  - Running and startup config hashes are taken before and after and must match;
    no config session may be left pending.
  - One refused breakglass login (test A) and one refused svc-executor login
    (test D) appear in the router's log. The bootstrap has no lockout.
Takes 1 to 4 minutes (4 only if the rollback fails and the timer has to run out).

Usage (from the repo's top folder):
    uv run --with hvac==1.0.2 --with napalm==5.2.0 python tests/ceos/tacacs_switch_check.py [router]
Writes the full output to /mnt/c/Users/tonyt/Downloads/<router>-tacacs-switch.txt
"""

import hashlib
import importlib.util
import re
import sys
import time
from pathlib import Path

import hvac
import requests
import urllib3
from napalm import get_network_driver

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("bootstrap", ROOT / "topology" / "bootstrap.py")
bootstrap = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bootstrap)

DEVICE = sys.argv[1] if len(sys.argv) > 1 else "br1-rtr-01"
OUT = Path(f"/mnt/c/Users/tonyt/Downloads/{DEVICE}-tacacs-switch.txt")
NAUTOBOT = "http://localhost:8080"
TIMER = 180  # seconds; the backstop if the rollback in test C fails
BACKUP = "flash:chk-startup.cfg"
CLEAN = "router back as it was (running and startup config, no pending sessions)"
# Top-level lines taken from the intended config; the group block brings its children.
WANTED = ("tacacs-server ", "aaa group server tacacs+ ", "aaa authentication login ",
          "aaa authorization exec ", "aaa authorization commands ", "ip tacacs ")
KEY = re.compile(r"(\bkey \d+ )\S+")
lines, verdicts, timings = [], {}, {}


def log(text=""):
    lines.append(KEY.sub(r"\1<redacted>", str(text)))


def section(title):
    log("=" * 70)
    log(f"### {title}")
    log("=" * 70)


def startup_hash():
    body = "\n".join(l for l in bootstrap.cli(DEVICE, "show startup-config").splitlines()
                     if not l.startswith("! Command:") and not l.startswith("! Startup-config last modified"))
    return hashlib.sha256(body.encode()).hexdigest()[:16]


def pending_sessions():
    out = bootstrap.cli(DEVICE, "show configuration sessions")
    return [p[0] for p in (l.split() for l in out.splitlines())
            if len(p) >= 2 and p[1].lower().startswith("pending")]


def svc_executor():
    """(username, password) of svc-executor, read with the executor's AppRole."""
    env = {}
    for line in (ROOT / "vault-clients.env").read_text().splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip()
    client = hvac.Client(url=env["VAULT_ADDR"], verify=str(ROOT / env["VAULT_CACERT"]))
    client.auth.approle.login(role_id=env["EXECUTOR_ROLE_ID"], secret_id=env["EXECUTOR_SECRET_ID"])
    data = client.secrets.kv.v2.read_secret_version(
        path="lab/aaa/accounts/svc-executor", mount_point="secret")["data"]["data"]
    client.logout()
    return data["username"], data["password"]


def aaa_lines():
    """The AAA lines of this router's postprocessed config (real secrets, never logged)."""
    tok = None
    for line in (ROOT / "nautobot" / ".env").read_text().splitlines():
        if line.startswith("NAUTOBOT_SUPERUSER_API_TOKEN="):
            tok = line.split("=", 1)[1].strip()
    s = requests.Session()
    s.headers.update({"Authorization": f"Token {tok}", "Accept": "application/json"})
    dev = s.get(f"{NAUTOBOT}/api/dcim/devices/", params={"name": DEVICE}, timeout=30).json()["results"][0]
    r = s.get(f"{NAUTOBOT}/api/plugins/golden-config/config-postprocessing/{dev['id']}/", timeout=60)
    r.raise_for_status()
    out, keep = [], False
    for line in r.json()["config"].splitlines():
        if not line.startswith(" "):
            keep = line.startswith(WANTED)
        if keep and line.strip() and line.strip() != "!":
            out.append(line)
    if "{{" in "\n".join(out):
        raise RuntimeError("a secret reference did not resolve")
    return out


def eapi_try(ip, user, password, cmds, fmt="json"):
    try:
        return True, bootstrap.eapi(ip, user, password, cmds, fmt)
    except Exception as err:
        return False, str(err)


def driver(ip, user, password):
    d = get_network_driver("eos")(ip, user, password, timeout=60, optional_args={"transport": "https"})
    t = time.monotonic()
    d.open()
    timings.setdefault("open connection (s)", []).append(round(time.monotonic() - t, 2))
    return d


def main():
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)  # Staged router, DV-8
    ip = bootstrap.ceos_nodes()[DEVICE]
    bg_user, bg_pass = bootstrap.vault_local_account()
    ex_user, ex_pass = svc_executor()
    deadline = None

    section(f"device {DEVICE} ({ip})")
    leftover = pending_sessions()
    if leftover:
        print(f"Stopped before any change: config sessions pending on {DEVICE}: {leftover}")
        return 1
    push = aaa_lines()
    log(f"AAA lines to commit ({len(push)}):")
    for line in push:
        log(f"  {line}")
    run_before, start_before = bootstrap.running_hash(DEVICE), startup_hash()
    rb0_existed = "rollback-0" in bootstrap.cli(DEVICE, "dir flash:")
    log(f"running-config hash BEFORE: {run_before}")
    log(f"startup-config hash BEFORE: {start_before}")
    log(bootstrap.cli(DEVICE, f"copy startup-config {BACKUP}"))
    ok, res = eapi_try(ip, bg_user, bg_pass, ["show privilege"])
    log(f"breakglass before the commit: ok={ok} {res}")

    try:
        section(f"commit the AAA lines as breakglass, timer {TIMER}s")
        d = driver(ip, bg_user, bg_pass)
        d.load_merge_candidate(config="\n".join(push) + "\n")
        log(f"diff:\n{d.compare_config()}")
        t = time.monotonic()
        d.commit_config(revert_in=TIMER)
        deadline = time.monotonic() + TIMER
        timings["commit with timer (s)"] = [round(time.monotonic() - t, 2)]
        name = d.config_session
        log(f"recorded session name: {name}")
        d.config_session = None  # never close() a driver with a pending commit (docs/02 §4.11)
        d.close()

        section("A. breakglass over eAPI after the commit")
        ok, res = eapi_try(ip, bg_user, bg_pass, ["show privilege"])
        log(f"ok={ok} {res}")
        verdicts["A breakglass refused once the AAA lines commit (switch is necessary)"] = not ok

        section("B. svc-executor over eAPI, no enable")
        ok, res = eapi_try(ip, ex_user, ex_pass, ["show privilege"])
        log(f"ok={ok} {res}")
        level = res[0].get("privilegeLevel") if ok else None
        verdicts["B svc-executor at privilege 15 with no enable"] = level == 15

        section("E. docker exec Cli under TACACS+ command authorization (recorded only)")
        log(bootstrap.cli(DEVICE, "show configuration sessions"))

        section("C. svc-executor through NAPALM: find the pending commit by name, roll it back")
        d2 = driver(ip, ex_user, ex_pass)
        d2.config_session = name
        pending = d2._get_pending_commits()
        seen = name in pending  # has_pending_commit() is true for ANY pending session
        log(f"pending commits seen: {pending}; ours ({name}) among them: {seen}")
        t = time.monotonic()
        d2.rollback()
        timings["rollback as svc-executor (s)"] = [round(time.monotonic() - t, 2)]
        d2.config_session = None
        d2.close()  # no eAPI call once config_session is cleared
        # The rollback restores local-only AAA, so svc-executor can no longer log in
        # (found 2026-12-04, first run): read the result from the router itself.
        still = name in pending_sessions()
        log(f"still pending after the rollback: {still}")
        verdicts["C svc-executor sees the pending commit and rolls it back"] = seen and not still

        section("D. breakglass after the rollback")
        ok, res = eapi_try(ip, bg_user, bg_pass, ["show privilege"])
        log(f"ok={ok} {res}")
        verdicts["D breakglass works again after the rollback"] = ok
        ok, res = eapi_try(ip, ex_user, ex_pass, ["show privilege"])
        log(f"svc-executor after the rollback: ok={ok} {res}")
        verdicts["D svc-executor refused again after the rollback (account follows live AAA)"] = not ok
    except Exception as err:
        log(f"STOPPED: {type(err).__name__}: {err}")
    finally:
        section("cleanup")
        if deadline:  # if the rollback didn't clear it, EOS's timer will; wait for that
            while pending_sessions() and time.monotonic() < deadline + 60:
                time.sleep(5)
        for leftover in pending_sessions():
            log(f"abort leftover session {leftover}: "
                + bootstrap.cli(DEVICE, f"configure session {leftover}\nabort"))
        log(bootstrap.cli(DEVICE, f"copy {BACKUP} startup-config"))
        log(bootstrap.cli(DEVICE, f"delete {BACKUP}"))
        if not rb0_existed:
            log(bootstrap.cli(DEVICE, "delete flash:rollback-0"))
        run_after, start_after = bootstrap.running_hash(DEVICE), startup_hash()
        left = pending_sessions()
        log(f"running-config hash AFTER: {run_after}")
        log(f"startup-config hash AFTER: {start_after}")
        log(f"pending sessions left: {left or 'none'}")
        verdicts[CLEAN] = run_after == run_before and start_after == start_before and not left

    section("timings (seconds)")
    for k, v in timings.items():
        log(f"{k:<40} {v}")
    OUT.write_text("\n".join(lines) + "\n")
    print(f"Wrote {OUT} ({len(lines)} lines)")
    for k, v in verdicts.items():
        print(f"  {'yes ' if v else 'NO  '} {k}")
    return 0 if verdicts.get(CLEAN) else 1


if __name__ == "__main__":
    sys.exit(main())
