"""Why does a pushed router stay "unsynchronised"? (rehearsal R20261204T164944Z, 2026-12-04)

br1's NTP requests reached both chrony servers (no drops), yet "show ntp status" stayed
unsynchronised for 265 s. Two causes fit: the key (EOS runs ntpd, which treats a key as
ASCII only up to 20 characters; ours is 32, which chrony accepts), or cEOS in a container
never reporting sync. This separates them with two timed commits, each rolled back:

  A  br1's NTP lines as intended (key, trusted-key, ntp authenticate, both servers)
  B  the same two servers, no authentication

Each reads "show ntp status" and "show ntp associations" every 10 s for up to WAIT_S.
  A no,  B yes  -> the key is the cause
  A no,  B no   -> cEOS does not sync in this container (or reachability): a design question
  A yes         -> only slow: the time it took sets the verification window

Changes: only NTP lines, committed with a timer as breakglass (AAA untouched), rolled back
with NAPALM rollback() while pending, EOS's timer as backstop. Startup config saved first and
restored; running and startup hashes must match afterwards. The key is never printed.

Usage (from the repo's top folder):
    uv run python tests/ceos/ntp_check.py [router]
Writes /mnt/c/Users/tonyt/Downloads/<router>-ntp-check.txt
"""

import hashlib
import importlib.util
import json
import re
import sys
import time
from pathlib import Path

import requests
import urllib3
from napalm import get_network_driver

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("bootstrap", ROOT / "topology" / "bootstrap.py")
bootstrap = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bootstrap)

DEVICE = sys.argv[1] if len(sys.argv) > 1 else "br1-rtr-01"
OUT = Path(f"/mnt/c/Users/tonyt/Downloads/{DEVICE}-ntp-check.txt")
TIMER, WAIT_S, POLL_S = 240, 150, 10
BACKUP = "flash:chk-startup.cfg"
KEY = re.compile(r"(authentication-key \d+ \w+ \d )\S+")
lines, verdicts = [], {}


def log(text=""):
    lines.append(KEY.sub(r"\1<redacted>", str(text)))


def startup_hash():
    body = "\n".join(l for l in bootstrap.cli(DEVICE, "show startup-config").splitlines()
                     if not l.startswith("! Command:") and not l.startswith("! Startup-config last modified"))
    return hashlib.sha256(body.encode()).hexdigest()[:16]


def ntp_lines():
    """br1's NTP lines from Golden Config's postprocessed config (real key)."""
    tok = next(l.split("=", 1)[1].strip() for l in (ROOT / "nautobot" / ".env").read_text().splitlines()
               if l.startswith("NAUTOBOT_SUPERUSER_API_TOKEN="))
    s = requests.Session()
    s.headers.update({"Authorization": f"Token {tok}", "Accept": "application/json"})
    dev = s.get("http://localhost:8080/api/dcim/devices/", params={"name": DEVICE}, timeout=30).json()["results"][0]
    cfg = s.get(f"http://localhost:8080/api/plugins/golden-config/config-postprocessing/{dev['id']}/", timeout=60).json()["config"]
    return [l for l in cfg.splitlines() if l.startswith("ntp ")]


def poll(ip, user, password, label):
    t0 = time.monotonic()
    while True:
        waited = round(time.monotonic() - t0)
        try:
            st, assoc = bootstrap.eapi(ip, user, password, ["show ntp status", "show ntp associations"])
        except Exception as err:
            log(f"  {waited:>3}s read failed: {err}")
            st, assoc = {}, {}
        status = st.get("status")
        log(f"  {waited:>3}s status={status!r} associations={json.dumps(assoc)[:600]}")
        if str(status).lower().startswith("synchroni"):
            return True, waited
        if waited >= WAIT_S:
            return False, waited
        time.sleep(POLL_S)


def timed(ip, user, password, config, label):
    d = get_network_driver("eos")(ip, user, password, timeout=60, optional_args={"transport": "https"})
    d.open()
    d.load_merge_candidate(config="\n".join(config) + "\n")
    log(f"diff:\n{d.compare_config()}")
    d.commit_config(revert_in=TIMER)
    name = d.config_session
    log(f"committed {name}, timer {TIMER}s")
    try:
        return poll(ip, user, password, label)
    finally:
        if name in d._get_pending_commits():
            d.rollback()
            log("rolled back (NAPALM rollback while pending)")
        d.config_session = None
        d.close()


def main():
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)  # Staged router, DV-8
    ip = bootstrap.ceos_nodes()[DEVICE]
    user, password = bootstrap.vault_local_account()
    ntp = ntp_lines()
    plain = [l for l in ntp if l.startswith("ntp server ")]
    plain = [re.sub(r" key \d+$", "", l) for l in plain]
    log(f"### {DEVICE} ({ip})")
    for l in ntp:
        log(f"  A: {l}")
    for l in plain:
        log(f"  B: {l}")
    keylen = [len(l.split()[-1]) for l in ntp if l.startswith("ntp authentication-key")]
    log(f"  key length: {keylen} characters (ntpd reads ASCII keys only up to 20)")
    run0, start0 = bootstrap.running_hash(DEVICE), startup_hash()
    rb0 = "rollback-0" in bootstrap.cli(DEVICE, "dir flash:")
    log(bootstrap.cli(DEVICE, f"copy startup-config {BACKUP}"))
    try:
        log("### A. authenticated, as intended")
        a, ta = timed(ip, user, password, ntp, "A")
        verdicts[f"A authenticated NTP synchronised ({ta}s)"] = a
        time.sleep(5)
        log("### B. same servers, no authentication")
        b, tb = timed(ip, user, password, plain, "B")
        verdicts[f"B unauthenticated NTP synchronised ({tb}s)"] = b
    except Exception as err:
        log(f"STOPPED: {type(err).__name__}: {err}")
    finally:
        log("### cleanup")
        def busy():  # JSON, not text: the text header "Maximum number of pending sessions" always says pending
            try:
                s = bootstrap.eapi(ip, user, password, ["show configuration sessions detail"])[0]
            except Exception:
                return True
            return bool(s.get("commitTimerSessionName")) or any(
                "pending" in str(v.get("state", "")).lower() for v in (s.get("sessions") or {}).values())
        t = time.monotonic()
        while busy() and time.monotonic() - t < TIMER + 30:
            time.sleep(5)
        log(bootstrap.cli(DEVICE, f"copy {BACKUP} startup-config"))
        log(bootstrap.cli(DEVICE, f"delete {BACKUP}"))
        if not rb0:
            log(bootstrap.cli(DEVICE, "delete flash:rollback-0"))
        run1, start1 = bootstrap.running_hash(DEVICE), startup_hash()
        log(f"running {run0} -> {run1}; startup {start0} -> {start1}")
        verdicts["router back as it was (running and startup config)"] = run0 == run1 and start0 == start1
    OUT.write_text("\n".join(lines) + "\n")
    print(f"Wrote {OUT} ({len(lines)} lines)")
    for k, v in verdicts.items():
        print(f"  {'yes ' if v else 'NO  '} {k}")
    return 0 if verdicts.get("router back as it was (running and startup config)") else 1


if __name__ == "__main__":
    sys.exit(main())
