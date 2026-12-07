"""A router that can't be logged into is red in the backup check, never green (docs/06 section 7,
criterion 5; section 5).

Touches Nautobot only, never a router. One router (br4-rtr-01) loses its device Secrets Group for
the length of the proof, so Golden Config has no login for it:
  1  the backup check, everything as it is              -> green (else the proof stops here)
  2  br4's device Secrets Group removed                  -> br4 `login` red; the run red;
                                                            every other router still green
  3  Golden Config asked to back up br4 (as a push does) -> red (no login, so no new success)
  4  the backup check again                              -> br4 still red (login; the attempt
                                                            too, if Golden Config recorded it);
                                                            no br4 check green apart from those
                                                            that read history (fresh, secrets,
                                                            in git)
  5  the group put back (always, even after a failure),
     Golden Config asked again                           -> green, naming the commit that holds
                                                            br4's file (criterion 4)
  6  the backup check                                    -> green, every router
Grey (no data, Nautobot or Git unreadable) is proven by the offline tests in
tests/collector/test_backups.py; a live grey would mean stopping Nautobot.

Afterwards `uv run python nautobot/seed/seed.py` must show `0 created, 0 updated`: the group was
put back exactly as the seed sets it.

Usage (from the repo's top folder):
    uv run python services/tests/check_backups_red.py
Writes /mnt/c/Users/tonyt/Downloads/backups-red-proof.txt
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT))
from collector import backups  # noqa: E402
from orchestrator import backup  # noqa: E402

ROUTER = "br4-rtr-01"
GROUP = "lab-backup"
NAUTOBOT = "http://localhost:8080"
OUT = Path("/mnt/c/Users/tonyt/Downloads/backups-red-proof.txt")
HISTORY = {"fresh", "secrets", "in git"}   # read what earlier backups left; may stay green
lines, results = [], []


def log(msg=""):
    print(msg)
    lines.append(msg)


def check(name, ok, detail=""):
    results.append(ok)
    log(f"  {'PASS' if ok else 'FAIL'}  {name}{': ' + detail if detail else ''}")


def backup_check(label):
    r = backups.run()
    checks = r["checks"]
    log(f"### {label}: {r['status'].upper()} ({sum(c['status'] == 'green' for c in checks)} green, "
        f"{sum(c['status'] == 'red' for c in checks)} red, {sum(c['status'] == 'grey' for c in checks)} grey "
        f"of {len(checks)})")
    for c in checks:
        if c["status"] != "green":
            log(f"      {c['status']:<5} {c['group']}: {c['check']}: {c['detail']}")
    return r


def mine(r, router=ROUTER):
    return [c for c in r["checks"] if c["group"] == f"backup {router}"]


def others_green(r):
    return all(c["status"] == "green" for c in r["checks"] if c["group"] != f"backup {ROUTER}")


def status_of(r, check_name):
    return next((c["status"] for c in mine(r) if c["check"] == check_name), None)


def set_group(api, device_id, group_id):
    resp = api.patch(f"{NAUTOBOT}/api/dcim/devices/{device_id}/", json={"secrets_group": group_id}, timeout=30)
    resp.raise_for_status()
    got = api.get(f"{NAUTOBOT}/api/dcim/devices/{device_id}/", params={"depth": 1}, timeout=30).json()
    return (got.get("secrets_group") or {}).get("name")


def main() -> int:
    api = backup.session()
    dev = api.get(f"{NAUTOBOT}/api/dcim/devices/", params={"name": ROUTER}, timeout=30).json()["results"]
    grp = api.get(f"{NAUTOBOT}/api/extras/secrets-groups/", params={"name": GROUP}, timeout=30).json()["results"]
    if not dev or not grp:
        log(f"STOP: {ROUTER} or Secrets Group {GROUP} not found in Nautobot")
        return finish()
    device_id, group_id = dev[0]["id"], grp[0]["id"]

    log(f"Backup red proof (docs/06 section 7, criterion 5), router {ROUTER}")
    r = backup_check("1 everything as it is")
    check("1 the run is green before the proof", r["status"] == "green")
    if r["status"] != "green":
        log("STOP: not green to begin with; nothing was changed")
        return finish()

    try:
        now_group = set_group(api, device_id, None)
        check(f"2 {ROUTER} has no device Secrets Group", now_group is None, f"now {now_group}")
        r = backup_check(f"2 {ROUTER} without its Secrets Group")
        check(f"2 {ROUTER} login red", status_of(r, "login") == "red")
        check("2 the run red", r["status"] == "red")
        check("2 every other router still green", others_green(r))

        b = backup.request_backup(ROUTER, api=api)
        log(f"### 3 Golden Config asked to back up {ROUTER}: {b['status']}  {b['detail']}")
        check(f"3 the backup of {ROUTER} is red, never green", b["status"] == "red", b["status"])

        r = backup_check(f"4 after the failed backup of {ROUTER}")
        check(f"4 {ROUTER} login red", status_of(r, "login") == "red")
        log(f"      (attempt: {status_of(r, 'attempt')}: red if Golden Config recorded the attempt)")
        live = [c for c in mine(r) if c["check"] not in HISTORY]
        check(f"4 no {ROUTER} check outside the history checks is green",
              all(c["status"] != "green" for c in live), ", ".join(f"{c['check']} {c['status']}" for c in live))
        check("4 the run red", r["status"] == "red")
        check("4 every other router still green", others_green(r))
    except Exception as err:  # noqa: BLE001 - always put the group back
        check("2-4 ran without an error", False, f"{type(err).__name__}: {err}")
    finally:
        try:
            back = set_group(api, device_id, group_id)
        except Exception as err:  # noqa: BLE001
            back = f"ERROR {type(err).__name__}: {err}"
        check(f"5 {ROUTER} has Secrets Group {GROUP} again", back == GROUP, f"now {back}")

    b = backup.request_backup(ROUTER, api=api)
    log(f"### 5 Golden Config asked to back up {ROUTER}: {b['status']}  {b['detail']}")
    check(f"5 the backup of {ROUTER} is green", b["status"] == "green", b["status"])
    check(f"5 the result names the commit holding {b.get('path')}", bool(b.get("file_commit")),
          (b.get("file_commit") or "none")[:12])

    r = backup_check("6 everything back")
    check("6 the run is green, every router", r["status"] == "green")
    return finish()


def finish() -> int:
    ok = bool(results) and all(results)
    log("")
    log(f"Result: {'PASS' if ok else 'FAIL'} ({sum(results)} of {len(results)} checks)")
    log("Next: uv run python nautobot/seed/seed.py  (expect 0 created, 0 updated)")
    try:
        OUT.write_text("\n".join(lines) + "\n")
        print(f"Wrote {OUT}")
    except OSError as err:
        print(f"could not write {OUT}: {err}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
