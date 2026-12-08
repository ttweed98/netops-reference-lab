"""The backup check (docs/06-backups-design.md section 5): is every router backed up, safely?

    uv run python -m collector backups

Read-only. Every check is green, red or grey, with its source and read time (UTC); the run is
green only when every check is green, grey when nothing is red but something is unknown or
stale, red when anything is red. Unknown or stale is never green. Writes
backups-check-<time>.txt and .json to Downloads.

For every Active router in Golden Config's scope (platform arista_eos):
  login     the router's device Secrets Group is lab-backup (the read-only svc-backup):
            without it Golden Config has no login and the backup can't run (red)
  attempt   Golden Config's last backup attempt succeeded (last success = last attempt); a
            failed attempt is red, no attempt at all grey
  fresh     the last success is at most FRESH_H hours old (the job runs daily); older is grey
  secrets   the stored backup holds no secret value: no type-7 key, no password hash; a
            "<removed>" line (a key or hash on the router that intent doesn't hold) is red too
  in git    the backup file in netops-lab-backups (origin/main, after a fetch) equals what
            Golden Config stored; missing or different is red, a failed fetch grey
A router that isn't Active (Planned, Staged) isn't expected to have a backup yet: grey.

The secret check reports a count, never the value.
"""

import datetime as dt
import re
import subprocess
import sys
from pathlib import Path

GREEN, RED, GREY = "green", "red", "grey"
FRESH_H = 26
GROUP = "lab-backup"
PLATFORM = "arista_eos"
NAUTOBOT = "http://localhost:8080"
ROOT = Path(__file__).resolve().parent.parent
BACKUPS_CLONE = Path.home() / "projects" / "netops-lab-backups"
DOWNLOADS = Path("/mnt/c/Users/tonyt/Downloads")
# A secret EOS would show: a type-7 key, or an MD5/SHA-256/SHA-512 crypt hash.
SECRET_VALUE = re.compile(r"(?m)(\s7\s+[0-9A-Fa-f]{8,}\s*$|\$[156]\$\S+)")


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def c(group: str, check: str, status: str, detail: str, source: str) -> dict:
    return {"group": group, "check": check, "status": status, "detail": detail, "source": source, "read_at": now()}


def worst(statuses) -> str:
    s = set(statuses)
    return RED if RED in s else (GREY if GREY in s or not s else GREEN)


def slug(name: str) -> str:
    """Golden Config's path template uses Django's slugify on the location name."""
    return re.sub(r"[-\s]+", "-", re.sub(r"[^\w\s-]", "", name.lower())).strip("-_")


def parse_time(value: str | None) -> dt.datetime | None:
    if not value:
        return None
    return dt.datetime.fromisoformat(value.replace("Z", "+00:00"))


class Live:
    """The real reads (Nautobot API, Git). Tests pass their own object with the same methods."""

    def __init__(self):
        import requests
        from executor.inventory import nautobot_token
        self.s = requests.Session()
        self.s.headers.update({"Authorization": f"Token {nautobot_token()}", "Accept": "application/json"})
        self.fetched = None

    def routers(self) -> list[dict]:
        r = self.s.get(f"{NAUTOBOT}/api/dcim/devices/", timeout=30,
                       params={"platform": PLATFORM, "depth": 1, "limit": 200})
        r.raise_for_status()
        return [{"name": d["name"],
                 "status": (d.get("status") or {}).get("name"),
                 "location": (d.get("location") or {}).get("name", ""),
                 "secrets_group": (d.get("secrets_group") or {}).get("name")}
                for d in r.json()["results"]]

    def golden(self, name: str) -> dict | None:
        r = self.s.get(f"{NAUTOBOT}/api/plugins/golden-config/golden-config/", timeout=30,
                       params={"device": name})
        r.raise_for_status()
        rows = r.json()["results"]
        return rows[0] if rows else None

    def git_file(self, path: str) -> str | None:
        """The file on origin/main of netops-lab-backups (fetch updates remote refs only)."""
        if self.fetched is None:
            from collector import gitread     # the read-only deploy key (docs/07 E5b)
            f = gitread.fetch(BACKUPS_CLONE)
            if f.returncode != 0:
                raise RuntimeError(f"git fetch: {f.stderr.strip()[:200]}")
            self.fetched = True
        r = subprocess.run(["git", "-C", str(BACKUPS_CLONE), "show", f"origin/main:{path}"],
                           capture_output=True, text=True, timeout=30)
        return r.stdout if r.returncode == 0 else None


def router_checks(src, router: dict, at: dt.datetime) -> list[dict]:
    name = router["name"]
    g = f"backup {name}"
    if router["status"] != "Active":
        return [c(g, "active", GREY, f"status {router['status']}: no backup expected until Active", "nautobot")]
    out = []
    grp = router["secrets_group"]
    out.append(c(g, "login", GREEN if grp == GROUP else RED,
                 f"device Secrets Group {grp or 'none'}" + ("" if grp == GROUP else f" (want {GROUP})"), "nautobot"))
    try:
        rec = src.golden(name)
    except Exception as err:  # noqa: BLE001 - unreadable is grey, never green
        return out + [c(g, "golden config", GREY, f"{type(err).__name__}: {err}", "nautobot golden-config")]
    attempt = parse_time((rec or {}).get("backup_last_attempt_date"))
    success = parse_time((rec or {}).get("backup_last_success_date"))
    src_gc = "nautobot golden-config"
    if attempt is None:
        out.append(c(g, "attempt", GREY, "Golden Config holds no backup attempt", src_gc))
    elif success != attempt:
        out.append(c(g, "attempt", RED, f"last attempt {attempt:%Y-%m-%dT%H:%M:%SZ} failed "
                     f"(last success {success:%Y-%m-%dT%H:%M:%SZ})" if success else
                     f"last attempt {attempt:%Y-%m-%dT%H:%M:%SZ} failed (never succeeded)", src_gc))
    else:
        out.append(c(g, "attempt", GREEN, f"last attempt succeeded {attempt:%Y-%m-%dT%H:%M:%SZ}", src_gc))
    if success is None:
        out.append(c(g, "fresh", GREY, "no successful backup", src_gc))
    else:
        age_h = (at - success).total_seconds() / 3600
        out.append(c(g, "fresh", GREEN if age_h <= FRESH_H else GREY,
                     f"last success {age_h:.1f} h ago (limit {FRESH_H} h)", src_gc))
    text = (rec or {}).get("backup_config") or ""
    if not text:
        out.append(c(g, "secrets", GREY, "no stored backup to check", src_gc))
    else:
        found, removed = len(SECRET_VALUE.findall(text)), text.count("<removed>")
        status = GREEN if not found and not removed else RED
        detail = (f"{found} secret value(s) stored" if found else "no secret value stored") + \
                 (f"; {removed} line(s) <removed> (a key or hash not in intent)" if removed else "")
        out.append(c(g, "secrets", status, detail, src_gc))
    path = f"{slug(router['location'])}/{name}.cfg"
    try:
        in_git = src.git_file(path)
    except Exception as err:  # noqa: BLE001
        out.append(c(g, "in git", GREY, f"{type(err).__name__}: {err}", f"netops-lab-backups {path}"))
        return out
    if in_git is None:
        out.append(c(g, "in git", RED, "file missing on origin/main", f"netops-lab-backups {path}"))
    elif not text:
        out.append(c(g, "in git", GREY, "nothing stored in Golden Config to compare", f"netops-lab-backups {path}"))
    elif in_git.rstrip("\n") == text.rstrip("\n"):
        out.append(c(g, "in git", GREEN, "file on origin/main equals the stored backup", f"netops-lab-backups {path}"))
    else:
        out.append(c(g, "in git", RED, "file on origin/main differs from the stored backup",
                     f"netops-lab-backups {path}"))
    return out


def run(src=None, at: dt.datetime | None = None) -> dict:
    started = now()
    at = at or dt.datetime.now(dt.timezone.utc)
    try:
        src = src or Live()
        routers = src.routers()
    except Exception as err:  # noqa: BLE001
        checks = [c("backups", "intent", GREY, f"Nautobot: {type(err).__name__}: {err}", "nautobot")]
        routers = []
    else:
        checks = [] if routers else [c("backups", "intent", GREY, "no routers on platform arista_eos", "nautobot")]
    for router in sorted(routers, key=lambda r: r["name"]):
        checks += router_checks(src, router, at)
    groups = {}
    for ch in checks:
        groups.setdefault(ch["group"], []).append(ch["status"])
    return {"started": started, "finished": now(), "status": worst(ch["status"] for ch in checks),
            "groups": {g: {"status": worst(s), "green": s.count(GREEN), "red": s.count(RED), "grey": s.count(GREY)}
                       for g, s in groups.items()},
            "checks": checks}


def report(result: dict) -> list[str]:
    lines = [f"Backup check {result['started']} -> {result['finished']}: {result['status'].upper()}", ""]
    for g, s in result["groups"].items():
        lines.append(f"{s['status']:<5}  {g:<24} {s['green']} green, {s['red']} red, {s['grey']} grey")
    bad = [ch for ch in result["checks"] if ch["status"] != GREEN]
    if bad:
        lines += ["", "Not green:"]
        lines += [f"  {ch['status']:<5} {ch['group']}: {ch['check']}: {ch['detail']}  [{ch['source']}, {ch['read_at']}]"
                  for ch in bad]
    n = len(result["checks"])
    lines += ["", f"{n} checks: {sum(ch['status'] == GREEN for ch in result['checks'])} green, "
                  f"{sum(ch['status'] == RED for ch in result['checks'])} red, "
                  f"{sum(ch['status'] == GREY for ch in result['checks'])} grey"]
    return lines


def main(downloads: Path = DOWNLOADS, timer: bool = False) -> int:
    """By hand: print and write to Downloads. With --timer (systemd, docs/07 M6): print, and write
    to Downloads only when the status changes to red or grey. Both store the result for the
    exporter (collector/evidence.py)."""
    from collector import evidence
    result = run()
    lines = report(result)
    print("\n".join(lines))
    evidence.finish("backups", "backups", result, lines, downloads, timer)
    # A timer run that completes exits 0 whatever it found: the verdict is in the stored result.
    # Only a crash fails the systemd unit then. By hand, the exit code is the verdict as before.
    return 0 if timer or result["status"] == GREEN else 1

if __name__ == "__main__":
    sys.exit(main())
