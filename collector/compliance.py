"""The compliance check (docs/07 M7, step g, G4-G5): Golden Config compliance per router and feature.

    uv run python -m collector compliance

Read-only. It reads what Golden Config's compliance job stored (it never runs the job: the daily
"Daily compliance (docs/07 M7)" schedule and the orchestrator's post-push step do), with the
collector's own read-only Nautobot token, and judges every Active router x every feature of
compliance/arista_eos.yml green, red or grey, with its source and read time (UTC):

  green   Golden Config found the feature compliant, on a comparison that is current
  red     Golden Config found it non-compliant (missing and extra line counts in the detail; the
          lines themselves in the report: secret REFERENCES and `<removed>` only, never a value)
  grey    any of:
            the router isn't Active (no backup or compliance expected yet)
            Golden Config holds no record, or no compliance row for this feature
            the last compliance run failed (last attempt != last success), or none succeeded
            the backup compared is older than FRESH_H hours, or none succeeded
            compliance last ran before the latest backup or the latest intended config
              (it compared something no longer current)
            the intended config was generated before the newest commit touching the templates,
              config contexts, their schemas or the SoTAgg query (INTENT_PATHS): it may be stale

One check per router and feature: group "compliance <router>", check = the feature name.
A run is green only when every check is green, grey when nothing is red but something is unknown,
red when anything is red. Writes compliance-check-<time>.txt and .json to Downloads by hand; under
the timer only on a change to red or grey (collector/evidence.py), and always stores the result for
the exporter.
"""

import datetime as dt
import subprocess
import sys
from pathlib import Path

import yaml

GREEN, RED, GREY = "green", "red", "grey"
FRESH_H = 26
PLATFORM = "arista_eos"
NAUTOBOT = "http://localhost:8080"
ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "compliance" / "arista_eos.yml"
DOWNLOADS = Path("/mnt/c/Users/tonyt/Downloads")
INTENT_PATHS = ("templates", "config_contexts", "config_context_schemas", "graphql_queries")
SOURCE = "nautobot golden-config"


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def c(group: str, check: str, status: str, detail: str, source: str = SOURCE, lines=None) -> dict:
    out = {"group": group, "check": check, "status": status, "detail": detail, "source": source, "read_at": now()}
    if lines:
        out["lines"] = lines
    return out


def worst(statuses) -> str:
    s = set(statuses)
    return RED if RED in s else (GREY if GREY in s or not s else GREEN)


def parse_time(value) -> dt.datetime | None:
    if not value:
        return None
    if isinstance(value, dt.datetime):
        return value
    return dt.datetime.fromisoformat(str(value).replace("Z", "+00:00"))


def iso(t: dt.datetime | None) -> str:
    return f"{t:%Y-%m-%dT%H:%M:%SZ}" if t else "never"


def features(path: Path = RULES) -> list[str]:
    return [f["name"] for f in yaml.safe_load(path.read_text())["features"]]


class Live:
    """The real reads (Nautobot API, the lab repo's Git history). Tests pass their own object."""

    def __init__(self):
        import requests
        from executor.inventory import nautobot_token
        self.s = requests.Session()
        self.s.headers.update({"Authorization": f"Token {nautobot_token()}", "Accept": "application/json"})
        self._rule_feature = None

    def _get(self, path: str, **params) -> list[dict]:
        r = self.s.get(f"{NAUTOBOT}{path}", params={"limit": 1000, **params}, timeout=30)
        r.raise_for_status()
        return r.json()["results"]

    def routers(self) -> list[dict]:
        return [{"name": d["name"], "status": (d.get("status") or {}).get("name")}
                for d in self._get("/api/dcim/devices/", platform=PLATFORM, depth=1)]

    def golden(self, name: str) -> dict | None:
        rows = self._get("/api/plugins/golden-config/golden-config/", device=name)
        return rows[0] if rows else None

    def compliance(self, name: str) -> dict:
        """{feature name: ConfigCompliance row} for one router."""
        if self._rule_feature is None:
            self._rule_feature = {r["id"]: (r.get("feature") or {}).get("name")
                                  for r in self._get("/api/plugins/golden-config/compliance-rule/",
                                                     platform=PLATFORM, depth=1)}
        out = {}
        for row in self._get("/api/plugins/golden-config/config-compliance/", device=name):
            rule = row.get("rule")
            rule_id = rule.get("id") if isinstance(rule, dict) else rule
            feature = self._rule_feature.get(rule_id)
            if feature:
                out[feature] = row
        return out

    def intent_changed(self) -> dt.datetime | None:
        """When the newest commit touching what renders intended configs was made (the lab repo)."""
        r = subprocess.run(["git", "-C", str(ROOT), "log", "-1", "--format=%cI", "--", *INTENT_PATHS],
                           capture_output=True, text=True, timeout=30)
        if r.returncode or not r.stdout.strip():
            raise RuntimeError(f"git log: {r.stderr.strip()[:200] or 'no commit found'}")
        return parse_time(r.stdout.strip()).astimezone(dt.timezone.utc)


def _lines(text) -> list[str]:
    return [ln for ln in (text or "").splitlines() if ln.strip()]


def router_checks(src, router: dict, names: list[str], intent_changed: dt.datetime | None,
                  at: dt.datetime) -> list[dict]:
    name = router["name"]
    g = f"compliance {name}"
    if router["status"] != "Active":
        return [c(g, f, GREY, f"status {router['status']}: no compliance expected until Active", "nautobot")
                for f in names]
    try:
        rec = src.golden(name)
        rows = src.compliance(name)
    except Exception as err:  # noqa: BLE001 - unreadable is grey, never green
        return [c(g, f, GREY, f"{type(err).__name__}: {err}") for f in names]
    rec = rec or {}
    attempt = parse_time(rec.get("compliance_last_attempt_date"))
    success = parse_time(rec.get("compliance_last_success_date"))
    backup = parse_time(rec.get("backup_last_success_date"))
    intended = parse_time(rec.get("intended_last_success_date"))

    # Reasons the comparison as a whole can't be trusted: every feature of the router is grey.
    stale = None
    if not rec:
        stale = "Golden Config holds no record for the router"
    elif success is None:
        stale = "no compliance run has succeeded"
    elif attempt and attempt != success:
        stale = f"the last compliance run failed ({iso(attempt)}; last success {iso(success)})"
    elif backup is None:
        stale = "no successful backup"
    elif (at - backup).total_seconds() / 3600 > FRESH_H:
        stale = f"backup {(at - backup).total_seconds() / 3600:.1f} h old (limit {FRESH_H} h)"
    elif success < backup:
        stale = f"compliance ({iso(success)}) ran before the latest backup ({iso(backup)})"
    elif intended is None:
        stale = "no intended config generated"
    elif success < intended:
        stale = f"compliance ({iso(success)}) ran before the latest intended config ({iso(intended)})"
    elif intent_changed is None:
        stale = "when the templates last changed is unknown (lab repo history unreadable)"
    elif intended < intent_changed:
        stale = (f"intended config ({iso(intended)}) generated before the last template or context "
                 f"commit ({iso(intent_changed)}): may be stale")
    if stale:
        return [c(g, f, GREY, stale) for f in names]

    out = []
    for f in names:
        row = rows.get(f)
        if row is None:
            out.append(c(g, f, GREY, f"no compliance result for feature {f} (compliance {iso(success)})"))
            continue
        if row.get("compliance") is True:
            out.append(c(g, f, GREEN, f"compliant (backup {iso(backup)}, compared {iso(success)})"))
            continue
        missing, extra = _lines(row.get("missing")), _lines(row.get("extra"))
        detail = (f"non-compliant: {len(missing)} missing, {len(extra)} extra line(s)"
                  + ("" if missing or extra else " (same lines, different order)")
                  + f" (backup {iso(backup)}, compared {iso(success)})")
        status = RED if row.get("compliance") is False else GREY
        out.append(c(g, f, status, detail if status == RED else f"compliance value {row.get('compliance')!r}",
                     lines=[f"missing  {ln}" for ln in missing] + [f"extra    {ln}" for ln in extra]))
    return out


def run(src=None, at: dt.datetime | None = None, names: list[str] | None = None) -> dict:
    started = now()
    at = at or dt.datetime.now(dt.timezone.utc)
    names = names or features()
    try:
        src = src or Live()
        routers = src.routers()
    except Exception as err:  # noqa: BLE001
        checks = [c("compliance", "intent", GREY, f"Nautobot: {type(err).__name__}: {err}", "nautobot")]
        routers = []
    else:
        checks = [] if routers else [c("compliance", "intent", GREY, f"no routers on platform {PLATFORM}", "nautobot")]
    try:
        changed = src.intent_changed() if routers else None
    except Exception:  # noqa: BLE001 - every row grey, with the reason (router_checks)
        changed = None
    for router in sorted(routers, key=lambda r: r["name"]):
        checks += router_checks(src, router, names, changed, at)
    groups = {}
    for ch in checks:
        groups.setdefault(ch["group"], []).append(ch["status"])
    return {"started": started, "finished": now(), "status": worst(ch["status"] for ch in checks),
            "features": names, "intent_changed": iso(changed) if routers else None,
            "groups": {g: {"status": worst(s), "green": s.count(GREEN), "red": s.count(RED), "grey": s.count(GREY)}
                       for g, s in groups.items()},
            "checks": checks}


def report(result: dict) -> list[str]:
    lines = [f"Compliance check {result['started']} -> {result['finished']}: {result['status'].upper()}",
             f"features: {', '.join(result.get('features') or [])}",
             f"templates/contexts last changed: {result.get('intent_changed')}", ""]
    for g, s in result["groups"].items():
        lines.append(f"{s['status']:<5}  {g:<24} {s['green']} green, {s['red']} red, {s['grey']} grey")
    bad = [ch for ch in result["checks"] if ch["status"] != GREEN]
    if bad:
        lines += ["", "Not green:"]
        for ch in bad:
            lines.append(f"  {ch['status']:<5} {ch['group']}: {ch['check']}: {ch['detail']}  [{ch['source']}, {ch['read_at']}]")
            lines += [f"          {ln}" for ln in ch.get("lines", [])]
    n = len(result["checks"])
    lines += ["", f"{n} checks: {sum(ch['status'] == GREEN for ch in result['checks'])} green, "
                  f"{sum(ch['status'] == RED for ch in result['checks'])} red, "
                  f"{sum(ch['status'] == GREY for ch in result['checks'])} grey"]
    return lines


def main(downloads: Path = DOWNLOADS, timer: bool = False) -> int:
    """By hand: print and write to Downloads. With --timer: print, and write to Downloads only on a
    change to red or grey. Both store the result for the exporter (collector/evidence.py)."""
    from collector import evidence
    result = run()
    lines = report(result)
    print("\n".join(lines))
    evidence.finish("compliance", "compliance", result, lines, downloads, timer)
    return 0 if timer or result["status"] == GREEN else 1


if __name__ == "__main__":
    sys.exit(main())
