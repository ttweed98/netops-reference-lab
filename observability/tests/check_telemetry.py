"""Telemetry flows, and missing telemetry is grey: the proof of Phase 7 step d (docs/07 §13).

    uv run python observability/tests/check_telemetry.py            checks 1 and 2 (read-only)
    uv run python observability/tests/check_telemetry.py --grey     1, 2, then the grey proof

Reads Prometheus (http://127.0.0.1:9090) only. Every check is green, red or grey, with its
source and read time (UTC); unknown or stale is never green.

  1  gnmic   every router in observability/gnmic/targets.yaml has a gNMI session up in gnmic's
             own metrics (gnmic_target_up = 1), and Prometheus scrapes all of gnmic's endpoints
  2  state   per router, fresh (scraped within FRESH_S) and as intent says:
               bgp     every BGP session Nautobot expects is there; Established (6) is green;
                       another state is red if the peer is Active, grey if it is not (the
                       expected-down rule, docs/02 §4.7)
               ports   port admin and oper state are streaming (compared with intent in step f)
               sample  a sampled value (CPU) is streaming
  3  grey    (--grey only; it stops and starts a container) stop gnmic, wait past FRESH_S: every
             check of 1 and 2 must be grey and none green; start gnmic, wait until all green
             again. gnmic is started again whatever happens.

Intent (expected BGP neighbours per router, their peers' status) comes from the committed
fixtures, which CI and nautobot/setup/export_fixtures.py keep equal to Nautobot; the router list
is targets.yaml (`uv run python -m collector targets --check` compares it with Nautobot).
Writes telemetry-check-<time>.txt and .json to Downloads.
"""

import datetime as dt
import json
import subprocess
import sys
import time
from pathlib import Path

import requests
import yaml

ROOT = Path(__file__).resolve().parents[2]
PROM = "http://127.0.0.1:9090"
DOWNLOADS = Path("/mnt/c/Users/tonyt/Downloads")
FRESH_S = 60                       # four scrapes at 15 s
GNMIC_CONTAINER = "netops-observability-gnmic-1"
GNMIC_JOBS = ("gnmic", "gnmic-state", "gnmic-sample", "gnmic-lldp")
BGP_STATE = 'gnmi_.*neighbor_state_session_state'
OPER = 'gnmi_.*interface_state_oper_status'
ADMIN = 'gnmi_.*interface_state_admin_status'
CPU = 'gnmi_.*cpu_state_total_instant'
GREEN, RED, GREY = "green", "red", "grey"
ESTABLISHED = 6
BACK_WITHIN_S = 180

lines: list[str] = []


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def log(text=""):
    lines.append(str(text))
    print(text, flush=True)


def c(group, check, status, detail, source):
    return {"group": group, "check": check, "status": status, "detail": detail, "source": source, "read_at": now()}


def query(expr: str) -> list[dict]:
    r = requests.get(f"{PROM}/api/v1/query", params={"query": expr}, timeout=10)
    r.raise_for_status()
    body = r.json()
    if body.get("status") != "success":
        raise RuntimeError(f"Prometheus: {body.get('error')}")
    return body["data"]["result"]


def _key(metric: dict) -> tuple:
    return tuple(sorted((k, v) for k, v in metric.items() if k != "__name__"))


def fresh(expr: str) -> list[dict]:
    """Series of expr whose newest sample is at most FRESH_S old: {"metric", "value", "age"}.
    timestamp() gives the sample's time (it drops the metric name, so series are matched on
    their other labels)."""
    stamps = {_key(s["metric"]): float(s["value"][1]) for s in query(f"timestamp({expr})")}
    out = []
    for s in query(expr):
        t = stamps.get(_key(s["metric"]))
        if t is not None and time.time() - t <= FRESH_S:
            out.append({"metric": s["metric"], "value": float(s["value"][1]), "age": time.time() - t})
    return out


def intent():
    """{router: [(neighbour ip, peer name)]}, {device: status}, from targets.yaml and the fixtures."""
    routers = sorted(yaml.safe_load((ROOT / "observability" / "gnmic" / "targets.yaml").read_text()))
    status, bgp = {}, {}
    for p in sorted((ROOT / "tests" / "fixtures").glob("*.json")):
        f = json.loads(p.read_text())
        status[f["hostname"]] = f["status"]["name"]
        inst = f.get("bgp_routing_instances") or []
        bgp[f["hostname"]] = [(ep["peer"]["source_ip"]["host"], ep["peer"]["routing_instance"]["device"]["name"])
                              for ep in (inst[0]["endpoints"] if inst else [])]
    return routers, bgp, status


def checks(routers, bgp, status) -> list[dict]:
    out = []
    src_p = f"Prometheus {PROM}"
    try:
        up_jobs = {s["metric"]["job"]: s["value"][1] for s in query('up{job=~"gnmic.*"}')}
    except Exception as err:  # noqa: BLE001 - unreadable is grey, never green
        return [c("prometheus", "query", GREY, f"{type(err).__name__}: {err}", src_p)]
    for job in GNMIC_JOBS:
        v = up_jobs.get(job)
        out.append(c("gnmic", f"scrape {job}", GREEN if v == "1" else GREY,
                     "scraped" if v == "1" else f"not scraped (up={v})", f"up{{job={job}}} at {src_p}"))
    target_up = {s["metric"].get("name"): s for s in fresh("gnmic_target_up")}
    for r in routers:
        g = f"router {r}"
        tu = target_up.get(r)
        session = tu is not None and tu["value"] == 1
        out.append(c(g, "gnmi session", GREEN if session else GREY,
                     "gnmic_target_up 1" if session else ("gnmic_target_up 0" if tu else "no fresh gnmic_target_up"),
                     f"gnmic_target_up{{name={r}}}"))
        # BGP, per expected neighbour
        got = {}
        if session:
            got = {s["metric"].get("neighbor_neighbor_address"): (int(s["value"]), s["age"])
                   for s in fresh(f'{{__name__=~"{BGP_STATE}", source="{r}"}}')}
        for ip, peer in bgp.get(r, []):
            src = f"session-state {ip} via gNMI ({r})"
            if ip not in got:
                out.append(c(g, f"bgp {ip} ({peer})", GREY, "no fresh state", src))
                continue
            val, age = got[ip]
            if val == ESTABLISHED:
                st = GREEN
            else:
                st = RED if status.get(peer) == "Active" else GREY
            out.append(c(g, f"bgp {ip} ({peer})", st,
                         f"state {val}{' (Established)' if val == ESTABLISHED else ''}, {age:.0f} s old"
                         + ("" if status.get(peer) == "Active" else f"; peer {status.get(peer)}: expected down"), src))
        for label, expr in (("ports admin", ADMIN), ("ports oper", OPER), ("sample cpu", CPU)):
            series = fresh(f'{{__name__=~"{expr}", source="{r}"}}') if session else []
            out.append(c(g, label, GREEN if series else GREY,
                         f"{len(series)} series, newest {min(s['age'] for s in series):.0f} s old" if series else "no fresh series",
                         f"{expr} via gNMI ({r})"))
    return out


def summary(result: list[dict]) -> dict:
    return {s: sum(ch["status"] == s for ch in result) for s in (GREEN, RED, GREY)}


def report(title: str, result: list[dict]):
    n = summary(result)
    log(f"--- {title}: {len(result)} checks: {n[GREEN]} green, {n[RED]} red, {n[GREY]} grey")
    for ch in result:
        if ch["status"] != GREEN:
            log(f"  {ch['status']:<5} {ch['group']}: {ch['check']}: {ch['detail']}  [{ch['source']}, {ch['read_at']}]")


def docker(*args) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=120)


def main(argv) -> int:
    started = now()
    record = {"started": started, "fresh_s": FRESH_S, "phases": {}}
    log(f"check_telemetry {started} (fresh = newest sample at most {FRESH_S} s old)")
    routers, bgp, status = intent()
    log(f"routers (targets.yaml): {', '.join(routers)}")
    ok = True

    first = checks(routers, bgp, status)
    report("1-2 telemetry flowing", first)
    record["phases"]["flowing"] = first
    passed = all(ch["status"] == GREEN for ch in first)
    log("PASS: all green" if passed else "FAIL: not all green")
    ok &= passed

    if "--grey" in argv:
        log("")
        log(f"3 grey proof: stopping {GNMIC_CONTAINER}")
        stop = docker("stop", GNMIC_CONTAINER)
        t_stop = time.time()
        try:
            if stop.returncode != 0:
                log(f"FAIL: docker stop: {stop.stderr.strip()[:200]}")
                ok = False
            else:
                time.sleep(FRESH_S + 20)
                stopped = checks(routers, bgp, status)
                report(f"3a gnmic stopped {time.time() - t_stop:.0f} s", stopped)
                record["phases"]["stopped"] = stopped
                n = summary(stopped)
                router_checks = [ch for ch in stopped if ch["group"].startswith("router ")]
                grey_ok = n[GREEN] == 0 and n[RED] == 0 and router_checks and all(ch["status"] == GREY for ch in router_checks)
                log("PASS: nothing green, every router check grey" if grey_ok else "FAIL: something was not grey")
                ok &= bool(grey_ok)
        finally:
            start = docker("start", GNMIC_CONTAINER)
            t_start = time.time()
            log(f"started {GNMIC_CONTAINER}" if start.returncode == 0 else f"docker start FAILED: {start.stderr.strip()[:200]}")
        back = None
        deadline = time.time() + BACK_WITHIN_S
        while time.time() < deadline:
            time.sleep(10)
            again = checks(routers, bgp, status)
            if all(ch["status"] == GREEN for ch in again):
                back = time.time() - t_start
                break
        if back is None:
            again = checks(routers, bgp, status)
        report("3b gnmic started again" + (f", all green after {back:.0f} s" if back else f", not all green after {BACK_WITHIN_S} s"), again)
        record["phases"]["restarted"] = again
        record["green_again_after_s"] = back
        log("PASS: all green again" if back is not None else "FAIL: not all green again")
        ok &= back is not None

    record["finished"] = now()
    record["result"] = "PASS" if ok else "FAIL"
    log("")
    log(f"RESULT: {record['result']}")
    stamp = started.replace("-", "").replace(":", "")
    out = DOWNLOADS / f"telemetry-check-{stamp}"
    try:
        out.with_suffix(".txt").write_text("\n".join(lines) + "\n")
        out.with_suffix(".json").write_text(json.dumps(record, indent=2) + "\n")
        print(f"Wrote {out}.txt and .json")
    except OSError as err:
        print(f"could not write {out}: {err}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
