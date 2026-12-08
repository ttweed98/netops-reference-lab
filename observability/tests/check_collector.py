"""The collector exporter's readings reach Prometheus, fresh and as intent says; a stopped exporter or
a stale tool result is never green: the proof of Phase 7 step e (docs/07 §14).

    uv run python observability/tests/check_collector.py             checks 1-6 (read-only)
    uv run python observability/tests/check_collector.py --grey      1-6, then the exporter stopped
    uv run python observability/tests/check_collector.py --stale     1-6, then a stale DDI result

Reads Prometheus (http://127.0.0.1:9090) only, apart from what --grey and --stale start and stop.
Every check is green, red or grey with its source and read time; unknown or stale is never green.
Expected values come from the committed fixtures (kept equal to Nautobot by CI and
export_fixtures.py), so live intent served by the exporter is compared with them, not with itself.

  1 exporter   Prometheus scrapes job "collector" (up = 1)
  2 intent     read from Nautobot within 2 intent cycles; the same routers and the same expected BGP
               sessions as the fixtures, every peer Active
  3 tools      ddi and backups: a result present, no older than twice the tool's timer interval
               (DDI 15 min, backups 1 h; docs/07 M6), and green
  4 eapi       per Active router, read within 3 eAPI cycles: BFD up on every eBGP session (no BFD
               on iBGP, docs/03); where the router enforces 802.1X, the port authorized and the
               host's supplicant AUTHENTICATED; snooping counters from every relay gateway
  5 version    config_version: one run per Active router, naming the router or a rekey, read within
               2 cycles (M8)
  --grey       stop netops-collector-exporter, wait 80 s: every check grey, none green; start it,
               wait until all green again. Started again whatever happens.
  --stale      DDI's freshness limit shortened to 120 s for this proof: wait until the stored DDI
               result is older than that (grey), then run netops-collector-ddi.service once: green.
Writes collector-check-<time>.txt and .json to Downloads. --grey and --stale use sudo systemctl.
"""

import datetime as dt
import json
import re
import subprocess
import sys
import time
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from collector import exporter  # noqa: E402

PROM = "http://127.0.0.1:9090"
DOWNLOADS = Path("/mnt/c/Users/tonyt/Downloads")
GREEN, RED, GREY = "green", "red", "grey"
FRESH_UP_S = 60                                  # four scrapes at 15 s
INTENT_MAX_S = 2 * exporter.EVERY["intent"] + 60
EAPI_MAX_S = 3 * exporter.EVERY["eapi"]
RUNS_MAX_S = 2 * exporter.EVERY["runs"] + 60
TOOL_MAX_S = {"ddi": 2 * 15 * 60, "backups": 2 * 60 * 60}
UNIT = "netops-collector-exporter"
BACK_WITHIN_S = 180

lines: list[str] = []


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def log(text=""):
    lines.append(str(text))
    print(text, flush=True)


def c(group, check, status, detail, source="prometheus, job collector"):
    return {"group": group, "check": check, "status": status, "detail": detail, "source": source, "read_at": now()}


def query(expr: str) -> list[dict]:
    r = requests.get(f"{PROM}/api/v1/query", params={"query": expr}, timeout=10)
    r.raise_for_status()
    body = r.json()
    if body.get("status") != "success":
        raise RuntimeError(f"Prometheus: {body.get('error')}")
    return body["data"]["result"]


def rows(expr: str) -> list[tuple[dict, float]]:
    return [(s["metric"], float(s["value"][1])) for s in query(expr)]


def one(expr: str) -> float | None:
    r = rows(expr)
    return r[0][1] if r else None


def age(expr: str) -> float | None:
    t = one(expr)
    return None if t is None else time.time() - t


def fixtures_intent() -> tuple[dict, dict]:
    fx = [json.loads(p.read_text()) for p in sorted((ROOT / "tests" / "fixtures").glob("*.json"))]
    intent = exporter.intent_from(fx)
    asn = {f["hostname"]: ((f.get("bgp_routing_instances") or [{}])[0].get("autonomous_system") or {}).get("asn")
           for f in fx}
    return intent, asn


def checks(intent: dict, asn: dict, tool_max: dict | None = None) -> list[dict]:
    tool_max = tool_max or TOOL_MAX_S
    out = []
    # 1 the exporter
    up = one('up{job="collector"}')
    out.append(c("exporter", "scraped", GREEN if up == 1 else GREY, f"up = {up}" if up is not None else "no fresh sample"))

    # 2 intent
    a = age('netops_intent_read_time_seconds{source="nautobot"}')
    ok = one('netops_intent_read_ok{source="nautobot"}')
    fresh_intent = a is not None and a <= INTENT_MAX_S and ok == 1
    out.append(c("intent", "read from Nautobot", GREEN if fresh_intent else GREY,
                 f"read_ok {ok}, {a:.0f} s old (limit {INTENT_MAX_S} s)" if a is not None else "no fresh reading", "nautobot"))
    served = {m["device"]: m["status"] for m, _ in rows("netops_intent_router")}
    if not served:
        out.append(c("intent", "routers", GREY, "none served"))
    else:
        same = set(served) == set(intent)
        out.append(c("intent", "routers", (GREEN if same else RED) if fresh_intent else GREY,
                     f"{len(served)} served: {', '.join(sorted(served))}" + ("" if same else f"; fixtures: {', '.join(sorted(intent))}")))
    sessions = {}
    for m, _ in rows("netops_intent_bgp_session"):
        sessions.setdefault(m["device"], set()).add((m["peer"], m["peer_device"], m["peer_status"]))
    for name, r in sorted(intent.items()):
        want = {(b["peer"], b["peer_device"], "Active") for b in r["bgp"]}
        have = sessions.get(name)
        st = GREY if not have or not fresh_intent else (GREEN if have == want else RED)
        out.append(c(f"router {name}", "expected BGP sessions", st,
                     f"{len(have or ())} served, {len(want)} in the fixtures" + ("" if st != RED else f"; differ: {sorted(have ^ want)}")))

    # 3 tools
    for tool, limit in tool_max.items():
        present = one(f'netops_tool_present{{tool="{tool}"}}')
        ta = age(f'netops_tool_run_time_seconds{{tool="{tool}"}}')
        status = one(f'netops_tool_status{{tool="{tool}"}}')
        n = rows(f'count by (tool) (netops_check_status{{tool="{tool}"}})')
        bad = rows(f'count by (tool) (netops_check_status{{tool="{tool}"}} != 0)')
        if present != 1 or ta is None:
            st, d = GREY, f"no result (present {present})"
        elif ta > limit:
            st, d = GREY, f"result {ta:.0f} s old, limit {limit} s: stale"
        else:
            st = {0: GREEN, 1: RED}.get(status, GREY)
            d = f"{status_name(status)}, {ta:.0f} s old (limit {limit} s); {int(n[0][1]) if n else 0} checks, " \
                f"{int(bad[0][1]) if bad else 0} not green"
        out.append(c(f"tool {tool}", "latest result", st, d, f"collector {tool} (evidence/{tool}.json)"))

    # 4 eAPI and supplicants
    reads = {}
    for m, v in rows("netops_eapi_read_ok"):
        reads[(m["device"], m["command"])] = [v, None]
    for m, t in rows("netops_eapi_read_time_seconds"):
        reads.setdefault((m["device"], m["command"]), [None, None])[1] = time.time() - t
    bfd = {(m["device"], m["peer"]): v for m, v in rows("netops_bfd_peer_up")}
    dot1x = {(m["device"], m["interface"]): v for m, v in rows("netops_dot1x_port_authorized")}
    snoop = {m["device"] for m, _ in rows("netops_dhcp_snooping_requests_received_total")}
    supp = {m["host"]: v for m, v in rows("netops_supplicant_authenticated")}
    supp_age = {m["host"]: time.time() - t for m, t in rows("netops_supplicant_read_time_seconds")}

    def fresh_read(dev, cmd):
        ok_, a_ = reads.get((dev, cmd), [None, None])
        return ok_ == 1 and a_ is not None and a_ <= EAPI_MAX_S, f"read_ok {ok_}, " + (f"{a_:.0f} s old" if a_ is not None else "never read")

    for name, r in sorted(intent.items()):
        if r["status"] != "Active":
            continue
        g = f"router {name}"
        fr, d = fresh_read(name, "bfd")
        for b in r["bgp"]:
            if asn.get(b["peer_device"]) == asn.get(name):
                continue                       # iBGP: no BFD (docs/03)
            v = bfd.get((name, b["peer"]))
            st = GREY if not fr or v is None else (GREEN if v == 1 else RED)
            out.append(c(g, f"bfd {b['peer']} ({b['peer_device']})", st, f"up = {v}; {d}", f"eapi show bfd peers on {name}"))
        for p in r["dot1x"]:
            fr, d = fresh_read(name, "dot1x")
            v = dot1x.get((name, p["interface"]))
            st = GREY if not fr or v is None else (GREEN if v == 1 else RED)
            out.append(c(g, f"802.1X {p['interface']} authorized", st, f"value {v}; {d}", f"eapi show dot1x on {name}"))
            h, ha = supp.get(p["host"]), supp_age.get(p["host"])
            st = GREY if h is None or ha is None or ha > EAPI_MAX_S else (GREEN if h == 1 else RED)
            out.append(c(f"host {p['host']}", "supplicant AUTHENTICATED", st,
                         f"value {h}, " + (f"{ha:.0f} s old" if ha is not None else "never read"), f"wpa_cli in the {p['host']} sidecar"))
        if r["snooping"]:
            fr, d = fresh_read(name, "snooping")
            st = GREY if not fr or name not in snoop else GREEN
            out.append(c(g, "dhcp snooping counters", st, d, f"eapi show ip dhcp snooping counters on {name}"))

    # 5 config_version
    ra = age("netops_config_version_read_time_seconds")
    rok = one("netops_config_version_read_ok")
    fresh_runs = ra is not None and ra <= RUNS_MAX_S and rok == 1
    versions = {}
    for m, _ in rows("netops_config_version_info"):
        versions.setdefault(m["device"], []).append(m["run_id"])
    for name, r in sorted(intent.items()):
        if r["status"] != "Active":
            continue
        v = versions.get(name, [])
        named = len(v) == 1 and re.search(rf"-({re.escape(name)}|as\d+)-[0-9a-f]{{4}}$", v[0])
        st = GREY if not fresh_runs or not v else (GREEN if named else RED)
        out.append(c(f"router {name}", "config_version", st,
                     f"{', '.join(v) or 'none'}; run records read_ok {rok}, " + (f"{ra:.0f} s old" if ra is not None else "never read"),
                     "netops-lab-backups runs/ (origin/main)"))
    return out


def status_name(v) -> str:
    return {0: "green", 1: "red", 2: "grey"}.get(v, f"unknown ({v})")


def summary(result):
    return {s: sum(ch["status"] == s for ch in result) for s in (GREEN, RED, GREY)}


def report(title, result):
    n = summary(result)
    log(f"--- {title}: {len(result)} checks: {n[GREEN]} green, {n[RED]} red, {n[GREY]} grey")
    for ch in result:
        if ch["status"] != GREEN:
            log(f"  {ch['status']:<5} {ch['group']}: {ch['check']}: {ch['detail']}  [{ch['source']}, {ch['read_at']}]")


def systemctl(*args) -> subprocess.CompletedProcess:
    return subprocess.run(["sudo", "systemctl", *args], capture_output=True, text=True, timeout=900)


def main(argv) -> int:
    started = now()
    record = {"started": started, "phases": {}}
    log(f"check_collector {started}")
    intent, asn = fixtures_intent()
    ok = True
    if ("--grey" in argv or "--stale" in argv) and subprocess.run(["sudo", "-v"]).returncode != 0:
        log("sudo refused: --grey and --stale need it")
        return 2

    first = checks(intent, asn)
    report("1-5 exporter readings", first)
    record["phases"]["now"] = first
    passed = all(ch["status"] == GREEN for ch in first)
    log("PASS: all green" if passed else "FAIL: not all green")
    ok &= passed

    if "--grey" in argv:
        log("")
        log(f"grey proof: stopping {UNIT}")
        stop = systemctl("stop", UNIT)
        t_stop = time.time()
        try:
            if stop.returncode != 0:
                log(f"FAIL: systemctl stop: {stop.stderr.strip()[:200]}")
                ok = False
            else:
                time.sleep(FRESH_UP_S + 20)
                stopped = checks(intent, asn)
                report(f"exporter stopped {time.time() - t_stop:.0f} s", stopped)
                record["phases"]["stopped"] = stopped
                n = summary(stopped)
                grey_ok = n[GREEN] == 0 and n[RED] == 0
                log("PASS: nothing green, nothing red, every check grey" if grey_ok else "FAIL: something was not grey")
                ok &= grey_ok
        finally:
            start = systemctl("start", UNIT)
            t_start = time.time()
            log(f"started {UNIT}" if start.returncode == 0 else f"systemctl start FAILED: {start.stderr.strip()[:200]}")
        back = None
        while time.time() < t_start + BACK_WITHIN_S:
            time.sleep(10)
            again = checks(intent, asn)
            if all(ch["status"] == GREEN for ch in again):
                back = time.time() - t_start
                break
        else:
            again = checks(intent, asn)
        report("exporter started again" + (f", all green after {back:.0f} s" if back else f", not all green after {BACK_WITHIN_S} s"), again)
        record["phases"]["restarted"] = again
        record["green_again_after_s"] = back
        log("PASS: all green again" if back is not None else "FAIL: not all green again")
        ok &= back is not None

    if "--stale" in argv:
        limit = 120
        proof = {**TOOL_MAX_S, "ddi": limit}
        log("")
        log(f"stale proof: DDI's freshness limit {limit} s for this proof (normally {TOOL_MAX_S['ddi']} s)")
        a = age('netops_tool_run_time_seconds{tool="ddi"}') or 0
        if a <= limit + 10:
            wait = limit + 20 - a
            log(f"the DDI result is {a:.0f} s old: waiting {wait:.0f} s")
            time.sleep(wait)
        stale = checks(intent, asn, proof)
        report("DDI result past the limit", stale)
        record["phases"]["stale"] = stale
        ddi = [ch for ch in stale if ch["group"] == "tool ddi"]
        others = [ch for ch in stale if ch["group"] != "tool ddi"]
        stale_ok = ddi and ddi[0]["status"] == GREY and all(ch["status"] == GREEN for ch in others)
        log("PASS: the DDI result is grey, everything else green" if stale_ok else "FAIL: not as expected")
        ok &= bool(stale_ok)
        log("running netops-collector-ddi.service once (about 30 s)")
        run = systemctl("start", "netops-collector-ddi.service")
        log("done" if run.returncode == 0 else f"systemctl start FAILED: {run.stderr.strip()[:200]}")
        time.sleep(20)                      # the next scrape reads the new file
        fresh_again = checks(intent, asn, proof)
        report("after a new DDI run", fresh_again)
        record["phases"]["fresh_again"] = fresh_again
        again_ok = all(ch["status"] == GREEN for ch in fresh_again)
        log("PASS: all green again" if again_ok else "FAIL: not all green again")
        ok &= again_ok

    record["finished"] = now()
    record["result"] = "PASS" if ok else "FAIL"
    log("")
    log(f"RESULT: {record['result']}")
    stamp = started.replace("-", "").replace(":", "")
    out = DOWNLOADS / f"collector-check-{stamp}"
    try:
        out.with_suffix(".txt").write_text("\n".join(lines) + "\n")
        out.with_suffix(".json").write_text(json.dumps(record, indent=2) + "\n")
        print(f"Wrote {out}.txt and .json")
    except OSError as err:
        print(f"could not write {out}: {err}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
