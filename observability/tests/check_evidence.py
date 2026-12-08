"""The evidence (docs/07 §4, step f): every check green, red or grey, as Prometheus' recording rules make it
(observability/prometheus/rules/evidence.yml); the proofs of section 8 criteria 1 (second half) and 3.

    uv run python observability/tests/check_evidence.py
        snapshot: every row green, and each intent check has exactly the rows the committed fixtures
        give (BGP session ends, eBGP BFD ends, ports, router-to-router cables, routers, 802.1X ports),
        and one compliance row per Active router and feature of compliance/arista_eos.yml
    uv run python observability/tests/check_evidence.py --watch 330 --expect brlink:4|bfd:4|pause:4|restart:4
        sample every 15 s while a fault is made in another terminal (start this first), and judge:
          must     rows that must turn red (brlink, bfd) or grey (pause), all of them at once at the peak
          may      rows allowed to turn red as well (a fact the fault makes true elsewhere), listed
          nothing else red or grey at any sample; at the end, all green again
        Stops early once the fault was seen and two samples in a row are all green.

Reads Prometheus (http://127.0.0.1:9090) only. Writes evidence-check-<time>[-<expect>].txt and .json to Downloads.

The expected sets (docs/07 §15):
  brlink N  brN shuts Ethernet1 (the link to dc-core-01), held by bgp_fault_check.py --hold. Must red, 8:
            both ports, both BGP ends, both BFD ends, both cable rows of that link. May: none.
  bfd N     dc-core-02 drops BFD from brN (CP-ACL). Must red, 2: the two BFD ends of brN <-> dc-core-02.
            May red: the same session's two BGP ends (BFD ends the session; EOS brings BGP back up
            while BFD stays down, docs/03 §8).
  pause N   brN's container paused (unreachable). Must grey (never green at the peak): brN's
            bgp_session, bfd, port, cable, mgmt_lldp and dot1x_port rows and its gnmi and eAPI source
            rows. May red: the cores' BGP, BFD and cable rows for brN, and brN's host supplicant row
            (true from where they sit). Tool results (ddi, backups) keep their verdict until their next
            run; neither reads a router.
  restart N brN's container restarted (containerlab restart), then backed up, compliance run and read,
            then pushed (docs/07 M7, step g, G7). Must red, 2: brN's compliance `interfaces` row and
            its mgmt_lldp row (EOS rejects Management0's `no lldp` lines at boot, docs/02 4.15).
            May grey while it reboots: brN's live checks (a short restart may never go grey: br4 was
            back in ~40 s, before its sampled CPU series expired, so it read red-then-green; the pause
            proof is what shows an unreachable router grey). May red: what a reboot makes true for a
            while: brN's own BGP, BFD, port, cable and 802.1X rows, its host's
            supplicant, and the cores' BGP, BFD and cable rows for brN. May grey: brN's other
            compliance rows (between its new backup and the compliance run). No other compliance row
            of any router may turn red or grey: the drift is in `interfaces` only.
"""

import datetime as dt
import json
import sys
import time
from pathlib import Path

import requests
import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from collector import exporter  # noqa: E402

PROM = "http://127.0.0.1:9090"
DOWNLOADS = Path("/mnt/c/Users/tonyt/Downloads")
STATE = {0: "green", 1: "red", 2: "grey"}
POLL_S = 15
INTENT_CHECKS = ("bgp_session", "bfd", "port", "cable", "mgmt_lldp", "dot1x_port", "supplicant")
FEATURES = [f["name"] for f in yaml.safe_load((ROOT / "compliance" / "arista_eos.yml").read_text())["features"]]


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def query(expr: str) -> list[dict]:
    r = requests.get(f"{PROM}/api/v1/query", params={"query": expr}, timeout=10)
    r.raise_for_status()
    return r.json()["data"]["result"]


def key(m: dict) -> tuple[str, str, str]:
    return (m.get("check", ""), m.get("device", ""), m.get("item", ""))


def read_rows() -> dict:
    """{(check, device, item): (state, source)} for every evidence row."""
    return {key(s["metric"]): (STATE.get(int(float(s["value"][1])), "?"), s["metric"].get("source", ""))
            for s in query("netops_evidence")}


def expected_counts(fixtures: Path = ROOT / "tests" / "fixtures") -> dict:
    """Rows each intent check must have, from the committed fixtures (Active routers)."""
    intents = [exporter.router_intent(json.loads(p.read_text())) for p in sorted(fixtures.glob("*.json"))]
    routers = {i["device"]: i for i in intents if i["status"] == "Active"}
    cores = {d for d, i in routers.items() if i["role"] == "dc-core"}
    bgp = [(d, b["peer_device"]) for d, i in routers.items() for b in i["bgp"]]
    return {
        "bgp_session": len(bgp),
        "bfd": sum(1 for d, p in bgp if not (d in cores and p in cores)),
        "port": sum(len(i["ports"]) for i in routers.values()),
        "cable": sum(1 for i in routers.values() for c in i["cables"] if c["peer_device"] in routers),
        "mgmt_lldp": len(routers),
        "dot1x_port": sum(len(i["dot1x"]) for i in routers.values()),
        "supplicant": sum(len(i["dot1x"]) for i in routers.values()),
        "compliance": len(routers) * len(FEATURES),
    }


def expectation(spec: str) -> dict:
    name, _, site = spec.partition(":")
    n = int(site or 4)
    br = f"br{n}-rtr-01"
    if name == "brlink":
        must = {("port", br, "Ethernet1"), ("port", "dc-core-01", f"Ethernet{n}"),
                ("bgp_session", br, f"10.{n}.1.0"), ("bgp_session", "dc-core-01", f"10.{n}.1.1"),
                ("bfd", br, f"10.{n}.1.0"), ("bfd", "dc-core-01", f"10.{n}.1.1"),
                ("cable", br, "Ethernet1"), ("cable", "dc-core-01", f"Ethernet{n}")}
        return {"name": spec, "must_red": must, "may_red": set(), "must_grey": set(), "may_grey": set(),
                "grey_of": None}
    if name == "bfd":
        return {"name": spec, "must_red": {("bfd", br, f"10.{n}.1.2"), ("bfd", "dc-core-02", f"10.{n}.1.3")},
                "may_red": {("bgp_session", br, f"10.{n}.1.2"), ("bgp_session", "dc-core-02", f"10.{n}.1.3")},
                "must_grey": set(), "may_grey": set(), "grey_of": None}
    if name == "pause":
        may = {(c, core, item) for c in ("bgp_session", "bfd")
               for core, item in (("dc-core-01", f"10.{n}.1.1"), ("dc-core-02", f"10.{n}.1.3"))}
        may |= {("cable", core, f"Ethernet{n}") for core in ("dc-core-01", "dc-core-02")}
        may.add(("supplicant", br, f"br{n}-host-01"))
        return {"name": spec, "must_red": set(), "may_red": may, "must_grey": set(), "may_grey": set(),
                "grey_of": br}
    if name == "restart":
        cores = (("dc-core-01", f"10.{n}.1.1", f"10.{n}.1.0", "Ethernet1"),
                 ("dc-core-02", f"10.{n}.1.3", f"10.{n}.1.2", "Ethernet2"))
        may = {(c, core, item) for c in ("bgp_session", "bfd") for core, item, _, _ in cores}
        may |= {("cable", core, f"Ethernet{n}") for core, _, _, _ in cores}
        may |= {(c, br, own) for c in ("bgp_session", "bfd") for _, _, own, _ in cores}
        may |= {("port", br, port) for _, _, _, port in cores} | {("port", br, "Ethernet3"), ("port", br, "Management0")}
        may |= {("cable", br, port) for _, _, _, port in cores}
        may |= {("dot1x_port", br, "Ethernet3"), ("supplicant", br, f"br{n}-host-01")}
        must = {("compliance", br, "interfaces"), ("mgmt_lldp", br, "Management0")}
        may_grey = {("compliance", br, f) for f in FEATURES}
        return {"name": spec, "must_red": must, "may_red": may, "must_grey": set(), "may_grey": may_grey,
                "grey_of": br, "restart": True}
    raise SystemExit(f"--expect: brlink:N, bfd:N, pause:N or restart:N, not {spec!r}")


def pause_grey(rows: dict, br: str) -> set:
    """The rows of a paused router that must be grey: its own router checks and its gnmi/eAPI sources."""
    own = {k for k in rows if k[1] == br and k[0] in ("bgp_session", "bfd", "port", "cable", "mgmt_lldp", "dot1x_port")}
    src = {k for k in rows if k[0] == "source" and k[1] == br}
    return own | src


def snapshot(out: list) -> tuple[bool, dict]:
    rows = read_rows()
    want = expected_counts()
    ok = True
    have = {}
    for c in sorted({k[0] for k in rows} | set(want)):
        mine = {k: v for k, v in rows.items() if k[0] == c}
        have[c] = {s: sum(1 for v in mine.values() if v[0] == s) for s in STATE.values()}
        good = have[c]["green"] == len(mine) and (c not in want or len(mine) == want[c]) and mine
        ok &= bool(good)
        exp = f", expected {want[c]}" if c in want else ""
        out.append(f"  {'green' if good else 'FAIL '}  {c:<12} {len(mine)} rows{exp}: "
                   + ", ".join(f"{v} {s}" for s, v in have[c].items() if v))
    for k, (s, src) in sorted(rows.items()):
        if s != "green":
            out.append(f"         {s:<5} {k[0]} {k[1]} {k[2]} [{src}]")
    return ok, {"rows": len(rows), "by_check": have, "expected": want}


def watch(seconds: int, exp: dict, out: list) -> tuple[bool, dict]:
    """Each line is printed as it is written, so a watch never looks stuck."""
    def say(text):
        out.append(text)
        print(text, flush=True)
    t0, samples, seen, calm = time.monotonic(), [], False, 0
    allowed = exp["must_red"] | exp["may_red"]
    while time.monotonic() - t0 < seconds:
        t = round(time.monotonic() - t0)
        try:
            rows = read_rows()
        except Exception as err:   # a failed read is a gap in the record, not a result
            say(f"  +{t:>4}s  read failed: {type(err).__name__}: {err}")
            time.sleep(POLL_S)
            continue
        red = {k for k, v in rows.items() if v[0] == "red"}
        grey = {k for k, v in rows.items() if v[0] == "grey"}
        must_grey = pause_grey(rows, exp["grey_of"]) if exp["grey_of"] else set()
        if exp["grey_of"] and not exp["must_grey"] and must_grey:
            exp["must_grey"] = must_grey
        hit = (exp["must_red"] <= red) if exp["must_red"] else (bool(exp["must_grey"]) and exp["must_grey"] <= grey)
        down = bool(exp["must_grey"]) and exp["must_grey"] <= grey
        seen |= hit
        calm = calm + 1 if (seen and not red and not grey) else 0
        samples.append({"t": t, "red": sorted(red), "grey": sorted(grey), "peak": hit, "down": down})
        say(f"  +{t:>4}s  {len(rows)} rows, {len(red)} red, {len(grey)} grey" + ("  <- the expected set" if hit else ""))
        for k in sorted(red - allowed):
            say(f"           unexpected red: {' '.join(k)}")
        for k in sorted(red & allowed):
            say(f"           red: {' '.join(k)}")
        for k in sorted(grey):
            say(f"           grey: {' '.join(k)}")
        if calm >= 2:
            break
        time.sleep(POLL_S)
    union_red = {tuple(k) for s in samples for k in s["red"]}
    union_grey = {tuple(k) for s in samples for k in s["grey"]}
    checks = [
        ("the expected set was seen, all at once", seen),
        ("nothing red outside the expected set", union_red <= allowed),
        ("nothing grey outside the expected set", union_grey <= exp["must_grey"] | exp["may_grey"]),
        ("every must-red row was red", exp["must_red"] <= union_red),
        ("all green at the end (two samples in a row)", calm >= 2),
    ]
    if exp.get("restart"):
        say(f"  note  {exp['grey_of']}: its live checks all grey at some sample: "
            f"{'yes' if any(s['down'] for s in samples) else 'no (a short restart; not required)'}")
    elif exp["grey_of"]:
        peak_green = [s for s in samples if s["peak"]]
        checks.append((f"{exp['grey_of']}: none of its live checks green at the peak", bool(peak_green)))
    say("")
    for name, ok in checks:
        say(f"  {'PASS' if ok else 'FAIL'}  {name}")
    for k in sorted(union_red - allowed):
        say(f"        unexpected red: {' '.join(k)}")
    for k in sorted(exp["must_red"] - union_red):
        say(f"        never red: {' '.join(k)}")
    for k in sorted(union_grey - exp["must_grey"] - exp["may_grey"]):
        say(f"        unexpected grey: {' '.join(k)}")
    return all(ok for _, ok in checks), {"samples": samples, "must_red": sorted(exp["must_red"]),
                                         "may_red": sorted(exp["may_red"]), "must_grey": sorted(exp["must_grey"]),
                                         "may_grey": sorted(exp["may_grey"])}


def main(argv: list[str]) -> int:
    seconds, spec = 0, None
    if "--watch" in argv:
        seconds = int(argv[argv.index("--watch") + 1])
        spec = argv[argv.index("--expect") + 1] if "--expect" in argv else None
        if not spec:
            raise SystemExit("--watch needs --expect brlink:N, bfd:N, pause:N or restart:N")
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = [f"check_evidence {now()}" + (f" --watch {seconds} --expect {spec}" if spec else "")]
    if spec:
        exp = expectation(spec)
        out.append(f"must red: {sorted(exp['must_red'])}")
        out.append(f"may red:  {sorted(exp['may_red'])}" + (f"; must grey: every live check of {exp['grey_of']}" if exp["grey_of"] else ""))
        if exp["may_grey"]:
            out.append(f"may grey: {sorted(exp['may_grey'])}")
        print("\n".join(out), flush=True)
        ok, data = watch(seconds, exp, out)
    else:
        ok, data = snapshot(out)
        print("\n".join(out[1:]))
    out += ["", f"RESULT: {'PASS' if ok else 'FAIL'}"]
    print(out[-1])
    name = f"evidence-check-{stamp}" + (f"-{spec.replace(':', '')}" if spec else "")
    (DOWNLOADS / f"{name}.txt").write_text("\n".join(out) + "\n")
    (DOWNLOADS / f"{name}.json").write_text(json.dumps({"result": "PASS" if ok else "FAIL", "spec": spec, **data},
                                                       indent=2, default=list) + "\n")
    print(f"Wrote {DOWNLOADS / name}.txt and .json")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
