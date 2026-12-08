"""The alerts (docs/07 M9, §5, step h, H7-H8): what fires, and the files it leaves in Downloads.

    uv run python observability/tests/check_alerts.py
        snapshot: no alert firing (pending ones are listed, not judged)
    uv run python observability/tests/check_alerts.py --watch 1500 --expect BgpUpBfdDown@br4-rtr-01,BgpUpBfdDown@dc-core-02 [--may NAME@DEVICE,...]
        sample every 15 s while a fault is made in another terminal (start this first), and judge:
          expect  every one of these fires (state firing in Prometheus) and leaves its FIRING file
          may     alerts allowed to fire as well (a fact the fault makes true elsewhere), listed
          nothing else fires at any sample (pending that never fires is allowed, and listed)
          at the end, every alert that fired has resolved and left its RESOLVED file
        An entry is NAME@DEVICE, or NAME alone for any device. Stops early once every expected alert
        has fired, everything has resolved and every file is there.

Reads Prometheus (http://127.0.0.1:9090, /api/v1/alerts) and the alert-*.txt files the receiver
(python -m collector alert-receiver) writes to Downloads. A resolved notice reaches the receiver up to
one group interval (5 min) after the alert clears, so allow for it in --watch. Writes
alert-check-<time>.txt and .json to Downloads.
"""

import datetime as dt
import json
import re
import sys
import time
from pathlib import Path

import requests

PROM = "http://127.0.0.1:9090"
DOWNLOADS = Path("/mnt/c/Users/tonyt/Downloads")
POLL_S = 15
FILE = re.compile(r"^alert-(\d{8}T\d{6}Z)-([A-Za-z0-9]+)-(.+)-(FIRING|RESOLVED)(?:-\d+)?\.txt$")


def stamp(t: dt.datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_file(name: str) -> tuple[str, str, str, str] | None:
    """(time, alertname, device, FIRING|RESOLVED) from a receiver file name; None for any other file."""
    m = FILE.match(name)
    return (m.group(1), m.group(2), m.group(3), m.group(4)) if m else None


def parse_spec(text: str) -> list[tuple[str, str | None]]:
    out = []
    for part in [p.strip() for p in (text or "").split(",") if p.strip()]:
        name, _, device = part.partition("@")
        out.append((name, device or None))
    return out


def matches(spec: tuple[str, str | None], name: str, device: str) -> bool:
    return spec[0] == name and (spec[1] is None or spec[1] == device)


def read_alerts() -> dict:
    """{(alertname, device): state} for every active alert (pending or firing). One alert name can
    have several alerts for a device (one per evidence row); the group is firing if any one is."""
    r = requests.get(f"{PROM}/api/v1/alerts", timeout=10)
    r.raise_for_status()
    out = {}
    for a in r.json()["data"]["alerts"]:
        k = (a["labels"].get("alertname", ""), a["labels"].get("device", "") or "lab")
        if out.get(k) != "firing":
            out[k] = a["state"]
    return out


def read_files(since: str, folder: Path = DOWNLOADS) -> list[tuple[str, str, str, str]]:
    """Receiver files written at or after `since` (compact UTC, e.g. 20261208T231807Z)."""
    found = [parse_file(p.name) for p in folder.glob("alert-*.txt")]
    return sorted(f for f in found if f and f[0] >= since)


def judge(expect: list, may: list, samples: list[dict], files: list[tuple], resolve: bool = True) -> dict:
    """samples: [{(alertname, device): state}] in time order. Returns the verdict and its reasons."""
    fired = sorted({k for s in samples for k, st in s.items() if st == "firing"})
    pending_only = sorted({k for s in samples for k in s} - set(fired))
    last = samples[-1] if samples else {}
    firing_files = {(f[1], f[2]) for f in files if f[3] == "FIRING"}
    resolved_files = {(f[1], f[2]) for f in files if f[3] == "RESOLVED"}
    problems = []
    for spec in expect:
        hit = [k for k in fired if matches(spec, *k)]
        if not hit:
            problems.append(f"expected {spec[0]}@{spec[1] or 'any'} never fired")
        for k in hit:
            if k not in firing_files:
                problems.append(f"{k[0]}@{k[1]} fired but left no FIRING file")
    extra = [k for k in fired if not any(matches(s, *k) for s in expect + may)]
    for k in extra:
        problems.append(f"{k[0]}@{k[1]} fired and was not expected")
    if resolve:
        for k in fired:
            if k in last:
                problems.append(f"{k[0]}@{k[1]} still {last[k]} at the end")
            elif k not in resolved_files:
                problems.append(f"{k[0]}@{k[1]} resolved but left no RESOLVED file (yet)")
    return {"pass": not problems, "problems": problems, "fired": [f"{a}@{d}" for a, d in fired],
            "pending_only": [f"{a}@{d}" for a, d in pending_only]}


def done(expect: list, samples: list[dict], files: list[tuple]) -> bool:
    """Stop early: something was expected, it all fired, nothing is active now, and every file is
    there. (An unexpected alert doesn't keep the watch going; it fails the judgement at the end.)"""
    if not expect or not samples or samples[-1]:
        return False
    return not [p for p in judge(expect, [], samples, files)["problems"] if "was not expected" not in p]


def main(argv: list[str]) -> int:
    t0 = dt.datetime.now(dt.timezone.utc)
    since = t0.strftime("%Y%m%dT%H%M%SZ")
    out: list[str] = [f"check_alerts {stamp(t0)}"]

    def say(text: str):
        print(text, flush=True)
        out.append(text)

    watch = int(argv[argv.index("--watch") + 1]) if "--watch" in argv else 0
    expect = parse_spec(argv[argv.index("--expect") + 1]) if "--expect" in argv else []
    may = parse_spec(argv[argv.index("--may") + 1]) if "--may" in argv else []
    samples: list[dict] = []
    if not watch:
        now = read_alerts()
        samples.append(now)
        for (a, d), st in sorted(now.items()):
            say(f"  {st:<8} {a}@{d}")
        verdict = {"pass": not [1 for st in now.values() if st == "firing"], "problems":
                   [f"{a}@{d} firing" for (a, d), st in sorted(now.items()) if st == "firing"]}
    else:
        say(f"watching {watch} s; expect {argv[argv.index('--expect') + 1] if expect else 'nothing'};"
            f" may {argv[argv.index('--may') + 1] if may else 'nothing'}")
        end = time.monotonic() + watch
        seen: dict = {}
        while time.monotonic() < end:
            try:
                now = read_alerts()
            except requests.RequestException as err:
                say(f"  {stamp(dt.datetime.now(dt.timezone.utc))} Prometheus not answering: {type(err).__name__}")
                time.sleep(POLL_S)
                continue
            samples.append(now)
            if now != seen:
                say(f"  {stamp(dt.datetime.now(dt.timezone.utc))} "
                    + (", ".join(f"{a}@{d} {st}" for (a, d), st in sorted(now.items())) or "no alert active"))
                seen = now
            if done(expect, samples, read_files(since)):
                say("  every expected alert fired and resolved, with its files: stopping early")
                break
            time.sleep(POLL_S)
        verdict = judge(expect, may, samples, read_files(since))
        say(f"  fired: {', '.join(verdict['fired']) or 'none'}")
        if verdict["pending_only"]:
            say(f"  pending, never fired: {', '.join(verdict['pending_only'])}")
    files = read_files(since)
    for f in files:
        say(f"  file {f[0]} {f[1]}@{f[2]} {f[3]}")
    for p in verdict["problems"]:
        say(f"  PROBLEM {p}")
    say("")
    say(f"RESULT: {'PASS' if verdict['pass'] else 'FAIL'}")
    base = DOWNLOADS / f"alert-check-{since}"
    base.with_suffix(".txt").write_text("\n".join(out) + "\n")
    base.with_suffix(".json").write_text(json.dumps(
        {"started": stamp(t0), "watch": watch, "expect": [list(e) for e in expect], "may": [list(m) for m in may],
         "verdict": verdict, "files": files,
         "samples": [{f"{a}@{d}": st for (a, d), st in s.items()} for s in samples]}, indent=2) + "\n")
    print(f"Wrote {base}.txt and .json")
    return 0 if verdict["pass"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
