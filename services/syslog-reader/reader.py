"""The syslog reader (docs/07 M10, step h, H4): counts chosen messages in the two receivers' files.

    /logs/<receiver>/<router IP>/<YYYY-MM-DD>.log    read-only (syslog-01-logs, syslog-02-logs)
    /out/counts.json                                 written every 30 s (replaced whole)

It runs in its own container with no network, the receivers' volumes mounted read-only, and one
writable folder that the collector exporter on the lab host reads and serves to Prometheus, the
same way the check tools hand over their results. It never touches the receivers' files.

Counted per receiver and router address (the folder name; the exporter maps it to the router):

    IF_MAXROUTESLIMIT          a peer hit maximum-routes and was put into Idle (docs/03 §8)
    IF_MAXROUTESEARLYWARNING   the 75 % warning before it
    LOGIN_FAILED               %AAA-4-LOGIN_FAILED (docs/05, proof 5)
    BGP_NOTIFICATION           a BGP NOTIFICATION sent or received (%BGP-n-NOTIFICATION)

For each: how many in the last 10 minutes and the last 24 hours, and when the last one was, all by
the message's own timestamp (RFC 5424). The two limit messages are also counted per BGP peer (the
address after "peer" in the message), under "peers", so an alert can match the limit to the one
session that hit it (docs/07 section 17, finding 8). So a restart of the reader neither forgets a limit hit an
hour ago nor counts old messages as new: at start it reads today's and yesterday's files whole,
then follows them. Partial last lines wait for the next cycle.
"""

import datetime as dt
import json
import os
import re
import sys
import time
from collections import deque
from pathlib import Path

LOGS = Path(os.environ.get("READER_LOGS", "/logs"))
OUT = Path(os.environ.get("READER_OUT", "/out"))
EVERY_S = 30
WINDOWS = {"10m": 600, "24h": 86400}
MESSAGES = ("IF_MAXROUTESLIMIT", "IF_MAXROUTESEARLYWARNING", "LOGIN_FAILED", "BGP_NOTIFICATION")
TAG = re.compile(r"%([A-Z0-9_]+)-\d-([A-Z0-9_]+)\b")
DATE_FILE = re.compile(r"^\d{4}-\d{2}-\d{2}\.log$")
IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
PER_PEER = ("IF_MAXROUTESLIMIT", "IF_MAXROUTESEARLYWARNING")
PEER = re.compile(r"\b[Pp]eer (\d{1,3}(?:\.\d{1,3}){3})\b")


def classify(facility: str, mnemonic: str) -> str | None:
    if mnemonic in ("IF_MAXROUTESLIMIT", "IF_MAXROUTESEARLYWARNING"):
        return mnemonic
    if facility == "AAA" and mnemonic == "LOGIN_FAILED":
        return "LOGIN_FAILED"
    if facility == "BGP" and mnemonic == "NOTIFICATION":
        return "BGP_NOTIFICATION"
    return None


def parse_line(line: str) -> tuple[float, str, str | None] | None:
    """(timestamp, message, peer) for a counted RFC 5424 line; None for any other line. The peer is the
    BGP neighbor a limit message names ("Peer 10.0.0.1 (VRF ...", "from peer 10.0.0.1 ..."), else None."""
    m = TAG.search(line)
    if not m:
        return None
    message = classify(m.group(1), m.group(2))
    if not message:
        return None
    parts = line.split(" ", 2)          # <PRI>1 TIMESTAMP ...
    try:
        ts = dt.datetime.fromisoformat(parts[1].replace("Z", "+00:00")).timestamp()
    except (IndexError, ValueError):
        return None                     # no usable time: can't be placed in a window, so not counted
    peer = None
    if message in PER_PEER:
        p = PEER.search(line[m.end():])
        peer = p.group(1) if p else None
    return ts, message, peer


class Counts:
    """Per (receiver, router address, message): the event times of the last 24 h."""

    def __init__(self):
        self.events: dict[tuple[str, str, str], deque] = {}
        self.peer_events: dict[tuple[str, str, str, str], deque] = {}
        self.sources: dict[str, set] = {}

    def see(self, receiver: str, ip: str):
        self.sources.setdefault(receiver, set()).add(ip)

    def add(self, receiver: str, ip: str, ts: float, message: str, peer: str | None = None):
        self.see(receiver, ip)
        insert(self.events.setdefault((receiver, ip, message), deque()), ts)
        if peer and message in PER_PEER:
            insert(self.peer_events.setdefault((receiver, ip, message, peer), deque()), ts)

    def snapshot(self, now: float) -> dict:
        for q in [*self.events.values(), *self.peer_events.values()]:
            while q and q[0] < now - WINDOWS["24h"]:
                q.popleft()
        out = {}
        for receiver, ips in sorted(self.sources.items()):
            out[receiver] = {}
            for ip in sorted(ips):
                row = {}
                for message in MESSAGES:
                    row[message] = window_counts(self.events.get((receiver, ip, message)) or deque(), now)
                    if message in PER_PEER:
                        row[message]["peers"] = {
                            peer: window_counts(q, now)
                            for (r, i, msg, peer), q in sorted(self.peer_events.items())
                            if (r, i, msg) == (receiver, ip, message) and q}
                out[receiver][ip] = row
        return out


def insert(q: deque, ts: float):
    if q and ts < q[-1]:                # out of order: keep the deque sorted
        items = sorted([*q, ts])
        q.clear()
        q.extend(items)
    else:
        q.append(ts)


def window_counts(q: deque, now: float) -> dict:
    out = {w: sum(1 for t in q if now - s <= t <= now + 60) for w, s in WINDOWS.items()}
    out["last"] = iso(q[-1]) if q else None
    return out


def iso(ts: float) -> str:
    return dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def wanted_files(receiver_dir: Path, now: float) -> list[tuple[str, Path]]:
    """(router address, file) for today's and yesterday's files (UTC, as the receivers name them)."""
    days = {dt.datetime.fromtimestamp(now - d, dt.timezone.utc).strftime("%Y-%m-%d") for d in (0, 86400)}
    out = []
    for src in sorted(p for p in receiver_dir.iterdir() if p.is_dir() and IPV4.match(p.name)):
        for f in sorted(src.iterdir()):
            if DATE_FILE.match(f.name) and f.name[:-4] in days:
                out.append((src.name, f))
    return out


def read_new(path: Path, offset: int) -> tuple[list[str], int]:
    """Complete lines after `offset`, and the new offset (a partial last line waits)."""
    size = path.stat().st_size
    if size < offset:                   # replaced or truncated: read it again from the start
        offset = 0
    if size == offset:
        return [], offset
    with path.open("rb") as fh:
        fh.seek(offset)
        data = fh.read(size - offset)
    end = data.rfind(b"\n")
    if end < 0:
        return [], offset
    return data[:end].decode("utf-8", "replace").splitlines(), offset + end + 1


def cycle(logs: Path, counts: Counts, offsets: dict, now: float) -> dict:
    """Read what is new in every receiver's files; return the result to write."""
    receivers = {}
    for rdir in sorted(p for p in logs.iterdir() if p.is_dir()) if logs.is_dir() else []:
        try:
            files = wanted_files(rdir, now)
            for ip, f in files:
                counts.see(rdir.name, ip)
                lines, offsets[f] = read_new(f, offsets.get(f, 0))
                for line in lines:
                    hit = parse_line(line)
                    if hit:
                        counts.add(rdir.name, ip, *hit)
            receivers[rdir.name] = {"ok": True, "error": None, "files": len(files)}
        except OSError as err:
            receivers[rdir.name] = {"ok": False, "error": f"{type(err).__name__}: {err}", "files": 0}
    for f in [f for f in offsets if not f.exists()]:
        del offsets[f]
    snap = counts.snapshot(now)
    for name, r in receivers.items():
        r["sources"] = snap.get(name, {})
    return {"version": 1, "finished": iso(now), "messages": list(MESSAGES), "receivers": receivers}


def write(out: Path, result: dict) -> Path:
    target = out / "counts.json"
    tmp = out / f".counts.json.{os.getpid()}.tmp"
    tmp.write_text(json.dumps(result, indent=2) + "\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, target)
    return target


def main() -> int:
    counts, offsets, last = Counts(), {}, None
    print(f"syslog reader: {LOGS} -> {OUT / 'counts.json'} every {EVERY_S} s; counting {', '.join(MESSAGES)}", flush=True)
    while True:
        t0 = time.time()
        try:
            result = cycle(LOGS, counts, offsets, t0)
            write(OUT, result)
            state = {r: v["ok"] for r, v in result["receivers"].items()}
            if state != last:           # one line per change, not one per cycle
                print(f"receivers: {state or 'none found'}", flush=True)
                last = state
        except Exception as err:  # noqa: BLE001 - never die; the next cycle tries again
            print(f"cycle failed: {type(err).__name__}: {str(err)[:200]}", flush=True)
        time.sleep(max(1.0, EVERY_S - (time.time() - t0)))


if __name__ == "__main__":
    sys.exit(main())
