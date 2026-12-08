"""uv run python -m collector alert-receiver [--listen ADDR:PORT] [--out DIR]

The alert receiver (docs/07 M9, step h, H6): Alertmanager's only receiver. Each notification it
gets (one per alert and router: Alertmanager groups by alertname and device) becomes one file in
Downloads, the same way the timers report anything not green:

    alert-<UTC time>-<alertname>-<device>-FIRING.txt      the group has an alert firing
    alert-<UTC time>-<alertname>-<device>-RESOLVED.txt    every alert of the group has cleared

The file lists each alert with its labels (check, device, item, source: the evidence row it comes
from), its summary and runbook line, and when it started (and ended). An alert carries only the
labels and annotations of rules/alerts.yml: no secret can reach it.

Listens on the lab host's netops-mgmt address only (10.255.255.254:9811, the bridge gateway that
Alertmanager reaches, as Prometheus reaches the exporter on :9810). It reads nothing and holds no
credential. A request it can't use gets 400; a file it can't write gets 500, and Alertmanager
sends again. Run by systemd (ops/systemd/netops-collector-alerts.service); one journal line per
notification.
"""

import datetime as dt
import json
import os
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

LISTEN = ("10.255.255.254", 9811)
PATH = "/alert"
OUT = Path("/mnt/c/Users/tonyt/Downloads")
MAX_BODY = 1_000_000           # a notification is a few kB; anything this big is not Alertmanager's
UNSAFE = re.compile(r"[^A-Za-z0-9._-]+")


def safe(text: str, fallback: str) -> str:
    """A name part for the file: letters, digits, dot, underscore and dash only."""
    return UNSAFE.sub("-", str(text or "")).strip("-.")[:60] or fallback


def file_name(payload: dict, now: dt.datetime) -> str:
    group = payload.get("groupLabels") or {}
    state = "RESOLVED" if payload.get("status") == "resolved" else "FIRING"
    return (f"alert-{now:%Y%m%dT%H%M%SZ}-{safe(group.get('alertname'), 'alert')}-"
            f"{safe(group.get('device'), 'lab')}-{state}.txt")


def when(stamp: str | None) -> str:
    """Alertmanager's RFC 3339 time, to the second; its 'no end' time (year 1) as empty."""
    if not stamp or stamp.startswith("0001-"):
        return ""
    return stamp[:19].replace("T", " ") + " UTC"


def render(payload: dict, now: dt.datetime) -> str:
    group = payload.get("groupLabels") or {}
    alerts = payload.get("alerts") or []
    firing = [a for a in alerts if a.get("status") == "firing"]
    lines = [
        f"{group.get('alertname', 'alert')} {payload.get('status', '?').upper()}"
        f" ({len(firing)} firing, {len(alerts) - len(firing)} resolved)",
        f"device:   {group.get('device') or '-'}",
        f"received: {now:%Y-%m-%d %H:%M:%S} UTC",
        f"receiver: {payload.get('receiver', '')}  group: {payload.get('groupKey', '')}",
    ]
    if payload.get("truncatedAlerts"):
        lines.append(f"truncated: {payload['truncatedAlerts']} alerts not listed")
    for a in sorted(alerts, key=lambda a: (a.get("status") != "firing", sorted((a.get("labels") or {}).items()))):
        labels = a.get("labels") or {}
        notes = a.get("annotations") or {}
        lines += ["", f"[{a.get('status', '?')}] {notes.get('summary', labels.get('alertname', ''))}"]
        lines.append(f"  {'started:':<10} {when(a.get('startsAt'))}")
        if a.get("status") == "resolved":
            lines.append(f"  {'ended:':<10} {when(a.get('endsAt'))}")
        for k in sorted(labels):
            lines.append(f"  {k + ':':<10} {labels[k]}")   # a space even after a 10-letter name
        if notes.get("runbook"):
            lines.append(f"  {'runbook:':<10} {notes['runbook']}")
    return "\n".join(lines) + "\n"


def write(out: Path, name: str, text: str) -> Path:
    """Write atomically; never overwrite (two notifications in one second get -2, -3, ...)."""
    target, n = out / name, 2
    while target.exists():
        target = out / name.replace(".txt", f"-{n}.txt")
        n += 1
    tmp = out / f".{target.name}.{os.getpid()}.tmp"
    tmp.write_text(text)
    os.chmod(tmp, 0o644)
    os.replace(tmp, target)
    return target


def handle(body: bytes, out: Path, now: dt.datetime | None = None) -> tuple[int, str]:
    """(HTTP status, journal line) for one POST body."""
    now = now or dt.datetime.now(dt.timezone.utc)
    try:
        payload = json.loads(body)
    except ValueError:
        return 400, "not JSON"
    if not isinstance(payload, dict) or payload.get("version") != "4" or not isinstance(payload.get("alerts"), list):
        return 400, "not an Alertmanager webhook (version 4) notification"
    try:
        path = write(out, file_name(payload, now), render(payload, now))
    except OSError as err:
        return 500, f"could not write: {type(err).__name__}: {err}"
    return 200, f"{payload.get('status', '?')} {len(payload['alerts'])} alert(s) -> {path.name}"


def handler_for(out: Path):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802 - the http.server name
            size = int(self.headers.get("Content-Length") or 0)
            if self.path != PATH:
                code, line = 404, f"POST to {self.path[:80]}"
            elif size <= 0 or size > MAX_BODY:
                code, line = 400, f"body of {size} bytes"
            else:
                code, line = handle(self.rfile.read(size), out)
            print(f"{code} {line}", flush=True)
            self.send_response(code)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self):  # noqa: N802
            body = b"netops alert receiver: Alertmanager POSTs to /alert\n"
            self.send_response(200 if self.path == "/" else 404)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):   # the journal gets one line per notification, from do_POST
            pass
    return Handler


def main(argv: list[str]) -> int:
    host, port = LISTEN
    out = OUT
    if "--listen" in argv:
        host, _, p = argv[argv.index("--listen") + 1].rpartition(":")
        port = int(p)
    if "--out" in argv:
        out = Path(argv[argv.index("--out") + 1])
    if not out.is_dir():
        print(f"no folder {out}", flush=True)
        return 1
    # Before netops-mgmt exists the address is missing: OSError, exit 1, and systemd tries again.
    server = ThreadingHTTPServer((host, port), handler_for(out))
    print(f"alert receiver on http://{host}:{port}{PATH}, files to {out}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
