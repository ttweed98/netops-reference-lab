"""Does renewing a host's 802.1X certificate interrupt its traffic? (docs/02 §5.16, h7, E6)

The scheduled renewal (SA-001, hosts_8021x) replaces a working host's certificate, keeping its
key, and has wpa_supplicant read it and authenticate with it at once (`wpa_cli reconfigure`,
`wpa_cli reauthenticate`) while the router enforces 802.1X on the port. Whether the port
closes while that happens is unknown on cEOS 4.34.0F. This measures it on one host before the
standing approval is used:

  1  pings start in the host's container, one per VLAN (8), from the VLAN's own address to its
     gateway, at a fixed interval, for the whole run
  2  `orchestrator supplicants --early <host>` runs in this process: the same code the scheduled
     run uses, a person types the run ID; it refuses unless both RADIUS servers are healthy, the
     host AUTHENTICATED and its port Authorized; it is done only with a new serial,
     AUTHENTICATED, the port Authorized, a RADIUS "Login OK" since the install and the data
     plane as before, else the previous certificate goes back (and is proved)
  3  the pings end; for each VLAN: replies, losses, and the longest run of lost replies in
     seconds, which is the gap the renewal caused (if any)

Nothing on the router changes. The host keeps its key; a new certificate is a normal 30-day
certificate from the 802.1X CA (the previous one stays beside it as host.crt.prev).

Usage (from the repo's top folder):
    uv run python tests/ceos/dot1x_renew_check.py [host, default br3-host-01]
Writes /mnt/c/Users/tonyt/Downloads/dot1x-renew-<host>.txt and .json
"""

import json
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT))
from executor import hosts as host_intent  # noqa: E402
from orchestrator import runrecord  # noqa: E402
from orchestrator.supplicants import run_supplicants  # noqa: E402

DOWNLOADS = Path("/mnt/c/Users/tonyt/Downloads")
SECONDS = 150            # pings run this long: the run (approval included) must end inside it
SEQ = re.compile(r"seq=(\d+)")


class Store:
    ready = staticmethod(runrecord.ready)
    save = staticmethod(runrecord.save)


def sh(*cmd, timeout=30):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def interval(container: str, v) -> float:
    """0.2 s if this BusyBox ping takes a fraction, else 1 s (the gap's resolution)."""
    r = sh("docker", "exec", container, "ping", "-c", "2", "-i", "0.2", "-W", "1", "-I", v.ip, v.gateway)
    return 0.2 if r.returncode == 0 else 1.0


def gaps(text: str, sent: int) -> dict:
    got = sorted({int(m) for m in SEQ.findall(text)})
    lost = sorted(set(range(sent)) - set(got))
    longest, run_, prev = 0, 0, None
    for s in lost:
        run_ = run_ + 1 if prev is not None and s == prev + 1 else 1
        longest, prev = max(longest, run_), s
    first_lost = lost[0] if lost else None
    return {"sent": sent, "received": len(got), "lost": len(lost), "longest_lost_run": longest,
            "first_lost_seq": first_lost}


def main(argv):
    host = argv[0] if argv else "br3-host-01"
    h = host_intent.hosts([host])[0]
    if not host_intent.is_dhcp(h):
        print(f"{host} is not a branch host")
        return 2
    lines, out = [], DOWNLOADS / f"dot1x-renew-{host}"

    def log(msg=""):
        print(msg)
        lines.append(msg)

    step = interval(h.container, h.vlans[0])
    count = int(SECONDS / step)
    log(f"### pings: {len(h.vlans)} VLANs, every {step} s for {SECONDS} s ({count} each), from {host}")
    t0 = time.time()
    for v in h.vlans:
        sh("docker", "exec", h.container, "sh", "-c", f"rm -f /tmp/renew-ping-{v.vid}.txt")
        sh("docker", "exec", "-d", h.container, "sh", "-c",
           f"ping -c {count} -i {step} -W 1 -I {v.ip} {v.gateway} > /tmp/renew-ping-{v.vid}.txt 2>&1")
    time.sleep(5)
    log("### renewal (type the run ID when asked; the pings keep running)")
    started = time.time() - t0
    rec = run_supplicants([host], Store, early=True)
    ended = time.time() - t0
    log(f"    outcome {rec.data['outcome']}: {rec.data.get('reason', '')}")
    log(f"    run between {started:.1f} s and {ended:.1f} s of the ping window")
    for st in rec.data.get("steps", []):
        if st.get("evidence"):
            for c in st["evidence"].get("checks", []):
                log(f"      {c['status']:<5} {c['check']}: {c.get('detail', '')}")
    left = SECONDS + 3 - (time.time() - t0)
    if left > 0:
        log(f"### waiting {left:.0f} s for the pings to end")
        time.sleep(left)

    log("### traffic per VLAN")
    result = {"host": host, "interval_s": step, "seconds": SECONDS, "run_window_s": [round(started, 1), round(ended, 1)],
              "outcome": rec.data["outcome"], "run_id": rec.run_id, "vlans": {}}
    worst = 0.0
    for v in h.vlans:
        text = sh("docker", "exec", h.container, "cat", f"/tmp/renew-ping-{v.vid}.txt").stdout
        g = gaps(text, count)
        g["longest_gap_s"] = round(g["longest_lost_run"] * step, 1)
        g["first_lost_at_s"] = None if g["first_lost_seq"] is None else round(g["first_lost_seq"] * step, 1)
        worst = max(worst, g["longest_gap_s"])
        result["vlans"][v.vid] = g
        log(f"    VLAN {v.vid:<3} {g['received']}/{g['sent']} replies, {g['lost']} lost, "
            f"longest gap {g['longest_gap_s']} s" + (f" (first loss at {g['first_lost_at_s']} s)" if g["lost"] else ""))
        sh("docker", "exec", h.container, "rm", "-f", f"/tmp/renew-ping-{v.vid}.txt")
    result["worst_gap_s"] = worst
    log(f"\nRenewal of {host}: {rec.data['outcome']}; longest traffic gap on any VLAN {worst} s "
        f"(resolution {step} s).")
    out.with_suffix(".txt").write_text("\n".join(lines) + "\n")
    out.with_suffix(".json").write_text(json.dumps(result, indent=2) + "\n")
    print(f"Wrote {out}.txt and .json")
    return 0 if rec.data["outcome"] == "applied" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
