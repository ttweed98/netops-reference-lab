"""The syslog reader (services/syslog-reader, docs/07 M10, step h, H4) and the exporter's side of it:
the four messages counted per receiver and router by their own time, never anything else; partial lines
wait; a restart forgets nothing from the last 24 h and counts nothing twice; the container stays
read-only with no network; the exporter maps folders to routers and never lets a bad file break a scrape."""

import datetime as dt
import importlib.util
import json
import re
from pathlib import Path

import yaml

from collector import exporter

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("reader", ROOT / "services" / "syslog-reader" / "reader.py")
reader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reader)

NOW = dt.datetime(2026, 12, 9, 2, 0, 0, tzinfo=dt.timezone.utc).timestamp()


def line(ts: str, text: str, host="dc-core-02") -> str:
    return f"<187>1 {ts} {host} Bgp - - - {text}"


# The limit messages as dc-core-02 logged them in the maxroutes proof (2026-12-09, H8 proof 1)
LIMIT = ("%BGP-5-IF_MAXROUTESLIMIT: Peer 10.0.0.1 (VRF default AS 65000) has exceeded its configured maximum "
         "total number of routes (4); Put into idle state forever")
WARN = ("%BGP-5-IF_MAXROUTESEARLYWARNING: Number of paths received from peer 10.0.0.1 (VRF default AS 65000) "
        "has exceeded the configured early warning limit (3)")
FAIL = "%AAA-4-LOGIN_FAILED: login from 10.255.255.254 failed for user mallory, reason: Authentication failed"
NOTE = "%BGP-3-NOTIFICATION: sent to neighbor 10.0.0.1 (VRF default AS 65000) 6/1 (Cease/maximum number of prefixes reached)"


def test_parse_line_counts_the_four_messages_only():
    assert reader.parse_line(line("2026-12-09T01:59:00.5+00:00", LIMIT))[1] == "IF_MAXROUTESLIMIT"
    assert reader.parse_line(line("2026-12-09T01:59:00Z", WARN))[1] == "IF_MAXROUTESEARLYWARNING"
    assert reader.parse_line(line("2026-12-09T01:59:00Z", FAIL))[1] == "LOGIN_FAILED"
    assert reader.parse_line(line("2026-12-09T01:59:00Z", NOTE))[1] == "BGP_NOTIFICATION"
    ts, _, _ = reader.parse_line(line("2026-12-09T01:59:00.000-05:00", LIMIT))
    assert ts == dt.datetime(2026, 12, 9, 6, 59, tzinfo=dt.timezone.utc).timestamp()
    for other in ("%AAA-5-LOGIN: login from 10.255.255.254 for user netops", "%SYS-5-CONFIG_I: configured",
                  "%LOGIN-3-NOTIFICATION: not BGP", "nothing at all"):
        assert reader.parse_line(line("2026-12-09T01:59:00Z", other)) is None
    assert reader.parse_line(f"<187>1 not-a-time dc-core-02 Bgp - - - {LIMIT}") is None


def test_the_limit_messages_name_their_peer_and_nothing_else_does():
    assert reader.parse_line(line("2026-12-09T01:59:00Z", LIMIT))[2] == "10.0.0.1"
    assert reader.parse_line(line("2026-12-09T01:59:00Z", WARN))[2] == "10.0.0.1"
    assert reader.parse_line(line("2026-12-09T01:59:00Z", LIMIT.replace("10.0.0.1", "10.4.1.3")))[2] == "10.4.1.3"
    assert reader.parse_line(line("2026-12-09T01:59:00Z", NOTE))[2] is None       # names a neighbor, not counted per peer
    assert reader.parse_line(line("2026-12-09T01:59:00Z", FAIL))[2] is None
    # the host field is not mistaken for a peer; a limit message without an address still counts, per router only
    assert reader.parse_line(line("2026-12-09T01:59:00Z", "%BGP-5-IF_MAXROUTESLIMIT: limit reached", host="peer"))[1:] == ("IF_MAXROUTESLIMIT", None)


def test_windows_by_the_messages_own_time():
    c = reader.Counts()
    for minutes in (1, 5, 9, 30, 60 * 20, 60 * 25):
        c.add("syslog-01", "10.255.0.2", NOW - minutes * 60, "LOGIN_FAILED")
    c.add("syslog-01", "10.255.0.2", NOW - 120, "IF_MAXROUTESLIMIT", "10.0.0.1")
    c.add("syslog-01", "10.255.0.2", NOW - 60 * 60 * 3, "IF_MAXROUTESLIMIT", "10.4.1.3")
    c.add("syslog-01", "10.255.0.2", NOW - 60 * 60 * 30, "IF_MAXROUTESLIMIT", "10.1.1.3")   # older than 24 h
    snap = c.snapshot(NOW)["syslog-01"]["10.255.0.2"]
    assert snap["LOGIN_FAILED"] == {"10m": 3, "24h": 5, "last": "2026-12-09T01:59:00Z"}
    assert snap["IF_MAXROUTESLIMIT"] == {"10m": 1, "24h": 2, "last": "2026-12-09T01:58:00Z", "peers": {
        "10.0.0.1": {"10m": 1, "24h": 1, "last": "2026-12-09T01:58:00Z"},
        "10.4.1.3": {"10m": 0, "24h": 1, "last": "2026-12-08T23:00:00Z"}}}
    assert snap["IF_MAXROUTESEARLYWARNING"] == {"10m": 0, "24h": 0, "last": None, "peers": {}}
    assert "peers" not in snap["LOGIN_FAILED"]
    assert snap["BGP_NOTIFICATION"] == {"10m": 0, "24h": 0, "last": None}     # every message, zero or not
    c.add("syslog-01", "10.255.0.2", NOW - 600 + 1, "BGP_NOTIFICATION")        # out of order stays sorted
    c.add("syslog-01", "10.255.0.2", NOW - 3000, "BGP_NOTIFICATION")
    assert c.snapshot(NOW)["syslog-01"]["10.255.0.2"]["BGP_NOTIFICATION"]["last"] == "2026-12-09T01:50:01Z"


def make_logs(tmp_path, text_by_file: dict) -> Path:
    for rel, text in text_by_file.items():
        p = tmp_path / "logs" / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return tmp_path / "logs"


def test_cycle_reads_today_and_yesterday_follows_and_waits_for_whole_lines(tmp_path):
    today, yesterday = "2026-12-09", "2026-12-08"
    logs = make_logs(tmp_path, {
        f"syslog-01/10.255.0.2/{today}.log": line("2026-12-09T01:55:00Z", LIMIT) + "\n" + line("2026-12-09T01:56:00Z", FAIL) + "\n",
        f"syslog-01/10.255.0.2/{yesterday}.log": line("2026-12-08T23:00:00Z", LIMIT) + "\n",
        "syslog-01/10.255.0.2/2026-12-01.log": line("2026-12-01T00:00:00Z", LIMIT) + "\n",    # too old: not read
        f"syslog-02/10.255.0.2/{today}.log": line("2026-12-09T01:55:00Z", LIMIT) + "\n",
        f"syslog-02/not-an-address/{today}.log": line("2026-12-09T01:55:00Z", LIMIT) + "\n",
    })
    counts, offsets = reader.Counts(), {}
    r = reader.cycle(logs, counts, offsets, NOW)
    s1 = r["receivers"]["syslog-01"]
    assert s1["ok"] and s1["files"] == 2
    assert s1["sources"]["10.255.0.2"]["IF_MAXROUTESLIMIT"]["24h"] == 2
    assert s1["sources"]["10.255.0.2"]["IF_MAXROUTESLIMIT"]["peers"]["10.0.0.1"]["24h"] == 2
    assert r["receivers"]["syslog-02"]["sources"] == {"10.255.0.2": r["receivers"]["syslog-02"]["sources"]["10.255.0.2"]}
    # a second cycle over the same files counts nothing twice
    r = reader.cycle(logs, counts, offsets, NOW)
    assert r["receivers"]["syslog-01"]["sources"]["10.255.0.2"]["IF_MAXROUTESLIMIT"]["24h"] == 2
    # a line still being written waits; once whole, it counts
    f = logs / "syslog-01" / "10.255.0.2" / f"{today}.log"
    with f.open("a") as fh:
        fh.write(line("2026-12-09T01:58:00Z", FAIL)[:40])
    r = reader.cycle(logs, counts, offsets, NOW)
    assert r["receivers"]["syslog-01"]["sources"]["10.255.0.2"]["LOGIN_FAILED"]["10m"] == 1
    with f.open("a") as fh:
        fh.write(line("2026-12-09T01:58:00Z", FAIL)[40:] + "\n")
    r = reader.cycle(logs, counts, offsets, NOW)
    assert r["receivers"]["syslog-01"]["sources"]["10.255.0.2"]["LOGIN_FAILED"]["10m"] == 2


def test_a_restarted_reader_remembers_the_last_24_hours(tmp_path):
    logs = make_logs(tmp_path, {"syslog-01/10.255.0.2/2026-12-09.log": line("2026-12-09T00:10:00Z", LIMIT) + "\n"})
    first = reader.cycle(logs, reader.Counts(), {}, NOW)
    again = reader.cycle(logs, reader.Counts(), {}, NOW)            # a new process: fresh counts and offsets
    assert first["receivers"] == again["receivers"]
    assert again["receivers"]["syslog-01"]["sources"]["10.255.0.2"]["IF_MAXROUTESLIMIT"]["24h"] == 1


def test_write_replaces_the_file_whole(tmp_path):
    reader.write(tmp_path, {"version": 1})
    reader.write(tmp_path, {"version": 1, "finished": "x"})
    assert json.loads((tmp_path / "counts.json").read_text())["finished"] == "x"
    assert [p.name for p in tmp_path.iterdir()] == ["counts.json"]


def test_the_container_reads_only_and_has_no_network():
    svc = yaml.safe_load((ROOT / "services" / "compose.yaml").read_text())["services"]["syslog-reader"]
    assert svc["network_mode"] == "none" and "networks" not in svc
    assert svc["read_only"] is True and svc["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in svc["security_opt"]
    vols = svc["volumes"]
    assert "syslog-01-logs:/logs/syslog-01:ro" in vols and "syslog-02-logs:/logs/syslog-02:ro" in vols
    writable = [v for v in vols if not v.endswith(":ro")]
    assert writable == ["${HOME}/.local/state/netops-lab/syslog:/out"]
    assert exporter.SYSLOG_COUNTS == Path.home() / ".local" / "state" / "netops-lab" / "syslog" / "counts.json"
    docker = (ROOT / "services" / "syslog-reader" / "Dockerfile").read_text()
    assert "alpine:3.24.4@sha256:" in docker and 'ARG PYTHON_VERSION=3.14.10-r2' in docker
    # every COPY lands in a folder the Alpine base already has (755): a COPY --chmod into a new folder
    # makes that folder 644, which root without capabilities can't enter (session 29)
    for target in re.findall(r"^COPY\s.*\s(\S+)$", docker, re.M):
        assert target.rsplit("/", 1)[0] in ("/usr/local/bin",), target
    assert '"/usr/local/bin/netops-syslog-reader.py"' in docker.split("ENTRYPOINT", 1)[1]


def counts_file(**over):
    base = {"version": 1, "finished": "2026-12-09T02:00:00Z", "receivers": {
        "syslog-01": {"ok": True, "sources": {
            "10.255.0.2": {"IF_MAXROUTESLIMIT": {"10m": 1, "24h": 2, "last": "2026-12-09T01:58:00Z", "peers": {
                               "10.0.0.1": {"10m": 1, "24h": 1, "last": "2026-12-09T01:58:00Z"},
                               "10.4.1.3": {"10m": 0, "24h": 1, "last": "2026-12-08T23:00:00Z"},
                               "bad": "x"}},
                           "LOGIN_FAILED": {"10m": 0, "24h": 0, "last": None}},
            "10.255.9.9": {"IF_MAXROUTESLIMIT": {"10m": 0, "24h": 0, "last": None}}}},
        "syslog-02": {"ok": False, "error": "PermissionError", "sources": {}}}}
    base.update(over)
    return base


def parse(text: str) -> dict:
    out = {}
    for ln in text.splitlines():
        if ln and not ln.startswith("#"):
            k, v = ln.rsplit(" ", 1)
            out[k] = float(v)
    return out


STATE = {"intent": {"ok": True, "time": NOW, "routers": {
    "dc-core-02": {"device": "dc-core-02", "status": "Active", "role": "dc-core", "ip": "10.255.0.2", "ports": [],
                   "cables": [], "bgp": [], "dot1x": [], "snooping": False}}}}


def test_the_exporter_serves_the_counts_by_router():
    p = parse(exporter.render(STATE, {}, counts_file()))
    assert p["netops_syslog_read_ok"] == 1
    assert p["netops_syslog_read_time_seconds"] == NOW
    assert p['netops_syslog_receiver_ok{receiver="syslog-01"}'] == 1
    assert p['netops_syslog_receiver_ok{receiver="syslog-02"}'] == 0
    k = 'netops_syslog_messages{device="dc-core-02",ip="10.255.0.2",receiver="syslog-01",message="IF_MAXROUTESLIMIT",window="24h"}'
    assert p[k] == 2
    assert p['netops_syslog_last_seen_seconds{device="dc-core-02",ip="10.255.0.2",receiver="syslog-01",message="IF_MAXROUTESLIMIT"}'] == NOW - 120
    # an address intent doesn't hold keeps its counts, with no router name
    assert 'netops_syslog_messages{device="",ip="10.255.9.9",receiver="syslog-01",message="IF_MAXROUTESLIMIT",window="10m"}' in p
    assert not [k for k in p if k.startswith("netops_syslog_last_seen_seconds") and "LOGIN_FAILED" in k]
    # per peer, for the alert to match the session (finding 8); a malformed peer entry is skipped
    lab = 'device="dc-core-02",ip="10.255.0.2",receiver="syslog-01",message="IF_MAXROUTESLIMIT"'
    assert p[f'netops_syslog_peer_messages{{{lab},peer="10.0.0.1",window="24h"}}'] == 1
    assert p[f'netops_syslog_peer_messages{{{lab},peer="10.4.1.3",window="10m"}}'] == 0
    assert [k for k in p if k.startswith("netops_syslog_peer_messages")] and not [k for k in p if 'peer="bad"' in k]


def test_a_missing_or_bad_counts_file_is_read_ok_0_and_never_breaks_the_scrape(tmp_path):
    for bad in (None, {}, {"version": 2, "receivers": {}}, {"version": 1, "receivers": "x"}):
        p = parse(exporter.render(STATE, {}, bad))
        assert p["netops_syslog_read_ok"] == 0 and not [k for k in p if k.startswith("netops_syslog_messages")]
    odd = counts_file(receivers={"syslog-01": "x", "syslog-02": {"ok": True, "sources": {"10.255.0.2": "x", "1.1.1.1": {"A": 5}}}})
    p = parse(exporter.render(STATE, {}, odd))
    assert p["netops_syslog_read_ok"] == 1 and not [k for k in p if k.startswith("netops_syslog_messages")]
    assert exporter.load_syslog(tmp_path / "missing.json") is None
    (tmp_path / "bad.json").write_text("{not json")
    assert exporter.load_syslog(tmp_path / "bad.json") is None
