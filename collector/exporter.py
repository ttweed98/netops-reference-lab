"""The collector exporter (docs/07 M5, M6, M8; step e, decisions E1-E8).

    uv run python -m collector exporter [--listen 10.255.255.254:9810]

A small HTTP server on the lab host's netops-mgmt address (the bridge gateway), scraped by
Prometheus at .42 (job "collector"). It serves inputs only, never a verdict on telemetry: step f's
recording rules join them with gnmic's series into green/red/grey (E2). Read-only throughout:
Nautobot with the collector's view-only token (E5), routers as svc-collector over eAPI with the
lab certificate verified and no enable (E3, proven by tests/ceos/collector_eapi_check.py), the
802.1X sidecars with `wpa_cli status`, run records from origin/main of netops-lab-backups
(fetched with the collector's read-only deploy key, collector/gitread.py).

Three loops fill a shared state; a scrape renders it (nothing is read during a scrape except
the tools' result files, which are small):
  intent    every 300 s  SoTAgg per arista_eos router (the query Golden Config renders from,
                         minus the Secret names), keeping the last good copy if Nautobot fails
  eapi      every  30 s  BFD peers on every Active router; 802.1X port state where the router
                         enforces it; DHCP snooping counters on the relay gateways; supplicants
  runs      every 300 s  config_version: each router's newest confirmed run (push, plan push,
                         or a rekey that lists the router), docs/02 §4.10, M8, M12

Unknown is never green: a reading that fails is dropped (its series disappear) and only its
read time remains, so the rules see it as missing or old. Every value carries the time it was read.

Metrics (labels in braces; 0 green, 1 red, 2 grey where a status is a number):
  netops_exporter_start_time_seconds, netops_exporter_loop_time_seconds{loop}
  netops_intent_read_ok, netops_intent_read_time_seconds
  netops_intent_router{device,status,role} 1
  netops_intent_bgp_session{device,peer,peer_device,peer_status} 1
  netops_intent_port_enabled{device,interface} 1|0       (EthernetN and ManagementN)
  netops_intent_cable{device,interface,peer_device,peer_interface} 1
  netops_intent_dot1x_port{device,interface,host} 1       (where the router enforces 802.1X)
  netops_intent_dhcp_snooping{device} 1
  netops_tool_present{tool}, netops_tool_status{tool}, netops_tool_run_time_seconds{tool}
  netops_check_status{tool,group,check,device,source}, netops_check_read_time_seconds{...}
  netops_eapi_read_ok{device,command}, netops_eapi_read_time_seconds{device,command}
  netops_bfd_peer_up{device,peer,interface} 1|0
  netops_dot1x_port_authorized{device,interface} 1|0
  netops_dhcp_snooping_{requests,replies}_{received,forwarded,dropped}_total{device,vlan}
  netops_supplicant_read_ok{host}, netops_supplicant_read_time_seconds{host},
  netops_supplicant_authenticated{host} 1|0
  netops_config_version_info{device,run_id} 1, netops_config_version_time_seconds{device}
  netops_config_version_read_ok, netops_config_version_read_time_seconds
  netops_syslog_read_ok, netops_syslog_read_time_seconds     the syslog reader's counts.json (step h, H4)
  netops_syslog_receiver_ok{receiver} 1|0
  netops_syslog_messages{device,ip,receiver,message,window}  messages in the last 10m / 24h, by their own time
  netops_syslog_last_seen_seconds{device,ip,receiver,message}
  netops_syslog_peer_messages{device,ip,receiver,message,peer,window}   the two limit messages per BGP peer
                         device is the router whose management address the receiver's folder is named
                         after (from intent); "" for an address intent doesn't hold
"""

import copy
import datetime as dt
import json
import re
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from collector import evidence

ROOT = Path(__file__).resolve().parent.parent
LISTEN = ("10.255.255.254", 9810)
EVERY = {"intent": 300, "eapi": 30, "runs": 300}
STATUS = {"green": 0, "red": 1, "grey": 2}
PLATFORM = "arista_eos"
PORT = re.compile(r"^(Ethernet|Management)\d+$")
BACKUPS_CLONE = Path.home() / "projects" / "netops-lab-backups"
ACCOUNT_PATH = "lab/aaa/accounts/svc-collector"
ACCOUNT_TTL = 3600   # the svc-collector login is read from Vault again at most hourly
RUN_NAME = re.compile(r"^R(\d{8}T\d{6}Z)-(.+)-[0-9a-f]{4}\.json$")
# The syslog reader's counts (services/syslog-reader, docs/07 M10, step h, H4): written every 30 s by
# its container into this folder, read here as the check tools' results are (docs/07 E1).
SYSLOG_COUNTS = Path.home() / ".local" / "state" / "netops-lab" / "syslog" / "counts.json"


# --- intent (pure: the same function reads live SoTAgg results and the committed fixtures) ---

def router_intent(f: dict) -> dict:
    """One router's intent from its SoTAgg result (tests/fixtures/<router>.json has the same shape)."""
    ctx = f.get("config_context") or {}
    role = (f.get("role") or {}).get("name")
    status = (f.get("status") or {}).get("name")
    ifaces = f.get("interfaces") or []
    peer_of = {i["name"]: i.get("connected_interface") for i in ifaces}
    d = ctx.get("dot1x") or {}
    enforced = bool(d.get("enabled")) and role in (d.get("roles") or []) and status == "Active"
    dot1x = []
    if enforced:
        for name, peer in sorted(peer_of.items()):
            dev = (peer or {}).get("device") or {}
            if (dev.get("role") or {}).get("name") in (d.get("port_peer_roles") or []):
                dot1x.append({"interface": name, "host": dev["name"]})
    relay_roles = ((ctx.get("dhcp") or {}).get("relay") or {}).get("roles") or []
    inst = (f.get("bgp_routing_instances") or [None])[0] or {}
    bgp = [{"peer": ep["peer"]["source_ip"]["host"],
            "peer_device": ep["peer"]["routing_instance"]["device"]["name"]}
           for ep in inst.get("endpoints") or [] if ep.get("enabled", True)]
    return {
        "device": f["hostname"],
        "status": status,
        "role": role,
        "ip": (f.get("primary_ip4") or {}).get("host"),
        "ports": [{"interface": i["name"], "enabled": bool(i.get("enabled"))}
                  for i in ifaces if PORT.match(i["name"])],
        "cables": [{"interface": n, "peer_device": p["device"]["name"], "peer_interface": p["name"]}
                   for n, p in sorted(peer_of.items()) if p],
        "bgp": sorted(bgp, key=lambda b: b["peer"]),
        "dot1x": dot1x,
        "snooping": role in relay_roles,
    }


def intent_from(results: list[dict]) -> dict:
    """{router: intent} for every arista_eos router, whatever its status."""
    return {f["hostname"]: router_intent(f) for f in results
            if (f.get("platform") or {}).get("network_driver") == PLATFORM}


def sotagg_query() -> str:
    """Golden Config's query without the Secret names (the exporter needs none)."""
    q = (ROOT / "graphql_queries" / "sotagg.graphql").read_text()
    return re.sub(r"\n[ \t]*secret[ \t]*\{[ \t]*name[ \t]*\}", "", q)


def fetch_intent() -> dict:
    import requests
    from executor.inventory import NAUTOBOT, nautobot_token
    s = requests.Session()
    s.headers.update({"Authorization": f"Token {nautobot_token()}", "Accept": "application/json"})
    r = s.get(f"{NAUTOBOT}/api/dcim/devices/", params={"platform": PLATFORM, "limit": 200}, timeout=30)
    r.raise_for_status()
    query, results = sotagg_query(), []
    for dev in r.json()["results"]:
        body = s.post(f"{NAUTOBOT}/api/graphql/", timeout=60,
                      json={"query": query, "variables": {"device_id": dev["id"]}}).json()
        if body.get("errors"):
            raise ValueError(f"{dev['name']}: SoTAgg: {body['errors'][0].get('message')}")
        results.append(body["data"]["device"])
    if not results:
        raise ValueError(f"no {PLATFORM} routers in Nautobot")
    return intent_from(results)


# --- eAPI replies (pure) -----------------------------------------------------------------------

def parse_bfd(reply: dict) -> list[dict]:
    out = []
    for vrf in (reply.get("vrfs") or {}).values():
        for peer, data in (vrf.get("ipv4Neighbors") or {}).items():
            for iface, st in (data.get("peerStats") or {}).items():
                out.append({"peer": peer, "interface": iface, "up": st.get("status") == "up"})
    return sorted(out, key=lambda b: (b["peer"], b["interface"]))


def parse_dot1x(reply: dict, interface: str) -> bool | None:
    st = ((reply.get("interfaces") or {}).get(interface) or {}).get("portAuthorizationState")
    return None if st is None else st == "authorized"


def parse_snooping(reply: dict) -> list[dict]:
    keys = ("requestsReceived", "requestsForwarded", "requestsDropped",
            "repliesReceived", "repliesForwarded", "repliesDropped")
    return sorted(({"vlan": str(v.get("vlan", vlan)), **{k: v.get(k, 0) for k in keys}}
                   for vlan, v in (reply.get("vlanCounters") or {}).items()), key=lambda x: int(x["vlan"]))


def parse_wpa(text: str) -> dict:
    return dict(line.split("=", 1) for line in text.splitlines() if "=" in line)


# --- run records (pure apart from the two functions passed in) -------------------------------------

def config_versions(routers, list_fn, read_fn) -> dict:
    """{router: {"run_id", "time"}}: the newest run record with outcome confirmed that changed the
    router's config: a push or a plan push (docs/07 M12) of that router, or a rekey whose routers
    include it."""
    pushes, rekeys = {}, []
    for p in list_fn():
        m = RUN_NAME.match(Path(p).name)
        if not m:
            continue
        stamp, who = m.groups()
        if who in routers:
            pushes.setdefault(who, []).append((stamp, p))
        elif re.fullmatch(r"as\d+", who):
            rekeys.append((stamp, p))
    out = {}
    for router in routers:
        for _, p in sorted(pushes.get(router, []) + rekeys, reverse=True):
            rec = read_fn(p)
            if not rec or rec.get("outcome") != "confirmed":
                continue
            mode = rec.get("mode")
            if (mode in ("push", "plan") and rec.get("device") == router) or \
               (mode == "rekey" and router in (rec.get("routers") or [])):
                out[router] = {"run_id": rec["run_id"], "time": iso_seconds(rec.get("finished_at"))}
                break
    return out


def iso_seconds(value: str | None) -> float | None:
    if not value:
        return None
    try:
        return dt.datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


# --- rendering (pure) -----------------------------------------------------------------------

def _esc(v) -> str:
    return str(v).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


class Metrics:
    """Prometheus text format, version 0.0.4. One HELP/TYPE per name, in first-use order."""

    def __init__(self):
        self.order, self.meta, self.rows = [], {}, {}

    def add(self, name: str, value, help_: str, labels: dict | None = None, kind: str = "gauge"):
        if value is None:
            return
        if name not in self.meta:
            self.order.append(name)
            self.meta[name] = (help_, kind)
            self.rows[name] = []
        lab = ",".join(f'{k}="{_esc(v)}"' for k, v in (labels or {}).items())
        self.rows[name].append(f"{name}{{{lab}}} {float(value):.17g}" if lab else f"{name} {float(value):.17g}")

    def text(self) -> str:
        out = []
        for n in self.order:
            h, k = self.meta[n]
            out += [f"# HELP {n} {h}", f"# TYPE {n} {k}"] + self.rows[n]
        return "\n".join(out) + "\n"


def check_device(tool: str, group: str) -> str:
    """The router a check is about, where its group names one ("backup br1-rtr-01",
    "compliance br1-rtr-01")."""
    prefix = {"backups": "backup", "compliance": "compliance"}.get(tool)
    m = re.fullmatch(rf"{prefix} (\S+)", group) if prefix else None
    return m.group(1) if m else ""


def render(state: dict, tools: dict, syslog: dict | None = None) -> str:
    m = Metrics()
    m.add("netops_exporter_start_time_seconds", state.get("started"), "When the exporter started (Unix time).")
    for loop, t in sorted((state.get("loops") or {}).items()):
        m.add("netops_exporter_loop_time_seconds", t, "When each loop last finished a cycle.", {"loop": loop})

    it = state.get("intent") or {}
    m.add("netops_intent_read_ok", 1 if it.get("ok") else 0, "1 if the last read of Nautobot succeeded.",
          {"source": "nautobot"})
    m.add("netops_intent_read_time_seconds", it.get("time"), "When intent was last read from Nautobot.",
          {"source": "nautobot"})
    routers = it.get("routers") or {}
    status = {n: r["status"] for n, r in routers.items()}
    for n, r in sorted(routers.items()):
        m.add("netops_intent_router", 1, "Every arista_eos router in Nautobot, with its status.",
              {"device": n, "status": r["status"], "role": r["role"]})
        for b in r["bgp"]:
            m.add("netops_intent_bgp_session", 1, "Every BGP session Nautobot expects, with the peer's status.",
                  {"device": n, "peer": b["peer"], "peer_device": b["peer_device"],
                   "peer_status": status.get(b["peer_device"], "unknown")})
        for p in r["ports"]:
            m.add("netops_intent_port_enabled", 1 if p["enabled"] else 0,
                  "1 if Nautobot says the port is enabled, 0 if disabled.", {"device": n, "interface": p["interface"]})
        for c in r["cables"]:
            m.add("netops_intent_cable", 1, "Every cable: the LLDP neighbour each port should see.",
                  {"device": n, "interface": c["interface"], "peer_device": c["peer_device"],
                   "peer_interface": c["peer_interface"]})
        for d in r["dot1x"]:
            m.add("netops_intent_dot1x_port", 1, "Ports where the router enforces 802.1X, and the host behind each.",
                  {"device": n, "interface": d["interface"], "host": d["host"]})
        if r["snooping"]:
            m.add("netops_intent_dhcp_snooping", 1, "Routers that run DHCP snooping (the relay gateways).",
                  {"device": n})

    for tool in evidence.TOOLS:
        res = tools.get(tool)
        m.add("netops_tool_present", 1 if res else 0, "1 if the tool's latest result file was readable.",
              {"tool": tool})
        if not res:
            continue
        m.add("netops_tool_status", STATUS.get(res.get("status"), 2), "The tool's overall result (0 green, 1 red, 2 grey).",
              {"tool": tool})
        m.add("netops_tool_run_time_seconds", iso_seconds(res.get("finished")), "When the tool's latest run finished.",
              {"tool": tool})
        for ch in res.get("checks") or []:
            lab = {"tool": tool, "group": ch.get("group", ""), "check": ch.get("check", ""),
                   "device": check_device(tool, ch.get("group", "")), "source": ch.get("source", "")}
            m.add("netops_check_status", STATUS.get(ch.get("status"), 2),
                  "Each check of a tool, as the tool judged it (0 green, 1 red, 2 grey).", lab)
            m.add("netops_check_read_time_seconds", iso_seconds(ch.get("read_at")), "When the check was read.", lab)

    for (dev, cmd), r in sorted((state.get("eapi") or {}).items()):
        lab = {"device": dev, "command": cmd}
        m.add("netops_eapi_read_ok", 1 if r.get("ok") else 0, "1 if the last eAPI read succeeded.", lab)
        m.add("netops_eapi_read_time_seconds", r.get("time"), "When the eAPI read last succeeded.", lab)
        if not r.get("ok"):
            continue
        v = r["value"]
        if cmd == "bfd":
            for b in v:
                m.add("netops_bfd_peer_up", 1 if b["up"] else 0, "1 if the BFD session is up (show bfd peers).",
                      {"device": dev, "peer": b["peer"], "interface": b["interface"]})
        elif cmd == "dot1x":
            for iface, ok in sorted(v.items()):
                m.add("netops_dot1x_port_authorized", None if ok is None else (1 if ok else 0),
                      "1 if the router reports the 802.1X port authorized.", {"device": dev, "interface": iface})
        elif cmd == "snooping":
            for row in v:
                for key, metric in (("requestsReceived", "requests_received"), ("requestsForwarded", "requests_forwarded"),
                                    ("requestsDropped", "requests_dropped"), ("repliesReceived", "replies_received"),
                                    ("repliesForwarded", "replies_forwarded"), ("repliesDropped", "replies_dropped")):
                    m.add(f"netops_dhcp_snooping_{metric}_total", row[key], "DHCP snooping counter per VLAN.",
                          {"device": dev, "vlan": row["vlan"]}, kind="counter")

    for host, r in sorted((state.get("supplicants") or {}).items()):
        m.add("netops_supplicant_read_ok", 1 if r.get("ok") else 0, "1 if the last supplicant read succeeded.",
              {"host": host})
        m.add("netops_supplicant_read_time_seconds", r.get("time"), "When the supplicant was last read.", {"host": host})
        if r.get("ok"):
            m.add("netops_supplicant_authenticated", 1 if r["value"] else 0,
                  "1 if wpa_supplicant's PAE state is AUTHENTICATED.", {"host": host})

    rv = state.get("runs") or {}
    m.add("netops_config_version_read_ok", 1 if rv.get("ok") else 0, "1 if the last read of the run records succeeded.")
    m.add("netops_config_version_read_time_seconds", rv.get("time"), "When the run records were last read.")
    for dev, v in sorted((rv.get("versions") or {}).items()):
        m.add("netops_config_version_info", 1, "The run that put each router's running config there (M8).",
              {"device": dev, "run_id": v["run_id"]})
        m.add("netops_config_version_time_seconds", v.get("time"), "When that run finished.", {"device": dev})

    ok = bool(syslog) and syslog.get("version") == 1 and isinstance(syslog.get("receivers"), dict)
    m.add("netops_syslog_read_ok", 1 if ok else 0, "1 if the syslog reader's counts were readable.")
    if ok:
        m.add("netops_syslog_read_time_seconds", iso_seconds(syslog.get("finished")),
              "When the syslog reader last wrote its counts.")
        by_ip = {r.get("ip"): n for n, r in routers.items() if r.get("ip")}
        for rcv, rv in sorted(syslog["receivers"].items()):
            if not isinstance(rv, dict):
                continue                # a malformed entry never breaks the scrape
            m.add("netops_syslog_receiver_ok", 1 if rv.get("ok") else 0,
                  "1 if the reader could read this receiver's files.", {"receiver": rcv})
            for ip, msgs in sorted((rv.get("sources") or {}).items()):
                for msg, c in sorted((msgs if isinstance(msgs, dict) else {}).items()):
                    if not isinstance(c, dict):
                        continue
                    lab = {"device": by_ip.get(ip, ""), "ip": ip, "receiver": rcv, "message": msg}
                    for window in ("10m", "24h"):
                        m.add("netops_syslog_messages", c.get(window), "Messages in the window, by their own time.",
                              {**lab, "window": window})
                    m.add("netops_syslog_last_seen_seconds", iso_seconds(c.get("last")),
                          "When the last such message was logged.", lab)
                    peers = c.get("peers")
                    for peer, pc in sorted((peers if isinstance(peers, dict) else {}).items()):
                        if not isinstance(pc, dict):
                            continue
                        for window in ("10m", "24h"):
                            m.add("netops_syslog_peer_messages", pc.get(window),
                                  "A limit message per BGP peer, in the window, by its own time (finding 8).",
                                  {**lab, "peer": peer, "window": window})
    return m.text()


def load_syslog(path: Path = SYSLOG_COUNTS) -> dict | None:
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


# --- the live readers ---------------------------------------------------------------------------

class Exporter:
    def __init__(self):
        self.lock = threading.Lock()
        self.state = {"started": time.time(), "loops": {}, "intent": {}, "eapi": {}, "supplicants": {}, "runs": {}}
        self._account, self._account_at = None, 0.0
        self._records = {}       # run records never change once pushed: cache them by path
        self._said = {}          # last error printed per loop, so the journal holds changes only

    def say(self, loop: str, message: str | None):
        if message != self._said.get(loop):
            print(f"{loop}: {message or 'ok'}", flush=True)
            self._said[loop] = message

    # intent
    def intent_cycle(self):
        try:
            routers = fetch_intent()
        except Exception as err:  # noqa: BLE001 - keep the last good intent; its read time stops
            with self.lock:
                self.state["intent"]["ok"] = False
            self.say("intent", f"{type(err).__name__}: {str(err)[:200]}")
            return
        with self.lock:
            self.state["intent"] = {"ok": True, "time": time.time(), "routers": routers}
        self.say("intent", None)

    # eAPI and supplicants
    def account(self):
        if self._account is None or time.time() - self._account_at > ACCOUNT_TTL:
            from collector.vault import collector_client
            from executor.accounts import Account
            with collector_client() as client:
                data = client.secrets.kv.v2.read_secret_version(path=ACCOUNT_PATH, mount_point="secret")["data"]["data"]
            if data.get("username") != "svc-collector":
                raise RuntimeError(f"Vault returned account {data.get('username')!r}, expected svc-collector")
            self._account, self._account_at = Account(data["username"], data["password"]), time.time()
        return self._account

    def read_router(self, r: dict, account) -> dict:
        from executor.eapi import EapiAuthError, run
        out = {}
        jobs = [("bfd", ["show bfd peers"])]
        if r["dot1x"]:
            jobs.append(("dot1x", [f"show dot1x interface {d['interface']} details" for d in r["dot1x"]]))
        if r["snooping"]:
            jobs.append(("snooping", ["show ip dhcp snooping counters"]))
        for cmd, commands in jobs:
            if out and not any(v["ok"] for v in out.values()) and out[next(iter(out))].get("unreachable"):
                # the router did not answer the first request: one timeout per router per cycle, not one per
                # command (docs/07 §15, the pause proof)
                out[cmd] = {"ok": False, "error": "not tried: the router did not answer this cycle", "unreachable": True}
                continue
            try:
                replies = run(r["ip"], account, commands, "Active")
                if cmd == "bfd":
                    value = parse_bfd(replies[0])
                elif cmd == "dot1x":
                    value = {d["interface"]: parse_dot1x(rep, d["interface"]) for d, rep in zip(r["dot1x"], replies)}
                else:
                    value = parse_snooping(replies[0])
                out[cmd] = {"ok": True, "time": time.time(), "value": value}
            except EapiAuthError as err:
                self._account = None   # read the login again next cycle (a rotated password)
                out[cmd] = {"ok": False, "error": str(err)}
            except Exception as err:  # noqa: BLE001
                out[cmd] = {"ok": False, "error": f"{type(err).__name__}: {str(err)[:200]}",
                            "unreachable": type(err).__name__ == "EapiUnreachable"}
        return out

    def read_supplicant(self, host: str) -> dict:
        from executor.supplicants import CTRL, PROJECT
        try:
            r = subprocess.run(["docker", "exec", f"{PROJECT}-supplicant-{host}-1", "sh", "-c", f"{CTRL} status"],
                               capture_output=True, text=True, timeout=15)
        except (OSError, subprocess.TimeoutExpired) as err:
            return {"ok": False, "error": str(err)}
        w = parse_wpa(r.stdout)
        if r.returncode != 0 or "Supplicant PAE state" not in w:
            return {"ok": False, "error": (r.stderr or r.stdout).strip()[:200] or f"exit {r.returncode}"}
        return {"ok": True, "time": time.time(), "value": w["Supplicant PAE state"] == "AUTHENTICATED"}

    def eapi_cycle(self):
        with self.lock:
            routers = [r for r in (self.state["intent"].get("routers") or {}).values()
                       if r["status"] == "Active" and r.get("ip")]
        if not routers:
            self.say("eapi", "no Active routers in intent yet")
            return
        try:
            acct = self.account()
        except Exception as err:  # noqa: BLE001 - without a login every reading is unknown
            failed = {(r["device"], cmd): {"ok": False}
                      for r in routers for cmd in ["bfd"] + (["dot1x"] if r["dot1x"] else [])
                      + (["snooping"] if r["snooping"] else [])}
            self._merge(failed, {})
            self.say("eapi", f"svc-collector login from Vault: {type(err).__name__}: {str(err)[:200]}")
            return
        hosts = sorted({d["host"] for r in routers for d in r["dot1x"]})
        readings, supp = {}, {}
        # Each result is stored as soon as it arrives: a router that does not answer waits out its own
        # timeout without holding back the others' readings (docs/07 §15, the pause proof).
        with ThreadPoolExecutor(max_workers=8) as pool:
            futures = {pool.submit(self.read_router, r, acct): ("router", r["device"]) for r in routers}
            futures.update({pool.submit(self.read_supplicant, h): ("host", h) for h in hosts})
            for f in as_completed(futures):
                kind, name = futures[f]
                if kind == "router":
                    got = {(name, cmd): v for cmd, v in f.result().items()}
                    readings.update(got)
                    self._merge(got, {})
                else:
                    supp[name] = f.result()
                    self._merge({}, {name: supp[name]})
        bad = sorted(f"{d} {c}" for (d, c), v in readings.items() if not v["ok"]) + \
            sorted(h for h, v in supp.items() if not v["ok"])
        self.say("eapi", f"not read: {', '.join(bad)}" if bad else None)

    def _merge(self, readings: dict, supp: dict):
        """A failed reading keeps only the time of the last success: its value is dropped."""
        with self.lock:
            for key, v in readings.items():
                prev = self.state["eapi"].get(key) or {}
                self.state["eapi"][key] = v if v["ok"] else {"ok": False, "time": prev.get("time")}
            for host, v in supp.items():
                prev = self.state["supplicants"].get(host) or {}
                self.state["supplicants"][host] = v if v["ok"] else {"ok": False, "time": prev.get("time")}

    # run records
    def _git(self, *args, timeout=60):
        return subprocess.run(["git", "-C", str(BACKUPS_CLONE), *args], capture_output=True, text=True, timeout=timeout)

    def _read_record(self, path: str):
        if path not in self._records:
            r = self._git("show", f"origin/main:{path}")
            if r.returncode != 0:
                return None
            try:
                self._records[path] = json.loads(r.stdout)
            except ValueError:
                return None
        return self._records[path]

    def runs_cycle(self):
        with self.lock:
            routers = set((self.state["intent"].get("routers") or {}))
        if not routers:
            return
        try:
            from collector import gitread     # the read-only deploy key (docs/07 E5b)
            f = gitread.fetch(BACKUPS_CLONE)
            if f.returncode != 0:
                raise RuntimeError(f"git fetch: {(f.stderr or f.stdout).strip()[:200]}")
            ls = self._git("ls-tree", "-r", "--name-only", "origin/main", "runs")
            if ls.returncode != 0:
                raise RuntimeError(f"git ls-tree: {ls.stderr.strip()[:200]}")
            versions = config_versions(routers, ls.stdout.splitlines, self._read_record)
        except Exception as err:  # noqa: BLE001 - keep the last versions; the read time stops
            with self.lock:
                self.state["runs"]["ok"] = False
            self.say("runs", f"{type(err).__name__}: {str(err)[:200]}")
            return
        with self.lock:
            self.state["runs"] = {"ok": True, "time": time.time(), "versions": versions}
        self.say("runs", None)

    # serving
    def metrics(self) -> str:
        tools = {t: evidence.load(t) for t in evidence.TOOLS}
        with self.lock:
            snapshot = copy.deepcopy(self.state)
        return render(snapshot, tools, load_syslog())

    def loop(self, name: str, cycle, first_delay: float = 0.0):
        time.sleep(first_delay)
        while True:
            t0 = time.monotonic()
            try:
                cycle()
            except Exception as err:  # noqa: BLE001 - a loop never dies; the next cycle tries again
                self.say(name, f"cycle failed: {type(err).__name__}: {str(err)[:200]}")
            with self.lock:
                self.state["loops"][name] = time.time()
            time.sleep(max(1.0, EVERY[name] - (time.monotonic() - t0)))


def handler_for(exporter: Exporter):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802 - the http.server name
            if self.path.split("?", 1)[0] == "/metrics":
                body = exporter.metrics().encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
            else:
                body = b"netops collector exporter: see /metrics\n"
                self.send_response(404 if self.path != "/" else 200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):   # no line per scrape in the journal
            pass
    return Handler


def main(argv: list[str]) -> int:
    host, port = LISTEN
    if "--listen" in argv:
        host, _, p = argv[argv.index("--listen") + 1].rpartition(":")
        port = int(p)
    ex = Exporter()
    server = ThreadingHTTPServer((host, port), handler_for(ex))
    print(f"collector exporter on http://{host}:{port}/metrics "
          f"(intent every {EVERY['intent']} s, eAPI every {EVERY['eapi']} s, run records every {EVERY['runs']} s)",
          flush=True)
    ex.intent_cycle()   # first intent before the readers that need it
    with ex.lock:
        ex.state["loops"]["intent"] = time.time()
    for name, cycle in (("intent", ex.intent_cycle), ("eapi", ex.eapi_cycle), ("runs", ex.runs_cycle)):
        # the first intent read is done; if it failed, try again in a minute, not five
        delay = (EVERY["intent"] if ex.state["intent"].get("ok") else 60.0) if name == "intent" else 0.0
        threading.Thread(target=ex.loop, args=(name, cycle, delay), daemon=True, name=name).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
