"""Branch hosts' DHCP clients, from Nautobot (design doc §5.13, Phase 5 step f).

The executor is the only writer (NAF); the orchestrator (orchestrator/hosts.py) decides,
asks for approval, verifies and decides any undo. executor/hosts.py hands every node of
role `host` to this module, so `executor hosts --check` and `orchestrator hosts` cover
the DC servers (static, §5.9) and the branch hosts (DHCP) with one workflow.

Intent comes only from Nautobot:
  VLANs     every interface eth1.<vid> whose parent is the host's eth1 (8 per branch)
  address   that interface's one IPv4 address: Kea's reservation for it (§5.11). The
            executor never sets it; the lease does, and the executor checks they match
  gateway   eth1's cable leads to the router's trunk port; <vid> must be tagged on it and
            the router's Vlan<vid> SVI holds the gateway, in the same subnet
  client ID 00 + "<host>/<interface>" (executor.kea.client_id): how Kea finds the
            reservation, since containerlab gives new MAC addresses at every redeploy
  name      <interface>.<host> in the data forward zone, sent by Kea DDNS (§5.12)
  main      the lowest VLAN (10, DATA) also carries the main table's 10.0.0.0/8 route

What runs on a host (all of it undone exactly by the undo):
  /usr/local/sbin/netops-udhcpc   the lease script (executor/files/netops-udhcpc.sh)
  /run/netops-dhcp/main           which interface carries the main table's route
  eth1.<vid>                      an 802.1Q link on eth1, up
  udhcpc                          one per VLAN, without -q, so it stays running, renews at
                                  50 % and releases on SIGTERM (-R) (BusyBox finding, §5.11)

Policy routing (decided 2026-12-06): each lease adds `from <address> table 300+<vid>`
and 10.0.0.0/8 via that VLAN's gateway in that table, so a renew, a release or a ping
from VLAN 20's address leaves by VLAN 20. Never a default route through the data plane:
the management default via eth0 is never touched (host-LAN rule).

Anything on the host that intent doesn't hold (an address on eth1 itself, a VLAN link
intent doesn't list, an address on a VLAN with no client of ours, another lease script)
is a conflict: nothing is changed and a person decides.
"""

import functools
import hashlib
import ipaddress
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

PREFIX = "clab-netops-ref-"
PARENT = "eth1"
SCRIPT_SRC = Path(__file__).with_name("files") / "netops-udhcpc.sh"
SCRIPT = "/usr/local/sbin/netops-udhcpc"
RUN = "/run/netops-dhcp"
MAIN_FILE = f"{RUN}/main"
DATA_ROUTE = "10.0.0.0/8"
DATA_PLANE = ipaddress.ip_network("10.0.0.0/8")
MGMT_NET = ipaddress.ip_network("10.255.0.0/16")
TABLE_BASE = 300        # table and priority 300+<vid>: 310-555 for VLANs 10-255 (see below)
VID_MIN, VID_MAX = 10, 255   # the routed VLANs (handover §3); 300+255 stays under BusyBox's 1023
VLAN_IFACE = re.compile(r"^eth1\.(\d{1,4})$")
STOP_WAIT_S = 10
GREEN, RED, GREY = "green", "red", "grey"


def _hosts():
    from executor import hosts
    return hosts


@dataclass(frozen=True)
class Vlan:
    iface: str          # eth1.10
    vid: int
    address: str        # 10.1.10.10/24, Kea's reservation
    gateway: str        # 10.1.10.1, the router's SVI
    client_id: str      # hex, no separators, as udhcpc -x 0x3d: takes it
    name: str           # eth1-10.br1-host-01, relative to the data forward zone

    @property
    def ip(self) -> str:
        return self.address.split("/")[0]

    @property
    def table(self) -> int:
        return TABLE_BASE + self.vid

    @property
    def pidfile(self) -> str:
        return f"{RUN}/{self.iface}.pid"


@dataclass(frozen=True)
class DhcpHostIntent:
    name: str
    role: str
    router: str         # br1-rtr-01
    router_port: str    # Ethernet3
    vlans: tuple        # Vlan, by VLAN ID
    main: str           # the interface whose gateway carries the main table's route
    iface: str = PARENT

    @property
    def container(self) -> str:
        return PREFIX + self.name

    @property
    def main_vlan(self) -> Vlan:
        return next(v for v in self.vlans if v.iface == self.main)

    @property
    def ip(self) -> str:
        """The address other nodes reach this host on (its main VLAN's)."""
        return self.main_vlan.ip


# ---------------------------------------------------------------- intent (Nautobot, read only)

def derive(name: str, role: str, get=None) -> DhcpHostIntent:
    h = _hosts()
    from executor import kea
    get = get or h.nautobot_get
    eth1 = h._one_interface(get, name, PARENT)
    if h._ipv4(eth1):
        raise h.IntentError(f"{name} {PARENT} is a trunk: it must hold no address in Nautobot, it holds {h._ipv4(eth1)}")
    cable = (eth1.get("cable") or {}).get("id")
    if not cable:
        raise h.IntentError(f"{name} {PARENT} has no cable in Nautobot")
    c = get(f"/api/dcim/cables/{cable}/", {})
    ends = {c.get("termination_a_id"), c.get("termination_b_id")} - {eth1["id"]}
    if len(ends) != 1:
        raise h.IntentError(f"{name} {PARENT}: cable {cable} has no other end")
    port = get(f"/api/dcim/interfaces/{ends.pop()}/", {"depth": 1, "exclude_m2m": "false"})
    router = (port.get("device") or {}).get("name")
    if h._choice(port.get("mode")) != "tagged":
        raise h.IntentError(f"{name} {PARENT} is cabled to {router} {port.get('name')}, which is not a trunk (tagged)")
    tagged = {v.get("vid") for v in port.get("tagged_vlans") or []}

    rows = get("/api/dcim/interfaces/", {"device": name, "depth": 1, "exclude_m2m": "false", "limit": 1000})["results"]
    children = [r for r in rows if ((r.get("parent_interface") or {}).get("id")) == eth1["id"]]
    if not children:
        raise h.IntentError(f"{name} has no VLAN interfaces under {PARENT} in Nautobot")
    vlans = []
    for i in children:
        m = VLAN_IFACE.match(i["name"])
        if not m:
            raise h.IntentError(f"{name} {i['name']}: a child of {PARENT} must be named {PARENT}.<vid>")
        vid = int(m.group(1))
        if not VID_MIN <= vid <= VID_MAX:
            # BusyBox `ip` refuses routing tables above 1023 (found 2026-12-06), and 253-255 are
            # the kernel's own; the lab routes VLANs 10-255 only, so table 300+vid is 310-555
            raise h.IntentError(f"{name} {i['name']}: VLAN {vid} is outside the routed VLANs {VID_MIN}-{VID_MAX}")
        if vid not in tagged:
            raise h.IntentError(f"{name} {i['name']}: VLAN {vid} is not tagged on {router} {port.get('name')}")
        addrs = h._ipv4(i)
        if len(addrs) != 1:
            raise h.IntentError(f"{name} {i['name']} holds {len(addrs)} IPv4 addresses in Nautobot, expected 1 (the reservation)")
        me = ipaddress.ip_interface(addrs[0])
        if me.ip in MGMT_NET or me.ip not in DATA_PLANE:
            raise h.IntentError(f"{name} {i['name']} {me} is not a data-plane address")
        gws = h._ipv4(h._one_interface(get, router, f"Vlan{vid}"))
        if len(gws) != 1:
            raise h.IntentError(f"{router} Vlan{vid} holds {len(gws)} IPv4 addresses in Nautobot, expected 1")
        gw = ipaddress.ip_interface(gws[0])
        if gw.network != me.network or gw.ip == me.ip:
            raise h.IntentError(f"gateway {gw} ({router} Vlan{vid}) is not another address in {name} {i['name']}'s subnet {me.network}")
        try:
            dns_name = kea.host_name(name, i["name"])
        except kea.KeaIntentError as err:
            raise h.IntentError(str(err)) from err
        vlans.append(Vlan(iface=i["name"], vid=vid, address=str(me), gateway=str(gw.ip),
                          client_id=kea.client_id(name, i["name"]).replace(":", ""), name=dns_name))
    vlans.sort(key=lambda v: v.vid)
    return DhcpHostIntent(name=name, role=role, router=router, router_port=port.get("name"),
                          vlans=tuple(vlans), main=vlans[0].iface)


def describe(h: DhcpHostIntent) -> dict:
    return {"name": h.name, "role": h.role, "dhcp": True, "router": f"{h.router} {h.router_port}", "main": h.main,
            "vlans": [{"iface": v.iface, "reservation": v.address, "gateway": v.gateway, "name": v.name,
                       "client_id": v.client_id} for v in h.vlans]}


def summary(h: DhcpHostIntent) -> str:
    return (f"{h.name} DHCP on {len(h.vlans)} VLANs ({', '.join(str(v.vid) for v in h.vlans)}) "
            f"via {h.router} {h.router_port}; main route via {h.main_vlan.gateway} ({h.main})")


# ---------------------------------------------------------------- the host (docker exec)

def script_text() -> str:
    return SCRIPT_SRC.read_text()


def script_sha() -> str:
    return hashlib.sha256(script_text().encode()).hexdigest()


def docker(container: str, *cmd: str, run=subprocess.run, timeout: int = 30, input: str | None = None,
           detach: bool = False) -> tuple[int, str]:
    argv = ["docker", "exec"] + (["-d"] if detach else []) + (["-i"] if input is not None else []) + [container, *cmd]
    kw = {"capture_output": True, "text": True, "timeout": timeout}
    if input is not None:
        kw["input"] = input
    r = run(argv, **kw)
    return r.returncode, (r.stdout + r.stderr).strip()


def _read_cmd(h: DhcpHostIntent) -> str:
    tables = " ".join(str(v.table) for v in h.vlans)
    return (
        "echo '## link'; ip -o link show; "
        "echo '## addr'; ip -o -4 addr show; "
        "echo '## rule'; ip rule show; "
        "echo '## route'; ip -4 route show; "
        f"for t in {tables}; do echo \"## table $t\"; ip -4 route show table $t 2>/dev/null; done; "
        "echo '## run'; "
        f"for f in {RUN}/*.pid; do [ -e \"$f\" ] || continue; p=$(cat \"$f\"); "
        "c=$(cat /proc/$p/comm 2>/dev/null); echo \"pid $(basename \"$f\" .pid) $p ${c:-dead}\"; done; "
        f"for f in {RUN}/*.lease; do [ -e \"$f\" ] || continue; echo \"lease $(basename \"$f\" .lease) $(cat \"$f\")\"; done; "
        f"echo \"main $(cat {MAIN_FILE} 2>/dev/null)\"; "
        f"echo \"script $(sha256sum {SCRIPT} 2>/dev/null | cut -d' ' -f1)\""
    )


def parse(text: str) -> dict:
    """The read command's output -> the host's state."""
    h = _hosts()
    sections, cur = {}, None
    for line in text.splitlines():
        if line.startswith("## "):
            cur = line[3:].strip()
            sections[cur] = []
        elif cur is not None:
            sections[cur].append(line)
    links = {}
    for line in sections.get("link", []):
        m = re.match(r"^\d+:\s+([^:@\s]+)(?:@(\S+?))?:\s+<([^>]*)>", line)
        if m:
            links[m.group(1)] = {"parent": m.group(2), "up": "UP" in m.group(3).split(",")}
    addrs = {}
    for line in sections.get("addr", []):
        w = line.split()
        if len(w) >= 4 and w[2] == "inet":
            addrs.setdefault(w[1], []).append(w[3])
    rules = []
    for line in sections.get("rule", []):
        m = re.match(r"^(\d+):\s+from (\S+)(?:.*?(?:lookup|table) (\S+))?", line)
        if m and m.group(1) not in ("0", "32766", "32767"):
            rules.append({"pref": int(m.group(1)), "from": m.group(2), "table": m.group(3)})
    tables = {}
    for key, lines in sections.items():
        if key.startswith("table "):
            tables[int(key.split()[1])] = h.parse_routes("\n".join(lines))
    clients, leases, main, script = {}, {}, "", ""
    for line in sections.get("run", []):
        w = line.split()
        if w[:1] == ["pid"] and len(w) >= 4:
            clients[w[1]] = {"pid": w[2], "alive": w[3] == "udhcpc", "comm": w[3]}
        elif w[:1] == ["lease"] and len(w) >= 6:
            leases[w[1]] = {"ip": w[2], "mask": w[3], "router": w[4], "server": w[5],
                            "seconds": w[6] if len(w) > 6 else None, "at": w[7] if len(w) > 7 else None}
        elif w[:1] == ["main"]:
            main = w[1] if len(w) > 1 else ""
        elif w[:1] == ["script"]:
            script = w[1] if len(w) > 1 else ""
    routes = h.parse_routes("\n".join(sections.get("route", [])))
    parent = links.get(PARENT, {})
    return {"ok": True, "links": links, "addrs": addrs, "rules": rules, "routes": routes, "tables": tables,
            "clients": clients, "leases": leases, "main": main, "script": script,
            # the shape the orchestrator records before a run (as for a server's eth1)
            "up": parent.get("up", False), "addresses": addrs.get(PARENT, [])}


def read_state(h: DhcpHostIntent, run=subprocess.run) -> dict:
    """What the host has now. {"ok": False, "error": ...} when it can't be read (grey)."""
    rc, out = docker(h.container, "sh", "-c", _read_cmd(h), run=run)
    if rc or "## link" not in out:
        return {"ok": False, "error": f"{h.container}: read: {out or rc}"}
    return {**parse(out), "raw": out}


def start_cmd(h: DhcpHostIntent, v: Vlan) -> list[str]:
    return ["udhcpc", "-i", v.iface, "-f", "-R", "-t", "4", "-T", "3", "-A", "10", "-C",
            "-x", f"0x3d:{v.client_id}", "-s", SCRIPT, "-p", v.pidfile]


def stop_cmd(v: Vlan) -> list[str]:
    """SIGTERM: with -R the client releases the lease, runs `deconfig` (address, rule and
    routes removed) and exits; true only once it has gone."""
    return ["sh", "-c",
            f"p=$(cat {v.pidfile} 2>/dev/null) || exit 0; kill -TERM $p 2>/dev/null; i=0; "
            f"while kill -0 $p 2>/dev/null && [ $i -lt {STOP_WAIT_S} ]; do sleep 1; i=$((i+1)); done; "
            f"kill -0 $p 2>/dev/null && exit 1; rm -f {v.pidfile}"]


def plan(h: DhcpHostIntent, state: dict) -> tuple[list[dict], list[str]]:
    """(actions, conflicts). Actions carry their exact undo; conflicts change nothing."""
    actions, conflicts = [], []
    want = {v.iface for v in h.vlans}
    default = state["routes"].get("default")
    if default and (default["dev"] or "").startswith(PARENT):
        conflicts.append(f"default route goes through {default['dev']}: management must keep it on eth0")
    if state["addrs"].get(PARENT):
        conflicts.append(f"{PARENT} is a trunk but holds addresses: {', '.join(state['addrs'][PARENT])}")
    extra = sorted(n for n, l in state["links"].items() if l["parent"] == PARENT and n not in want)
    if extra:
        conflicts.append(f"links on {PARENT} that intent does not list: {', '.join(extra)}")
    if state["main"] and state["main"] != h.main:
        conflicts.append(f"{MAIN_FILE} names {state['main']}, intent is {h.main}")
    if state["script"] and state["script"] != script_sha():
        conflicts.append(f"{SCRIPT} differs from the repo's executor/files/netops-udhcpc.sh")
    for v in h.vlans:
        alive = state["clients"].get(v.iface, {}).get("alive")
        if state["addrs"].get(v.iface) and not alive:
            conflicts.append(f"{v.iface} holds {', '.join(state['addrs'][v.iface])} but no DHCP client of ours runs")
    if not state["links"].get(PARENT, {}).get("up"):
        conflicts.append(f"{PARENT} is down or missing")
    if conflicts:
        return [], conflicts

    if not state["script"]:
        actions.append({"what": f"lease script {SCRIPT}",
                        "do": ["sh", "-c", f"mkdir -p {Path(SCRIPT).parent} && cat > {SCRIPT} && chmod 755 {SCRIPT}"],
                        "input": script_text(), "undo": ["rm", "-f", SCRIPT]})
    if not state["main"]:
        actions.append({"what": f"main route on {h.main}",
                        "do": ["sh", "-c", f"mkdir -p {RUN} && echo {h.main} > {MAIN_FILE}"],
                        "undo": ["rm", "-f", MAIN_FILE]})
    for v in h.vlans:
        link = state["links"].get(v.iface)
        if not link:
            actions.append({"what": f"{v.iface} link (VLAN {v.vid})",
                            "do": ["ip", "link", "add", "link", PARENT, "name", v.iface, "type", "vlan", "id", str(v.vid)],
                            "undo": ["ip", "link", "del", v.iface]})
        if not link or not link["up"]:
            actions.append({"what": f"{v.iface} up",
                            "do": ["ip", "link", "set", "dev", v.iface, "up"],
                            "undo": ["ip", "link", "set", "dev", v.iface, "down"]})
        if not state["clients"].get(v.iface, {}).get("alive"):
            actions.append({"what": f"{v.iface} DHCP client (client ID {h.name}/{v.iface})",
                            "do": start_cmd(h, v), "detach": True, "undo": stop_cmd(v)})
    return actions, conflicts


def apply(h: DhcpHostIntent, actions: list[dict], run=subprocess.run) -> dict:
    applied = []
    for a in actions:
        rc, out = docker(h.container, *a["do"], run=run, input=a.get("input"), detach=a.get("detach", False))
        if rc:
            return {"ok": False, "applied": applied, "error": f"{a['what']}: {out or rc}"}
        applied.append(a)
    return {"ok": True, "applied": applied}


def undo(h: DhcpHostIntent, applied: list[dict], run=subprocess.run) -> dict:
    errors = []
    for a in reversed(applied):
        rc, out = docker(h.container, *a["undo"], run=run)
        if rc:
            errors.append(f"undo {a['what']}: {out or rc}")
    return {"ok": not errors, "errors": errors}


def ping(h: DhcpHostIntent, target: str, source: str | None = None, run=subprocess.run) -> tuple[bool, str]:
    rc, out = docker(h.container, "ping", "-c", "1", "-W", "2", "-I", source or h.ip, target, run=run)
    last = out.splitlines()[-2:] if out else []
    return rc == 0, " ".join(l.strip() for l in last) or f"exit {rc}"


# ---------------------------------------------------------------- checks

def _vlan_problems(h: DhcpHostIntent, v: Vlan, state: dict) -> tuple[list[str], str]:
    """What is wrong with one VLAN (empty when it holds its intent), and a detail line."""
    wrong = []
    c = state["clients"].get(v.iface, {})
    if not c.get("alive"):
        wrong.append("no DHCP client running")
    lease = state["leases"].get(v.iface)
    if not lease:
        wrong.append("no lease")
    else:
        if lease["ip"] != v.ip:
            wrong.append(f"lease {lease['ip']}, Nautobot's reservation is {v.ip}")
        if lease["router"] != v.gateway:
            wrong.append(f"router {lease['router']}, Nautobot's gateway is {v.gateway}")
    if v.address not in state["addrs"].get(v.iface, []):
        wrong.append(f"{v.address} not on {v.iface}")
    if not any(r["pref"] == v.table and r["from"] == v.ip and r["table"] == str(v.table) for r in state["rules"]):
        wrong.append(f"no rule from {v.ip} table {v.table}")
    rt = state["tables"].get(v.table, {}).get(DATA_ROUTE)
    if not rt or (rt["via"], rt["dev"]) != (v.gateway, v.iface):
        wrong.append(f"table {v.table} lacks {DATA_ROUTE} via {v.gateway} dev {v.iface}")
    detail = (f"{v.ip} from {lease['server']} via {lease['router']}" if lease else "no lease") + f" ({v.name})"
    return wrong, detail


def conformance(h: DhcpHostIntent, state: dict) -> list[dict]:
    """Checks that the host holds its intent (no network traffic)."""
    if not state.get("ok"):
        return [{"check": "read", "status": GREY, "detail": state.get("error", "unreadable")}]
    _, conflicts = plan(h, state)
    out = [{"check": "intent", "status": GREEN if not conflicts else RED,
            "detail": "; ".join(conflicts) or summary(h)},
           {"check": "lease script", "status": GREEN if state["script"] == script_sha() else RED,
            "detail": "the repo's version" if state["script"] == script_sha() else (state["script"] or "missing")}]
    for v in h.vlans:
        wrong, detail = _vlan_problems(h, v, state)
        out.append({"check": v.iface, "status": GREEN if not wrong else RED,
                    "detail": "; ".join(wrong) + f" [{detail}]" if wrong else detail})
    main = state["routes"].get(DATA_ROUTE)
    mv = h.main_vlan
    out.append({"check": "main route", "status": GREEN if main and (main["via"], main["dev"]) == (mv.gateway, mv.iface) else RED,
                "detail": f"{DATA_ROUTE} via {main['via']} dev {main['dev']}" if main else f"no {DATA_ROUTE} in the main table"})
    default = state["routes"].get("default")
    out.append({"check": "mgmt default", "status": GREEN if default and default["dev"] == "eth0" else RED,
                "detail": f"via {default['via']} dev {default['dev']}" if default else "no default route"})
    return out


def name_context(get=None, zones=None, srv=None) -> dict:
    """The data forward zone and where the lab host asks each secondary (its management
    listener, §5.10). Read once per check run."""
    from executor import dns, kea
    zs = zones if zones is not None else dns.zones(kea.DDNS_VIEW, get or _hosts().nautobot_get)
    _, domain = kea.dns_options(zones=zs)
    ctrl = srv or dns.control_addresses(dns.servers(zs), get or _hosts().nautobot_get)
    return {"zone": domain, "secondaries": ctrl["secondaries"]}


@functools.lru_cache(maxsize=1)
def _intent_names() -> dict:
    """name_context() read once per process: intent doesn't change during one run."""
    return name_context()


def ptr_owner(ip: str) -> str:
    return ".".join(reversed(ip.split("."))) + ".in-addr.arpa"


def name_checks(h: DhcpHostIntent, ctx: dict, ask=None) -> list[dict]:
    """Each VLAN's name and PTR on both secondaries (DDNS, §5.12). No answer is grey."""
    from executor import dns
    out = []
    for v in h.vlans:
        fqdn = f"{v.name}.{ctx['zone']}"
        status, notes = GREEN, []
        for ns, addr in ctx["secondaries"]:
            a = dns.answers(addr, fqdn, "A", ask)
            p = dns.answers(addr, ptr_owner(v.ip), "PTR", ask)
            if a is None or p is None:
                status = GREY if status == GREEN else status
                notes.append(f"{ns.split('.')[0]} no answer")
            elif a != {v.ip} or p != {fqdn + "."}:
                status = RED
                notes.append(f"{ns.split('.')[0]} A {sorted(a) or '-'} PTR {sorted(p) or '-'}")
        out.append({"check": f"{v.iface} name", "status": status,
                    "detail": f"{fqdn} = {v.ip}" + (f": {'; '.join(notes)}" if notes else " on both secondaries")})
    return out


def reach(h: DhcpHostIntent, state: dict | None = None, ctx: dict | None = None, run=subprocess.run, ask=None,
          get=None) -> list[dict]:
    """Traffic checks: each VLAN reaches its gateway from its own address, and its name
    answers on both secondaries. A VLAN not yet on intent is skipped (its conformance
    check is already red), so a slow lease costs one round, not a ping timeout each."""
    ready = {v.iface for v in h.vlans if state is None or not _vlan_problems(h, v, state)[0]}
    out = []
    for v in h.vlans:
        if v.iface not in ready:
            continue
        ok, detail = ping(h, v.gateway, v.ip, run)
        out.append({"check": f"{v.iface} gateway", "status": GREEN if ok else RED, "detail": f"{v.gateway} from {v.ip}: {detail}"})
    if ready:
        try:
            ctx = ctx or (name_context(get) if get else _intent_names())
        except Exception as err:   # intent unreadable: unknown, never green
            return out + [{"check": "names", "status": GREY, "detail": f"DNS intent: {err}"}]
        out += [c for c in name_checks(h, ctx, ask) if c["check"].split()[0] in ready]
    return out


def check(h: DhcpHostIntent, run=subprocess.run, ask=None, ctx=None, get=None) -> dict:
    """Read-only check of one branch host."""
    state = read_state(h, run)
    checks = conformance(h, state)
    if state.get("ok"):
        checks += reach(h, state, ctx, run, ask, get)
    worst = RED if any(c["status"] == RED for c in checks) else GREY if any(c["status"] == GREY for c in checks) else GREEN
    return {"device": h.name, "status": worst, "account": "docker exec", "checks": checks}
