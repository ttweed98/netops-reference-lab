"""Linux nodes' data-plane addresses, applied from Nautobot (design doc §5.9).

The executor is the only writer (NAF). This module is the only code that changes a
Linux node's data-plane interface; the orchestrator (orchestrator/hosts.py) decides,
asks for approval, verifies and decides any undo.

Intent comes only from Nautobot, never from a local file:
  address   the one IPv4 address on the node's eth1
  gateway   eth1's cable leads to a core port; that port's untagged VLAN has an SVI
            (Vlan<vid>) on the same core, and the SVI's address is the gateway. It must
            sit in the node's own subnet
  route     10.0.0.0/8 via the gateway (decided 2026-12-05): one route for every site,
            br5 included. 10.255.0.0/16 stays on eth0 (connected, more specific), and the
            management default route via 10.255.255.254 is never touched

Transport: `docker exec` into the container (the nodes are plain Alpine with no SSH),
running BusyBox `ip` and `ping`. Nornir is not used: Nornir selects routers by platform
(handover §3), as executor/topology.py does not use it for containerlab either.

Changes are additive and exact: bring eth1 up, add the address, add the route. Anything
on eth1 that intent does not hold (another address, the route via another gateway, a
default route through eth1) is a conflict: nothing is changed and a person decides.
Every action carries its own undo, so the orchestrator can take back exactly what one
run added and nothing else.

Scope: role `server` (the DC servers) here; role `host` (the branch hosts) gets its
addresses from Kea, so every function below hands a host's intent to
executor/dhcp_hosts.py (Phase 5 step f, design doc §5.13). One command covers both.
"""

import ipaddress
import re
import subprocess
from dataclasses import dataclass

from executor import dhcp_hosts as dhcp
from executor.inventory import NAUTOBOT, nautobot_token

PREFIX = "clab-netops-ref-"
DATA_IFACE = "eth1"
DATA_ROUTE = "10.0.0.0/8"
DATA_PLANE = ipaddress.ip_network("10.0.0.0/8")
MGMT_NET = ipaddress.ip_network("10.255.0.0/16")
ROLES = ("server",)        # static address, this module
DHCP_ROLES = ("host",)     # DHCP clients, executor/dhcp_hosts.py
GREEN, RED, GREY = "green", "red", "grey"


class IntentError(Exception):
    pass


@dataclass(frozen=True)
class HostIntent:
    name: str
    role: str
    address: str        # with prefix length, e.g. 10.0.30.10/24
    gateway: str        # e.g. 10.0.30.1
    gateway_from: str   # where the gateway came from, e.g. "dc-core-01 Vlan30 (via Ethernet7)"
    iface: str = DATA_IFACE
    route: str = DATA_ROUTE

    @property
    def container(self) -> str:
        return PREFIX + self.name

    @property
    def ip(self) -> str:
        return self.address.split("/")[0]


# ---------------------------------------------------------------- intent (Nautobot, read only)

def nautobot_get(path: str, params: dict | None = None) -> dict:
    import requests
    r = requests.get(f"{NAUTOBOT}{path}", params=params or {}, timeout=30,
                     headers={"Authorization": f"Token {nautobot_token()}", "Accept": "application/json"})
    r.raise_for_status()
    return r.json()


def _choice(value) -> str | None:
    """Nautobot choice fields come as {"value": ..., "label": ...} or as a plain string."""
    return value.get("value") if isinstance(value, dict) else value


def _one_interface(get, device: str, name: str) -> dict:
    rows = get("/api/dcim/interfaces/", {"device": device, "name": name, "depth": 1,
                                         "exclude_m2m": "false"})["results"]
    if not rows:
        raise IntentError(f"{device} {name} is not in Nautobot")
    return rows[0]


def _ipv4(iface: dict) -> list[str]:
    return [a["address"] for a in iface.get("ip_addresses") or []
            if ipaddress.ip_interface(a["address"]).version == 4]


def derive(name: str, role: str, get=nautobot_get) -> HostIntent:
    """One Linux node's data-plane intent, every value from Nautobot."""
    eth1 = _one_interface(get, name, DATA_IFACE)
    addrs = _ipv4(eth1)
    if len(addrs) != 1:
        raise IntentError(f"{name} {DATA_IFACE} holds {len(addrs)} IPv4 addresses in Nautobot, expected 1")
    me = ipaddress.ip_interface(addrs[0])
    if me.ip in MGMT_NET or me.ip not in DATA_PLANE:
        raise IntentError(f"{name} {DATA_IFACE} {me} is not a data-plane address (10.0.0.0/8 outside 10.255.0.0/16)")

    cable = (eth1.get("cable") or {}).get("id")
    if not cable:
        raise IntentError(f"{name} {DATA_IFACE} has no cable in Nautobot")
    c = get(f"/api/dcim/cables/{cable}/", {})
    ends = {c.get("termination_a_id"), c.get("termination_b_id")} - {eth1["id"]}
    if len(ends) != 1:
        raise IntentError(f"{name} {DATA_IFACE}: cable {cable} has no other end")
    port = get(f"/api/dcim/interfaces/{ends.pop()}/", {"depth": 1})
    core = (port.get("device") or {}).get("name")
    vid = (port.get("untagged_vlan") or {}).get("vid")
    if _choice(port.get("mode")) != "access" or vid is None:
        raise IntentError(f"{name} {DATA_IFACE} is cabled to {core} {port.get('name')}, "
                          "which is not an access port with a VLAN")
    svi = _one_interface(get, core, f"Vlan{vid}")
    gws = _ipv4(svi)
    if len(gws) != 1:
        raise IntentError(f"{core} Vlan{vid} holds {len(gws)} IPv4 addresses in Nautobot, expected 1")
    gw = ipaddress.ip_interface(gws[0])
    if gw.network != me.network or gw.ip == me.ip:
        raise IntentError(f"gateway {gw} ({core} Vlan{vid}) is not another address in {name}'s subnet {me.network}")
    return HostIntent(name=name, role=role, address=str(me), gateway=str(gw.ip),
                      gateway_from=f"{core} Vlan{vid} (via {port.get('name')})")


def linux_nodes(get=nautobot_get) -> list[tuple[str, str]]:
    """(name, role) of every Linux device in Nautobot."""
    rows = get("/api/dcim/devices/", {"depth": 1, "limit": 500})["results"]
    return sorted((d["name"], (d.get("role") or {}).get("name"))
                  for d in rows if (d.get("platform") or {}).get("name") == "linux")


def hosts(names: list[str] | None = None, get=nautobot_get) -> list[HostIntent]:
    """Intent for the named nodes, or for every node with a role in ROLES."""
    nodes = dict(linux_nodes(get))
    if names:
        unknown = [n for n in names if n not in nodes]
        if unknown:
            raise IntentError(f"not Linux devices in Nautobot: {', '.join(unknown)}")
        wrong = [f"{n} ({nodes[n]})" for n in names if nodes[n] not in ROLES + DHCP_ROLES]
        if wrong:
            raise IntentError(f"only roles {', '.join(ROLES + DHCP_ROLES)} are handled here: {', '.join(wrong)}")
        chosen = names
    else:
        chosen = [n for n, r in sorted(nodes.items()) if r in ROLES + DHCP_ROLES]
    return [dhcp.derive(n, nodes[n], get) if nodes[n] in DHCP_ROLES else derive(n, nodes[n], get) for n in chosen]


def is_dhcp(h) -> bool:
    return isinstance(h, dhcp.DhcpHostIntent)


def describe(h) -> dict:
    """What the run record keeps about one node's intent."""
    if is_dhcp(h):
        return dhcp.describe(h)
    return {"name": h.name, "role": h.role, "address": h.address, "gateway": h.gateway,
            "gateway_from": h.gateway_from, "route": h.route}


def summary(h) -> str:
    return dhcp.summary(h) if is_dhcp(h) else f"{h.name} {h.address} via {h.gateway} ({h.gateway_from})"


# ---------------------------------------------------------------- the node (docker exec)

def docker(container: str, *cmd: str, run=subprocess.run, timeout: int = 20) -> tuple[int, str]:
    r = run(["docker", "exec", container, *cmd], capture_output=True, text=True, timeout=timeout)
    return r.returncode, (r.stdout + r.stderr).strip()


def parse_addr(text: str) -> dict:
    """BusyBox or iproute2 `ip -4 addr show dev X` -> {"up": bool, "addresses": [...]}"""
    flags = re.search(r"<([^>]*)>", text)
    up = bool(flags) and "UP" in flags.group(1).split(",")
    return {"up": up, "addresses": re.findall(r"^\s*inet (\S+)", text, re.M)}


def parse_routes(text: str) -> dict:
    """`ip -4 route show` -> {destination: {"via": ip or None, "dev": name}}"""
    out = {}
    for line in text.splitlines():
        words = line.split()
        if not words:
            continue
        info = {"via": None, "dev": None}
        for key in ("via", "dev"):
            if key in words and words.index(key) + 1 < len(words):
                info[key] = words[words.index(key) + 1]
        out[words[0]] = info
    return out


def read_state(h: HostIntent, run=subprocess.run) -> dict:
    """What the node has now. {"ok": False, "error": ...} when it can't be read (grey)."""
    if is_dhcp(h):
        return dhcp.read_state(h, run)
    rc, addr = docker(h.container, "ip", "-4", "addr", "show", "dev", h.iface, run=run)
    if rc:
        return {"ok": False, "error": f"{h.container}: ip addr: {addr or rc}"}
    rc, routes = docker(h.container, "ip", "-4", "route", "show", run=run)
    if rc:
        return {"ok": False, "error": f"{h.container}: ip route: {routes or rc}"}
    return {"ok": True, **parse_addr(addr), "routes": parse_routes(routes), "raw": {"addr": addr, "routes": routes}}


def plan(h: HostIntent, state: dict) -> tuple[list[dict], list[str]]:
    """(actions, conflicts). Actions are what intent needs and the node lacks, each with its
    undo; conflicts are things on the node that intent does not hold (nothing is changed)."""
    if is_dhcp(h):
        return dhcp.plan(h, state)
    actions, conflicts = [], []
    routes = state["routes"]
    default = routes.get("default")
    if default and default["dev"] == h.iface:
        conflicts.append(f"default route goes through {h.iface} ({default}): management must keep it on eth0")
    others = [a for a in state["addresses"] if a != h.address]
    if others:
        conflicts.append(f"{h.iface} has addresses intent does not hold: {', '.join(others)}")
    have = routes.get(h.route)
    if have and (have["via"], have["dev"]) != (h.gateway, h.iface):
        conflicts.append(f"route {h.route} goes via {have['via']} dev {have['dev']}, intent is via {h.gateway} dev {h.iface}")
    if conflicts:
        return [], conflicts
    if not state["up"]:
        actions.append({"what": f"{h.iface} up",
                        "do": ["ip", "link", "set", "dev", h.iface, "up"],
                        "undo": ["ip", "link", "set", "dev", h.iface, "down"]})
    if h.address not in state["addresses"]:
        actions.append({"what": f"address {h.address} on {h.iface}",
                        "do": ["ip", "addr", "add", h.address, "dev", h.iface],
                        "undo": ["ip", "addr", "del", h.address, "dev", h.iface]})
    if not have:
        actions.append({"what": f"route {h.route} via {h.gateway}",
                        "do": ["ip", "route", "add", h.route, "via", h.gateway, "dev", h.iface],
                        "undo": ["ip", "route", "del", h.route, "via", h.gateway, "dev", h.iface]})
    return actions, conflicts


def apply(h: HostIntent, actions: list[dict], run=subprocess.run) -> dict:
    """Run the actions in order; stop at the first failure. Returns what was applied (for undo)."""
    if is_dhcp(h):
        return dhcp.apply(h, actions, run)
    applied = []
    for a in actions:
        rc, out = docker(h.container, *a["do"], run=run)
        if rc:
            return {"ok": False, "applied": applied, "error": f"{a['what']}: {out or rc}"}
        applied.append(a)
    return {"ok": True, "applied": applied}


def undo(h: HostIntent, applied: list[dict], run=subprocess.run) -> dict:
    """Take back exactly what one run applied, newest first."""
    if is_dhcp(h):
        return dhcp.undo(h, applied, run)
    errors = []
    for a in reversed(applied):
        rc, out = docker(h.container, *a["undo"], run=run)
        if rc:
            errors.append(f"undo {a['what']}: {out or rc}")
    return {"ok": not errors, "errors": errors}


def ping(h: HostIntent, target: str, run=subprocess.run) -> tuple[bool, str]:
    if is_dhcp(h):
        return dhcp.ping(h, target, run=run)
    rc, out =docker(h.container, "ping", "-c", "2", "-W", "2", target, run=run)
    last = out.splitlines()[-2:] if out else []
    return rc == 0, " ".join(l.strip() for l in last) or f"exit {rc}"


def conformance(h: HostIntent, state: dict) -> list[dict]:
    """Checks that the node holds its intent (no network traffic)."""
    if is_dhcp(h):
        return dhcp.conformance(h, state)
    if not state.get("ok"):
        return [{"check": "read", "status": GREY, "detail": state.get("error", "unreadable")}]
    actions, conflicts = plan(h, state)
    default = state["routes"].get("default")
    return [
        {"check": "intent", "status": GREEN if not conflicts else RED,
         "detail": "; ".join(conflicts) or f"{h.address} via {h.gateway} ({h.gateway_from})"},
        {"check": "applied", "status": GREEN if not actions and not conflicts else RED,
         "detail": "; ".join(a["what"] for a in actions) + " missing" if actions else "address, link and route present"},
        {"check": "mgmt default", "status": GREEN if default and default["dev"] == "eth0" else RED,
         "detail": f"via {default['via']} dev {default['dev']}" if default else "no default route"},
    ]


def check(h: HostIntent, run=subprocess.run) -> dict:
    """Read-only check of one node: holds its intent, and reaches its gateway."""
    if is_dhcp(h):
        return dhcp.check(h, run)
    state = read_state(h, run)
    checks = conformance(h, state)
    if state.get("ok") and all(c["status"] == GREEN for c in checks):
        ok, detail = ping(h, h.gateway, run)
        checks.append({"check": "gateway", "status": GREEN if ok else RED, "detail": f"{h.gateway}: {detail}"})
    worst = RED if any(c["status"] == RED for c in checks) else GREY if any(c["status"] == GREY for c in checks) else GREEN
    return {"device": h.name, "status": worst, "account": "docker exec", "checks": checks}


def reach(h, state: dict | None = None, run=subprocess.run) -> list[dict]:
    """Traffic checks beyond the conformance ones: a server reaches its gateway; a branch
    host reaches each VLAN's gateway from that VLAN's address and its names answer."""
    if is_dhcp(h):
        return dhcp.reach(h, state, run=run)
    ok, detail = ping(h, h.gateway, run)
    return [{"check": "gateway", "status": GREEN if ok else RED, "detail": f"{h.gateway}: {detail}"}]
