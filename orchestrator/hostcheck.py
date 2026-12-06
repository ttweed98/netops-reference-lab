"""The hosts behind a router, checked while its commit is pending (docs/02 §5.16, h6, P1-P2).

A push must prove that what hangs off the router still works before the orchestrator
confirms; otherwise EOS's timer rolls the commit back. From the same intent the config was
rendered from (SoTAgg: each switch port's cabled device and its role):

  P1  every device cabled to an edge port (layer2.edge_peer_roles: DC servers, branch
      hosts) holds its data-plane intent and reaches its gateway, through the executor's
      own host checks (executor hosts --check): a DC server its address, route and gateway;
      a branch host its lease on every VLAN, each gateway from that VLAN's address, its
      names on both data-plane secondaries
  P2  on a router that runs 802.1X (dot1x.enabled and its role in dot1x.roles), on every
      port whose peer's role is in dot1x.port_peer_roles: the host's supplicant is
      AUTHENTICATED and the router's "Port status" on that port is Authorized
      (`show dot1x interface <port> details`, cEOS 4.34.0F wording, h5)

All of these block, and unknown is never green: a host or port that cannot be read is
grey. The orchestrator itself touches nothing: the reads are the executor's (docker exec
on the host containers; eAPI through the executor client for the router).
"""

import re

from executor.accounts import Phase
from executor.precheck import GREEN, GREY, RED

PORT_STATUS = re.compile(r"^\s*Port status:\s*(\S+)", re.M | re.I)


def _c(name, status, detail):
    return {"check": name, "status": status, "detail": detail, "blocking": True}


def attached(sot: dict) -> list[tuple[str, str, str]]:
    """(router port, device, role) for every switch port cabled to an edge device."""
    edge = set(((sot.get("config_context") or {}).get("layer2") or {}).get("edge_peer_roles") or [])
    out = []
    for i in sot.get("interfaces") or []:
        peer = ((i.get("connected_interface") or {}).get("device")) or {}
        role = (peer.get("role") or {}).get("name")
        if i.get("mode") and peer.get("name") and role in edge:
            out.append((i["name"], peer["name"], role))
    return out


def dot1x_ports(sot: dict, edge: list[tuple[str, str, str]]) -> dict[str, str]:
    """{router port: host} where this router enforces 802.1X (P2); empty when it does not."""
    d = (sot.get("config_context") or {}).get("dot1x") or {}
    role = (sot.get("role") or {}).get("name")
    if not d.get("enabled") or role not in (d.get("roles") or []):
        return {}
    return {port: name for port, name, r in edge if r in (d.get("port_peer_roles") or [])}


def port_status(text: str) -> str:
    m = PORT_STATUS.search(text or "")
    return m.group(1).lower() if m else "none"


class Executor:
    """The executor's host reads (the same code as `executor hosts --check` and
    `executor supplicants --check`)."""

    def intent(self, name):
        from executor import hosts
        return hosts.hosts([name])[0]

    def host_checks(self, h) -> list[dict]:
        from executor import dhcp_hosts, hosts
        st = hosts.read_state(h)
        if not st.get("ok"):
            return [_c("read", GREY, st.get("error", "unreadable"))]
        checks = hosts.conformance(h, st)
        if hosts.is_dhcp(h):
            checks += dhcp_hosts.reach(h, st)
        else:
            ok, detail = hosts.ping(h, h.gateway)
            checks.append({"check": "reaches gateway", "status": GREEN if ok else RED,
                           "detail": f"{h.gateway}: {detail}"})
        return checks

    def supplicant(self, name) -> dict:
        from executor import supplicants
        st = supplicants.read_state(supplicants.Supplicant(name))
        if not st.get("ok"):
            return {"pae": None, "error": st.get("error", "unreadable")}
        return {"pae": (st.get("wpa") or {}).get("Supplicant PAE state"), "running": st.get("wpa_running")}


def prepare(sot: dict, reader) -> dict:
    """Once per verification: the attached devices, their intents (or why not), the 802.1X ports."""
    edge = attached(sot)
    intents = {}
    for _, name, _ in edge:
        try:
            intents[name] = reader.intent(name)
        except Exception as err:     # Nautobot unreachable, intent incomplete: unknown, never green
            intents[name] = err
    return {"edge": edge, "intents": intents, "dot1x": dot1x_ports(sot, edge)}


def checks(client, ctx: dict, reader) -> list[dict]:
    out = []
    for port, name, role in ctx["edge"]:
        h = ctx["intents"][name]
        if isinstance(h, Exception):
            out.append(_c(f"{name} intent", GREY, f"{type(h).__name__}: {h}"))
            continue
        try:
            own = reader.host_checks(h)
        except Exception as err:
            own = [_c("read", GREY, f"{type(err).__name__}: {err}")]
        out += [{**x, "check": f"{name} {x['check']}", "blocking": True} for x in own]
    for port, name in ctx["dot1x"].items():
        s = reader.supplicant(name)
        pae = s.get("pae")
        out.append(_c(f"{name} 802.1X supplicant", GREEN if pae == "AUTHENTICATED" else (GREY if s.get("error") else RED),
                      s.get("error") or f"PAE {pae}"))
        r = client.collect(Phase.PENDING, [f"show dot1x interface {port} details"], "text")
        if not r.get("ok"):
            out.append(_c(f"{port} 802.1X port", GREY, f"could not read: {r.get('error')}"))
            continue
        state = port_status(r["results"][0].get("output", ""))
        out.append(_c(f"{port} 802.1X port", GREEN if state == "authorized" else RED,
                      f"Port status {state} ({name})"))
    return out
