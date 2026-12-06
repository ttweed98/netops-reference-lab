"""Kea DHCPv4 intent from Nautobot, and the two HA servers' configuration (design doc §5.11).

    render   writes services/kea/rendered/ (git-ignored) for the Kea containers:
               kea-dhcp4-<server>.json   the whole kea-dhcp4 configuration of one HA
                                         server; the two differ only in
                                         this-server-name and their own API address
               servers.txt               "<role> <name> <data address> <management address>"
                                         per server, primary first
             No server is contacted. Secrets are not in these files: the TLS key, the
             certificates and the CA are fetched from Vault by the container at start,
             at the paths named below.

Every value comes from Nautobot (ADELL ch. 5: the IPAM owns scopes and allocations):

  servers       config context lab-services dhcp.relay.servers, the two addresses the
                routers relay to; the first is the HA primary, the second the standby.
                Each must be the eth1 address of a Linux device with role server
                (executor.hosts derives it), whose management address (primary IPv4)
                is where the executor reaches the API
  subnets       every routed VLAN interface (Vlan<vid>) of every router whose role is in
                dhcp.relay.roles: exactly the subnets whose gateways relay. Subnet ID
                site x 1000 + VLAN ID (10.<site>.<vid>.0/24, handover §3), stable, so
                lease files and HA always agree on which subnet is which
  router option the SVI's own address (never typed)
  pool          the Nautobot prefixes of type pool inside the subnet (at least one)
  reservations  every address a Linux device's interface holds inside the subnet, keyed
                by client identifier 00 + "<device>/<interface>" in ASCII (RFC 2132
                §9.14, type 0 = not a hardware address). containerlab gives nodes new
                MAC addresses at every redeploy; a name-based identifier survives it.
                Each must be outside the pool and not the gateway
  DNS servers   the data-plane DNS view's NS set (executor.dns), the two secondaries
  domain        the data-plane view's forward zone
  lease time    lab-services dhcp.lease_seconds (renew and rebind at Kea's 50 % / 87.5 %)

Anything missing or inconsistent stops the render with the reason; nothing is guessed.
"""

import ipaddress
import json
from dataclasses import dataclass, field
from pathlib import Path

from executor.hosts import nautobot_get

ROOT = Path(__file__).resolve().parent.parent
RENDERED = ROOT / "services" / "kea" / "rendered"

API_PORT = 8004          # the executor's API listener, on each server's management address
HA_PORT = 8005           # the HA peers' dedicated listener, on the data plane (a different port, Kea ARM HA+MT)
DATA_IFACE = "eth1"
# Written at start by services/kea/entrypoint.sh: the Kea CA (pki_kea, Vault), this server's
# certificate (memory only) and its key (kept on the volume, like the syslog receivers').
TLS = {"trust-anchor": "/run/kea/tls/kea-ca.pem",
       "cert-file": "/run/kea/tls/kea.crt",
       "key-file": "/var/lib/kea-tls/kea.key"}


class KeaIntentError(Exception):
    pass


@dataclass(frozen=True)
class Server:
    role: str           # primary | standby
    name: str
    data_ip: str
    mgmt_ip: str


@dataclass
class Subnet:
    id: int
    network: str
    router: str
    pools: list[str]
    label: str
    reservations: list[dict] = field(default_factory=list)


def _all(get, path: str, params: dict) -> list[dict]:
    return get(path, {**params, "limit": 1000})["results"]


def _ipv4(iface: dict) -> list[str]:
    return [a["address"] for a in iface.get("ip_addresses") or []
            if ipaddress.ip_interface(a["address"]).version == 4]


def client_id(device: str, iface: str) -> str:
    """00 + ASCII "<device>/<iface>", colon-separated hex, as Kea and udhcpc -x 0x3d: take it."""
    return ":".join(f"{b:02x}" for b in b"\x00" + f"{device}/{iface}".encode())


def dhcp_context(get=nautobot_get) -> dict:
    rows = _all(get, "/api/extras/config-contexts/", {"name": "lab-services"})
    if not rows:
        raise KeaIntentError("config context lab-services is not in Nautobot")
    dhcp = (rows[0].get("data") or {}).get("dhcp") or {}
    relay = dhcp.get("relay") or {}
    if len(relay.get("servers") or []) != 2 or not relay.get("roles"):
        raise KeaIntentError("lab-services dhcp.relay needs two servers and at least one role")
    if not isinstance(dhcp.get("lease_seconds"), int):
        raise KeaIntentError("lab-services dhcp.lease_seconds is missing")
    return dhcp


def servers(relay_servers: list[str], host_intents, get=nautobot_get) -> list[Server]:
    """The HA pair, in relay order: primary first. Each must be a server's eth1 address."""
    by_ip = {h.ip: h for h in host_intents}
    devices = {d["name"]: d for d in _all(get, "/api/dcim/devices/", {"depth": 1})}
    out = []
    for role, ip in zip(("primary", "standby"), relay_servers):
        h = by_ip.get(ip)
        if h is None:
            raise KeaIntentError(f"relay server {ip} is not the {DATA_IFACE} address of any server in Nautobot")
        mgmt = ((devices.get(h.name) or {}).get("primary_ip4") or {}).get("address")
        if not mgmt:
            raise KeaIntentError(f"{h.name} has no management address (primary IPv4) in Nautobot")
        out.append(Server(role=role, name=h.name, data_ip=ip, mgmt_ip=str(ipaddress.ip_interface(mgmt).ip)))
    if out[0].name == out[1].name:
        raise KeaIntentError(f"both relay servers are on {out[0].name}: an HA pair needs two servers")
    return out


def subnets(relay_roles: list[str], get=nautobot_get) -> list[Subnet]:
    devices = _all(get, "/api/dcim/devices/", {"depth": 1})
    routers = sorted(d["name"] for d in devices if (d.get("role") or {}).get("name") in relay_roles)
    linux = sorted(d["name"] for d in devices if (d.get("platform") or {}).get("name") == "linux")
    if not routers:
        raise KeaIntentError(f"no device in Nautobot has a relay role ({', '.join(relay_roles)})")

    out: dict[str, Subnet] = {}
    for r in routers:
        for i in _all(get, "/api/dcim/interfaces/", {"device": r, "depth": 1, "exclude_m2m": "false"}):
            if not i["name"].startswith("Vlan"):
                continue
            for addr in _ipv4(i):
                gw = ipaddress.ip_interface(addr)
                o = gw.ip.packed
                vid = int(i["name"][4:])
                if gw.network.prefixlen != 24 or o[0] != 10 or o[2] != vid:
                    raise KeaIntentError(f"{r} {i['name']} {gw}: not 10.<site>.<vid>.x/24 (handover §3)")
                net = str(gw.network)
                if net in out:
                    raise KeaIntentError(f"{net} has a gateway on two routers")
                pools = sorted(p["prefix"] for p in _all(get, "/api/ipam/prefixes/", {"within": net, "type": "pool"}))
                if not pools:
                    raise KeaIntentError(f"{net} ({r} {i['name']}) has no prefix of type pool in Nautobot")
                for p in pools:
                    if gw.ip in ipaddress.ip_network(p):
                        raise KeaIntentError(f"pool {p} holds the gateway {gw.ip}")
                out[net] = Subnet(id=o[1] * 1000 + vid, network=net, router=str(gw.ip), pools=pools,
                                  label=f"{r} {i['name']} {i.get('description') or ''}".strip())

    for dev in linux:
        for i in _all(get, "/api/dcim/interfaces/", {"device": dev, "depth": 1, "exclude_m2m": "false"}):
            for addr in _ipv4(i):
                ip = ipaddress.ip_interface(addr)
                s = out.get(str(ip.network))
                if s is None:
                    continue
                if str(ip.ip) == s.router:
                    raise KeaIntentError(f"{dev} {i['name']} holds the gateway address {ip.ip}")
                if any(ip.ip in ipaddress.ip_network(p) for p in s.pools):
                    raise KeaIntentError(f"{dev} {i['name']} {ip.ip} is inside a pool of {s.network}: "
                                         "reservations stay out of the pool")
                s.reservations.append({"client-id": client_id(dev, i["name"]), "ip-address": str(ip.ip),
                                       "user-context": {"nautobot": f"{dev} {i['name']}"}})
    ids = [s.id for s in out.values()]
    if len(ids) != len(set(ids)):
        raise KeaIntentError("two subnets share one subnet ID")
    for s in out.values():
        s.reservations.sort(key=lambda r: ipaddress.ip_address(r["ip-address"]))
    return sorted(out.values(), key=lambda s: s.id)


def dns_options(get=nautobot_get, zones=None) -> tuple[list[str], str]:
    """(DNS server addresses, domain) from the data-plane DNS view."""
    from executor import dns
    zs = zones if zones is not None else dns.zones("data", get)
    srv = dns.servers(zs)
    forward = [z.name for z in zs if not z.name.endswith(".in-addr.arpa")]
    if len(forward) != 1:
        raise KeaIntentError(f"the data view needs exactly one forward zone, it has {forward}")
    return [ip for _, ip in srv["secondaries"]], forward[0]


def config(me: Server, pair: list[Server], subs: list[Subnet], dns_servers: list[str], domain: str,
           lease: int) -> dict:
    """The kea-dhcp4 configuration for one server of the pair."""
    peers = [{"name": s.name, "url": f"https://{s.data_ip}:{HA_PORT}/", "role": s.role} for s in pair]
    return {"Dhcp4": {
        "interfaces-config": {"interfaces": [f"{DATA_IFACE}/{me.data_ip}"],
                              "dhcp-socket-type": "udp"},          # relayed traffic only (Kea ARM 9.2)
        "control-sockets": [{"socket-type": "https", "socket-address": me.mgmt_ip, "socket-port": API_PORT,
                             **TLS, "cert-required": True}],
        "lease-database": {"type": "memfile", "persist": True, "lfc-interval": 3600},
        "valid-lifetime": lease,
        "calculate-tee-times": True,
        "host-reservation-identifiers": ["client-id"],
        "reservations-out-of-pool": True,
        "option-data": [{"name": "domain-name-servers", "data": ", ".join(dns_servers)},
                        {"name": "domain-name", "data": domain}],
        "hooks-libraries": [
            {"library": "libdhcp_lease_cmds.so"},                  # HA needs it on both peers
            {"library": "libdhcp_ha.so", "parameters": {"high-availability": [{
                "this-server-name": me.name,
                "mode": "hot-standby",
                # Take over as soon as the partner stops answering heartbeats (after
                # max-response-delay), without first counting unanswered clients: the
                # default waits for more than 10 distinct clients, and this lab has 4
                # branch hosts, so the standby would never take over (docs/02 §5.11).
                "max-unacked-clients": 0,
                "multi-threading": {"enable-multi-threading": True, "http-dedicated-listener": True,
                                    "http-listener-threads": 0, "http-client-threads": 0},
                **TLS, "require-client-certs": True,
                "peers": peers}]}},
        ],
        "subnet4": [{"id": s.id, "subnet": s.network, "pools": [{"pool": p} for p in s.pools],
                     "option-data": [{"name": "routers", "data": s.router}],
                     "reservations": s.reservations,
                     "user-context": {"nautobot": s.label}} for s in subs],
        "loggers": [{"name": "kea-dhcp4", "output-options": [{"output": "stdout"}], "severity": "INFO"}],
    }}


def render(get=nautobot_get, out: Path = RENDERED, host_intents=None, zones=None) -> dict:
    """Write both servers' configurations. Returns the evidence record."""
    from executor import hosts
    dhcp = dhcp_context(get)
    hi = host_intents if host_intents is not None else hosts.hosts(None, get)
    pair = servers(dhcp["relay"]["servers"], hi, get)
    subs = subnets(dhcp["relay"]["roles"], get)
    dns_servers, domain = dns_options(get, zones)
    out.mkdir(parents=True, exist_ok=True)
    files = {f"kea-dhcp4-{s.name}.json": json.dumps(config(s, pair, subs, dns_servers, domain,
                                                           dhcp["lease_seconds"]), indent=2) + "\n"
             for s in pair}
    files["servers.txt"] = "".join(f"{s.role} {s.name} {s.data_ip} {s.mgmt_ip}\n" for s in pair)
    for name, text in files.items():
        (out / name).write_text(text)
    nres = sum(len(s.reservations) for s in subs)
    return {"device": "kea", "status": "green", "account": "nautobot read",
            "checks": [{"check": "rendered", "status": "green",
                        "detail": f"{len(subs)} subnets, {nres} reservations; primary {pair[0].name} "
                                  f"{pair[0].data_ip}, standby {pair[1].name} {pair[1].data_ip}; DNS "
                                  f"{', '.join(dns_servers)}, domain {domain}, lease {dhcp['lease_seconds']} s"}],
            "actions": [f"wrote {out / n}" for n in files]}
