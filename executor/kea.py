"""Kea DHCPv4 intent from Nautobot, and the two HA servers' configuration (design doc §5.11).

    render   writes services/kea/rendered/ (git-ignored) for the Kea containers:
               kea-dhcp4-<server>.json   the whole kea-dhcp4 configuration of one HA
                                         server; the two differ only in
                                         this-server-name and their own API address
               kea-dhcp-ddns-<server>.json  that server's D2 (docs/02 §5.12): name-change
                                         requests from its own kea-dhcp4 on 127.0.0.1
                                         only, RFC 2136 updates to the data plane's
                                         hidden primary signed with its own TSIG key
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
  DDNS          lab-services dhcp.ddns (docs/02 §5.12): the server names every client
                (ddns-replace-client-name always), never the client. A reserved client
                is named from Nautobot, <interface>.<device> with the interface's dots as
                hyphens (eth1.10 on br1-host-01: eth1-10.br1-host-01.<forward zone>); a
                pool client gets <generated_prefix>-<a>-<b>-<c>-<d>.<pool_subdomain>.<zone>.
                TTL dhcp.ddns.ttl_seconds; RFC 4703 conflict resolution (DHCID)
  DDNS owners   ddns_ownership(): the names D2 may write, per zone of the data view:
                each reserved device's subdomain and the pool subdomain (forward), each
                relayed /24's reverse domain (reverse), minus Nautobot's own names inside
                them (a gateway's PTR). executor.dns renders BIND's update-policy from it
                and orchestrator dns leaves those names alone (one owner per name)

Anything missing or inconsistent stops the render with the reason; nothing is guessed.
"""

import ipaddress
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from executor.hosts import nautobot_get

ROOT = Path(__file__).resolve().parent.parent
RENDERED = ROOT / "services" / "kea" / "rendered"

API_PORT = 8004          # the executor's API listener, on each server's management address
HA_PORT = 8005           # the HA peers' dedicated listener, on the data plane (a different port, Kea ARM HA+MT)
DATA_IFACE = "eth1"
DDNS_VIEW = "data"       # DHCP lives on the data plane; its names go into this DNS view
D2_PORT = 53001          # kea-dhcp4 -> its own D2, on 127.0.0.1 only (name-change requests carry no signature)
D2_SECRET_FILE = "/run/kea-ddns/tsig.secret"   # written at start by services/kea/d2-entrypoint.sh (tmpfs)
LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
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
    hosts: list[tuple[str, str, str]] = field(default_factory=list)   # (device, interface, address)


def _all(get, path: str, params: dict) -> list[dict]:
    return get(path, {**params, "limit": 1000})["results"]


def _ipv4(iface: dict) -> list[str]:
    return [a["address"] for a in iface.get("ip_addresses") or []
            if ipaddress.ip_interface(a["address"]).version == 4]


def ddns_key_name(server: str) -> str:
    """The TSIG key one server's D2 signs with; also its Vault path under lab/dns/."""
    return f"{DDNS_VIEW}-ddns-{server}"


def host_name(device: str, iface: str) -> str:
    """A reserved client's name relative to the forward zone: <interface>.<device>, the
    interface's dots as hyphens (a dot can't sit inside a label)."""
    first = iface.lower().replace(".", "-")
    for lab in (first, device):
        if not LABEL.match(lab):
            raise KeaIntentError(f"{device} {iface}: {lab!r} is not a DNS label (RFC 1035 2.3.1)")
    return f"{first}.{device}"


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
    ddns = dhcp.get("ddns") or {}
    if not (isinstance(ddns.get("ttl_seconds"), int) and ddns.get("pool_subdomain") and ddns.get("generated_prefix")):
        raise KeaIntentError("lab-services dhcp.ddns needs ttl_seconds, pool_subdomain and generated_prefix")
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
                s.hosts.append((dev, i["name"], str(ip.ip)))
    ids = [s.id for s in out.values()]
    if len(ids) != len(set(ids)):
        raise KeaIntentError("two subnets share one subnet ID")
    for s in out.values():
        s.reservations.sort(key=lambda r: ipaddress.ip_address(r["ip-address"]))
    return sorted(out.values(), key=lambda s: s.id)


def dns_options(get=nautobot_get, zones=None) -> tuple[list[str], str]:
    """(DNS server addresses, domain) from the data-plane DNS view."""
    from executor import dns
    zs = zones if zones is not None else dns.zones(DDNS_VIEW, get)
    srv = dns.servers(zs)
    forward = [z.name for z in zs if not z.name.endswith(".in-addr.arpa")]
    if len(forward) != 1:
        raise KeaIntentError(f"the data view needs exactly one forward zone, it has {forward}")
    return [ip for _, ip in srv["secondaries"]], forward[0]


def reverse_domain(network: str) -> str:
    """10.1.10.0/24 -> 10.1.10.in-addr.arpa (the /24's reverse domain)."""
    o = ipaddress.ip_network(network).network_address.packed
    return f"{o[2]}.{o[1]}.{o[0]}.in-addr.arpa"


def ownership(subs: list[Subnet], zones, domain: str, ddns: dict) -> dict:
    """Which names DDNS owns, per zone of the data view (docs/02 §5.12):
    {zone: {"subdomains": [...], "types": "A DHCID" | "PTR DHCID", "keep": [Nautobot names inside]}}.
    A forward subdomain must hold no Nautobot name (two owners); in a reverse /24 Nautobot's
    own names (the gateway's PTR) are kept for Nautobot."""
    from executor import dns
    by_name = {z.name: z for z in zones}
    nb = {z.name: {o for o, t, _ in dns.intended(z) if t in ("A", "PTR")} for z in zones}
    out: dict[str, dict] = {}

    def add(zone: str, sub: str, types: str):
        e = out.setdefault(zone, {"subdomains": [], "types": types, "keep": []})
        if sub not in e["subdomains"]:
            e["subdomains"].append(sub)
        inside = sorted(n for n in nb[zone] if n == sub or n.endswith("." + sub))
        e["keep"] = sorted(set(e["keep"]) | set(inside))
        return inside

    devices = sorted({dev for s in subs for dev, _, _ in s.hosts})
    for sub in [f"{d}.{domain}" for d in devices] + [f"{ddns['pool_subdomain']}.{domain}"]:
        inside = add(domain, sub, "A DHCID")
        if inside:
            raise KeaIntentError(f"{sub} would be written by DDNS but Nautobot holds {inside[0]}: one owner per name")
    for s in subs:
        rev = reverse_domain(s.network)
        zone = next((z for z in by_name if z.endswith(".in-addr.arpa") and (rev == z or rev.endswith("." + z))), None)
        if zone is None:
            raise KeaIntentError(f"{s.network}: no reverse zone of the {DDNS_VIEW} view holds {rev}")
        add(zone, rev, "PTR DHCID")
    for e in out.values():
        e["subdomains"].sort()
    return out


def ddns_ownership(get=nautobot_get, zones=None, host_intents=None) -> dict:
    """For executor.dns (BIND's update-policy) and orchestrator dns (names it leaves alone):
    {"keys": the D2 TSIG key names, "zones": ownership()}. Read from Nautobot each time."""
    from executor import hosts
    dhcp = dhcp_context(get)
    hi = host_intents if host_intents is not None else hosts.hosts(None, get)
    pair = servers(dhcp["relay"]["servers"], hi, get)
    subs = subnets(dhcp["relay"]["roles"], get)
    _, domain = dns_options(get, zones)
    from executor import dns
    zs = zones if zones is not None else dns.zones(DDNS_VIEW, get)
    return {"keys": [ddns_key_name(s.name) for s in pair], "zones": ownership(subs, zs, domain, dhcp["ddns"])}


def d2_config(me: Server, primary_ip: str, domain: str, reverse_zones: list[str]) -> dict:
    """kea-dhcp-ddns for one server: requests only from its own kea-dhcp4 on 127.0.0.1,
    every update to the data plane's hidden primary, signed with this server's key."""
    key = ddns_key_name(me.name)
    dom = lambda z: {"name": z + ".", "key-name": key, "dns-servers": [{"ip-address": primary_ip}]}  # noqa: E731
    return {"DhcpDdns": {
        "ip-address": "127.0.0.1",
        "port": D2_PORT,
        "dns-server-timeout": 1000,          # ms; dc-srv-02 reaches the primary across the cores
        "ncr-protocol": "UDP",
        "ncr-format": "JSON",
        "tsig-keys": [{"name": key, "algorithm": "HMAC-SHA256", "secret-file": D2_SECRET_FILE}],
        "forward-ddns": {"ddns-domains": [dom(domain)]},
        "reverse-ddns": {"ddns-domains": [dom(z) for z in reverse_zones]},
        "loggers": [{"name": "kea-dhcp-ddns", "output-options": [{"output": "stdout"}], "severity": "INFO"}],
    }}


def config(me: Server, pair: list[Server], subs: list[Subnet], dns_servers: list[str], domain: str,
           lease: int, ddns: dict) -> dict:
    """The kea-dhcp4 configuration for one server of the pair."""
    for s in subs:
        named = {(ip): host_name(dev, iface) for dev, iface, ip in s.hosts}
        for r in s.reservations:
            # Ends in a dot: Kea uses it as it is and never appends the pool subdomain
            r["hostname"] = f"{named[r['ip-address']]}.{domain}."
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
        # Keep each lease's relay-agent information (option 82: circuit ID, remote ID) in its
        # user-context, readable with lease4-get: the proof that relays and DHCP snooping
        # insert option 82 (docs/02 §5.8, step g), and in Phase 7 which router and VLAN a
        # client came through
        "store-extended-info": True,
        # DDNS (docs/02 §5.12): the server names every client, the client never does;
        # requests go to this server's own D2 on 127.0.0.1
        "dhcp-ddns": {"enable-updates": True, "server-ip": "127.0.0.1", "server-port": D2_PORT,
                      "ncr-protocol": "UDP", "ncr-format": "JSON"},
        "ddns-send-updates": True,
        "ddns-override-client-update": True,
        "ddns-override-no-update": True,
        "ddns-replace-client-name": "always",
        "ddns-generated-prefix": ddns["generated_prefix"],
        "ddns-qualifying-suffix": f"{ddns['pool_subdomain']}.{domain}.",
        "ddns-update-on-renew": False,
        "ddns-conflict-resolution-mode": "check-with-dhcid",    # RFC 4703
        "ddns-ttl": ddns["ttl_seconds"],                         # NIST SP 800-81r3 §3.7.1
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
    from executor import dns
    zs = zones if zones is not None else dns.zones(DDNS_VIEW, get)
    owned = ownership(subs, zs, domain, dhcp["ddns"])
    primary_ip = dns.servers(zs)["primary"][1]
    reverse = sorted(z for z in owned if z != domain)
    out.mkdir(parents=True, exist_ok=True)
    files = {f"kea-dhcp4-{s.name}.json": json.dumps(config(s, pair, subs, dns_servers, domain,
                                                           dhcp["lease_seconds"], dhcp["ddns"]), indent=2) + "\n"
             for s in pair}
    files |= {f"kea-dhcp-ddns-{s.name}.json": json.dumps(d2_config(s, primary_ip, domain, reverse), indent=2) + "\n"
              for s in pair}
    files["servers.txt"] = "".join(f"{s.role} {s.name} {s.data_ip} {s.mgmt_ip}\n" for s in pair)
    for name, text in files.items():
        (out / name).write_text(text)
    nres = sum(len(s.reservations) for s in subs)
    return {"device": "kea", "status": "green", "account": "nautobot read",
            "checks": [{"check": "rendered", "status": "green",
                        "detail": f"{len(subs)} subnets, {nres} reservations; primary {pair[0].name} "
                                  f"{pair[0].data_ip}, standby {pair[1].name} {pair[1].data_ip}; DNS "
                                  f"{', '.join(dns_servers)}, domain {domain}, lease {dhcp['lease_seconds']} s"},
                       {"check": "DDNS", "status": "green",
                        "detail": f"D2 per server to {primary_ip}, keys {', '.join(ddns_key_name(s.name) for s in pair)}, "
                                  f"TTL {dhcp['ddns']['ttl_seconds']} s; owns "
                                  + "; ".join(f"{z}: {len(e['subdomains'])}" for z, e in sorted(owned.items()))}],
            "actions": [f"wrote {out / n}" for n in files]}
