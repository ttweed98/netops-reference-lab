"""The RADIUS servers' intent from Nautobot (docs/02 §5.16, R3 and R4).

    uv run python -m executor radius render

Writes two files to services/radius/rendered/ (git-ignored), read by both servers at start
(services/radius/radiusd.conf includes them):

  clients.conf   RADIUS/TLS clients: every router (platform arista_eos) at its management
                 address, short name = the device name. radiusd.conf's check_radsec_client
                 then requires the router's certificate to name <shortname>.mgmt.netops.internal,
                 so a router certificate is good only from that router's own address.
  hosts.conf     policy known_host: the EAP identities allowed, one per Nautobot device with
                 role "host" (<name>.netops.internal, the name in its 802.1X certificate);
                 any other identity is rejected before the TLS exchange starts.

Nautobot is the only source; nothing is typed. Every name and address is checked before it
is written, so a bad value in Nautobot cannot become FreeRADIUS configuration.
"""

import ipaddress
import re
from pathlib import Path

from executor import hosts as host_intent
from executor import inventory

ROOT = Path(__file__).resolve().parent.parent
RENDERED = ROOT / "services" / "radius" / "rendered"
HOST_DOMAIN = "netops.internal"     # the hosts' 802.1X certificate names (pki_8021x role host-8021x)
HOST_ROLE = "host"
NAME = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")   # one DNS label


class RadiusIntentError(Exception):
    pass


def _name(value: str, what: str) -> str:
    if not NAME.match(value or ""):
        raise RadiusIntentError(f"{what} {value!r} is not a plain lower-case DNS label")
    return value


def clients_conf(routers) -> str:
    if not routers:
        raise RadiusIntentError("no routers in Nautobot: the servers would accept no client")
    seen = {}
    lines = ["# Rendered from Nautobot by 'python -m executor radius render' (docs/02 §5.16). Do not edit.",
             "# RADIUS/TLS clients: every router at its management address. Secret 'radsec' (RFC 6614).",
             "clients radsec {"]
    for r in sorted(routers, key=lambda r: r.name):
        name = _name(r.name, "router name")
        ip = str(ipaddress.IPv4Address(r.ip))
        if ip in seen:
            raise RadiusIntentError(f"{name} and {seen[ip]} share the management address {ip}")
        seen[ip] = name
        lines += [f"\tclient {name} {{", f"\t\tipaddr = {ip}", "\t\tproto = tls", "\t\tsecret = radsec",
                  f"\t\tshortname = {name}", "\t}"]
    lines.append("}")
    return "\n".join(lines) + "\n"


def hosts_conf(names: list[str]) -> str:
    if not names:
        raise RadiusIntentError(f"no devices with role {HOST_ROLE!r} in Nautobot: no host could pass 802.1X")
    lines = ["# Rendered from Nautobot by 'python -m executor radius render' (docs/02 §5.16). Do not edit.",
             f"# The EAP identities allowed: every device with role {HOST_ROLE!r}, as <name>.{HOST_DOMAIN}.",
             "known_host {", "\tswitch &User-Name {"]
    for n in sorted(names):
        ident = f"{_name(n, 'host name')}.{HOST_DOMAIN}"
        lines += [f'\t\tcase "{ident}" {{', "\t\t\tok", "\t\t}"]
    lines += ["\t\tcase {", "\t\t\tupdate reply {", '\t\t\t\t&Reply-Message := "not a host in Nautobot"',
              "\t\t\t}", "\t\t\treject", "\t\t}", "\t}", "}"]
    return "\n".join(lines) + "\n"


def render(routers_fn=inventory.routers, nodes_fn=host_intent.linux_nodes, out: Path = RENDERED) -> dict:
    """Write both files. Returns the evidence record."""
    routers = routers_fn()
    hosts = [name for name, role in nodes_fn() if role == HOST_ROLE]
    files = {"clients.conf": clients_conf(routers), "hosts.conf": hosts_conf(hosts)}
    out.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (out / name).write_text(text)
    return {"device": "radius", "status": "green", "account": "nautobot read",
            "checks": [{"check": "clients", "status": "green",
                        "detail": f"{len(routers)} routers: " + ", ".join(f"{r.name} {r.ip}" for r in sorted(routers, key=lambda r: r.name))},
                       {"check": "hosts", "status": "green",
                        "detail": f"{len(hosts)} hosts: " + ", ".join(f"{h}.{HOST_DOMAIN}" for h in sorted(hosts))}],
            "actions": [f"wrote {out / n}" for n in files]}
