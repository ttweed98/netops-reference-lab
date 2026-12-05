"""DNS intent from Nautobot's DNS Models app, and what the name servers need from it
(design doc §5.3, §5.10).

    render   writes services/dns/rendered/<view>/ (git-ignored) for the BIND containers:
               zones.txt      one zone per line
               servers.txt    "primary <ip>" and "secondary <ip>" lines: the hidden primary
                              is the zone's SOA MNAME, the secondaries are its NS set
               db.<zone>      the first-start zone file: SOA, NS, and the A records of
                              name servers inside the zone (BIND refuses to load a zone
                              whose in-zone NS names have no address). Used only when the
                              primary has no copy of the zone yet; every other record
                              arrives later as a signed RFC 2136 update (orchestrator dns)

Every value comes from Nautobot. All zones of one view must share the same primary and
NS set (one set of servers per plane); anything else is refused.
"""

import ipaddress
from dataclasses import dataclass, field
from pathlib import Path

from executor.hosts import nautobot_get

ROOT = Path(__file__).resolve().parent.parent
RENDERED = ROOT / "services" / "dns" / "rendered"
API = "/api/plugins/dns"


class DNSIntentError(Exception):
    pass


@dataclass
class Zone:
    name: str
    ttl: int
    mname: str            # FQDN, no trailing dot
    rname: str            # mailbox as Nautobot stores it: hostmaster@zone
    refresh: int
    retry: int
    expire: int
    minimum: int
    ns: list[str] = field(default_factory=list)                  # FQDNs, no trailing dot
    a: dict[str, str] = field(default_factory=dict)              # relative name -> IPv4
    ptr: dict[str, str] = field(default_factory=dict)            # relative name -> FQDN

    def fqdn(self, rel: str) -> str:
        return self.name if rel in ("@", "") else f"{rel}.{self.name}"

    def relative(self, fqdn: str) -> str | None:
        """The name relative to this zone, or None when it is outside it."""
        if fqdn == self.name:
            return "@"
        return fqdn[: -len(self.name) - 1] if fqdn.endswith("." + self.name) else None


def _all(get, path: str, params: dict) -> list[dict]:
    return get(path, {**params, "limit": 1000})["results"]


def zones(view: str, get=nautobot_get) -> list[Zone]:
    """Every zone of one DNS view, with its NS, A and PTR records."""
    views = _all(get, f"{API}/dns-views/", {"name": view})
    if not views:
        raise DNSIntentError(f"DNS view {view} is not in Nautobot")
    out = []
    for z in sorted(_all(get, f"{API}/dns-zones/", {"dns_view": views[0]["id"]}), key=lambda z: z["name"]):
        zone = Zone(name=z["name"], ttl=z["ttl"], mname=z["soa_mname"].rstrip("."), rname=z["soa_rname"],
                    refresh=z["soa_refresh"], retry=z["soa_retry"], expire=z["soa_expire"], minimum=z["soa_minimum"])
        zone.ns = sorted(r["server"].rstrip(".") for r in _all(get, f"{API}/ns-records/", {"zone": z["id"]})
                         if r["name"] in ("@", ""))
        for r in _all(get, f"{API}/a-records/", {"zone": z["id"], "depth": 1}):
            zone.a[r["name"]] = str(ipaddress.ip_interface(r["ip_address"]["address"]).ip)
        for r in _all(get, f"{API}/ptr-records/", {"zone": z["id"]}):
            zone.ptr[r["name"]] = r["ptrdname"].rstrip(".")
        out.append(zone)
    if not out:
        raise DNSIntentError(f"DNS view {view} has no zones in Nautobot")
    return out


def address_of(fqdn: str, all_zones: list[Zone]) -> str:
    for z in all_zones:
        rel = z.relative(fqdn)
        if rel is not None and rel in z.a:
            return z.a[rel]
    raise DNSIntentError(f"{fqdn} has no A record in this view")


def servers(all_zones: list[Zone]) -> dict:
    """The view's one primary (SOA MNAME) and its secondaries (the NS set)."""
    mnames = {z.mname for z in all_zones}
    ns_sets = {tuple(z.ns) for z in all_zones}
    if len(mnames) != 1 or len(ns_sets) != 1:
        raise DNSIntentError(f"zones of one view must share one primary and one NS set: {mnames}, {ns_sets}")
    mname, ns = mnames.pop(), list(ns_sets.pop())
    if not ns:
        raise DNSIntentError("the zones have no NS records")
    if mname in ns:
        raise DNSIntentError(f"the hidden primary {mname} must not be in the NS set (NIST SP 800-81r3 §2.3.2)")
    return {"primary": (mname, address_of(mname, all_zones)),
            "secondaries": [(n, address_of(n, all_zones)) for n in ns]}


def mailbox(rname: str) -> str:
    """hostmaster@mgmt.netops.internal -> hostmaster.mgmt.netops.internal. (RFC 1035 §3.3.13)"""
    if "@" not in rname:
        return rname.rstrip(".") + "."
    local, domain = rname.split("@", 1)
    return local.replace(".", "\\.") + "." + domain.rstrip(".") + "."


def bootstrap(zone: Zone) -> str:
    """The first-start zone file: SOA, NS, and the addresses of in-zone name servers."""
    lines = [f"; {zone.name}: first-start zone written by `python -m executor dns render` from Nautobot.",
             "; Used only when the hidden primary has no copy yet; records arrive as RFC 2136 updates.",
             f"$ORIGIN {zone.name}.", f"$TTL {zone.ttl}",
             f"@ IN SOA {zone.mname}. {mailbox(zone.rname)} ( 1 {zone.refresh} {zone.retry} {zone.expire} "
             f"{zone.minimum} )"]
    lines += [f"@ IN NS {n}." for n in zone.ns]
    for n in zone.ns:
        rel = zone.relative(n)
        if rel is not None:
            if rel not in zone.a:
                raise DNSIntentError(f"{zone.name}: name server {n} is inside the zone but has no A record")
            lines.append(f"{rel} IN A {zone.a[rel]}")
    return "\n".join(lines) + "\n"


def render(view: str, get=nautobot_get, out_root: Path = RENDERED) -> dict:
    """Write the rendered files for one view. Returns what was written, for the report."""
    all_zones = zones(view, get)
    srv = servers(all_zones)
    out = out_root / view
    out.mkdir(parents=True, exist_ok=True)
    files = {"zones.txt": "".join(f"{z.name}\n" for z in all_zones),
             "servers.txt": f"primary {srv['primary'][1]}\n" + "".join(f"secondary {ip}\n" for _, ip in srv["secondaries"])}
    for z in all_zones:
        files[f"db.{z.name}"] = bootstrap(z)
    for name, text in files.items():
        (out / name).write_text(text)
    return {"device": f"dns view {view}", "status": "green", "account": "nautobot read",
            "checks": [{"check": "rendered", "status": "green",
                        "detail": f"{len(all_zones)} zones, primary {srv['primary'][0]} {srv['primary'][1]}, "
                                  f"secondaries {', '.join(f'{n} {ip}' for n, ip in srv['secondaries'])}"}],
            "actions": [f"wrote {out / n}" for n in files]}
