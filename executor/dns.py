"""DNS intent from Nautobot's DNS Models app, and what the name servers need from it
(design doc §5.3, §5.10).

    publish  (called by orchestrator/dns.py, never on its own) reads the live zone from
             the hidden primary by a zone transfer signed with the executor's TSIG key,
             works out what differs from Nautobot for the record types Nautobot owns
             here (A, PTR and the apex NS set), and sends one RFC 2136 update per zone
             signed with the same key. Other record types found in a zone are left
             alone and reported. The SOA is BIND's (it raises the serial on each update).

    render   writes services/dns/rendered/<view>/ (git-ignored) for the BIND containers:
               zones.txt      one zone per line
               servers.txt    "primary <ip>" and "secondary <ip>" lines: the hidden primary
                              is the zone's SOA MNAME, the secondaries are its NS set
               db.<zone>      the first-start zone file: SOA, NS, and the A records of
                              name servers inside the zone (BIND refuses to load a zone
                              whose in-zone NS names have no address). Used only when the
                              primary has no copy of the zone yet; every other record
                              arrives later as a signed RFC 2136 update (orchestrator dns)
             data view only (DHCP lives there; docs/02 §5.12):
               ddns-keys.txt  the D2 TSIG key names, one per line: the primary loads them
               policy.<zone>  the update-policy rules for the names Kea DDNS owns in that
                              zone, placed before the executor's own grant (first match
                              wins): the executor may not touch them, the D2 keys may
                              touch only them (A or PTR, and DHCID), and Nautobot's own
                              names inside them stay Nautobot's

DDNS ownership (executor.kea.ownership): a live record whose owner lies in a DDNS
subdomain and is not one of Nautobot's names is DDNS's. read_live sets it aside, so
orchestrator dns neither deletes nor reports it as an unknown record.

Every value comes from Nautobot. All zones of one view must share the same primary and
NS set (one set of servers per plane); anything else is refused.
"""

import ipaddress
from dataclasses import dataclass, field
from pathlib import Path

import dns.message
import dns.query
import dns.rcode
import dns.rdatatype
import dns.tsig
import dns.update
import dns.zone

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


def control_addresses(srv: dict, get=nautobot_get) -> dict:
    """Where the executor reaches each name server: its device's management address in
    Nautobot when the name server is a device (data plane: dc-ns-01, dc-srv-01/02, which
    the lab host can't reach on the data plane), else the address DNS intent gives it
    (management plane: services such as ns-mgmt-01). Same shape as servers()."""
    def ctrl(fqdn: str, ip: str) -> str:
        rows = get("/api/dcim/devices/", {"name": fqdn.split(".")[0], "depth": 1})["results"]
        mgmt = (rows[0].get("primary_ip4") or {}).get("address") if rows else None
        return str(ipaddress.ip_interface(mgmt).ip) if mgmt else ip
    return {"primary": (srv["primary"][0], ctrl(*srv["primary"])),
            "secondaries": [(n, ctrl(n, ip)) for n, ip in srv["secondaries"]]}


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


def executor_key_name(view: str) -> str:
    return f"{view}-executor"


def ddns_ownership(view: str, get=nautobot_get, zones_=None) -> dict:
    """{"keys": [...], "zones": {zone: {"subdomains", "types", "keep"}}} for the DHCP view,
    empty for any other. Refused (never guessed) when Kea's intent can't be read: without
    it orchestrator dns would take DDNS names for stray records and delete them."""
    from executor import kea
    if view != kea.DDNS_VIEW:
        return {"keys": [], "zones": {}}
    try:
        return kea.ddns_ownership(get, zones=zones_)
    except kea.KeaIntentError as err:
        raise DNSIntentError(f"DDNS ownership (Kea intent): {err}") from err


def ddns_owned(owner: str, entry: dict | None) -> bool:
    """True when DDNS owns this name: inside one of its subdomains and not Nautobot's."""
    if not entry or owner in entry["keep"]:
        return False
    return any(owner == sub or owner.endswith("." + sub) for sub in entry["subdomains"])


def policy_lines(entry: dict, ddns_keys: list[str], exe_key: str) -> list[str]:
    """update-policy rules for one zone's DDNS names, in order (BIND: first match wins)."""
    lines = []
    for sub in entry["subdomains"]:
        keep = [n for n in entry["keep"] if n == sub or n.endswith("." + sub)]
        lines += [f"grant {exe_key} name {n}. ANY;" for n in keep]           # Nautobot's, inside
        lines.append(f"deny {exe_key} subdomain {sub}. ANY;")                # the rest is DDNS's
        lines += [f"deny {k} name {n}. ANY;" for n in keep for k in ddns_keys]
        lines += [f"grant {k} subdomain {sub}. {entry['types']};" for k in ddns_keys]
    return lines


def render(view: str, get=nautobot_get, out_root: Path = RENDERED) -> dict:
    """Write the rendered files for one view. Returns what was written, for the report."""
    all_zones = zones(view, get)
    srv = servers(all_zones)
    owned = ddns_ownership(view, get, all_zones)
    out = out_root / view
    out.mkdir(parents=True, exist_ok=True)
    for old in list(out.glob("policy.*")) + list(out.glob("ddns-keys.txt")):
        old.unlink()                     # nothing stale: only what intent holds now
    files = {"zones.txt": "".join(f"{z.name}\n" for z in all_zones),
             "servers.txt": f"primary {srv['primary'][1]}\n" + "".join(f"secondary {ip}\n" for _, ip in srv["secondaries"])}
    for z in all_zones:
        files[f"db.{z.name}"] = bootstrap(z)
    unknown = sorted(set(owned["zones"]) - {z.name for z in all_zones})
    if unknown:
        raise DNSIntentError(f"DDNS owns names in zones this view doesn't have: {unknown}")
    if owned["keys"]:
        files["ddns-keys.txt"] = "".join(f"{k}\n" for k in owned["keys"])
        for name, entry in owned["zones"].items():
            files[f"policy.{name}"] = "\n".join(policy_lines(entry, owned["keys"], executor_key_name(view))) + "\n"
    for name, text in files.items():
        (out / name).write_text(text)
    checks = [{"check": "rendered", "status": "green",
               "detail": f"{len(all_zones)} zones, primary {srv['primary'][0]} {srv['primary'][1]}, "
                         f"secondaries {', '.join(f'{n} {ip}' for n, ip in srv['secondaries'])}"}]
    if owned["keys"]:
        checks.append({"check": "DDNS update-policy", "status": "green",
                       "detail": f"keys {', '.join(owned['keys'])}; "
                                 + "; ".join(f"{z}: {len(e['subdomains'])} subdomains, {len(e['keep'])} kept for Nautobot"
                                             for z, e in sorted(owned["zones"].items()))})
    return {"device": f"dns view {view}", "status": "green", "account": "nautobot read",
            "checks": checks, "actions": [f"wrote {out / n}" for n in files]}


# ---------------------------------------------------------------- publishing (RFC 2136)

MANAGED = ("A", "NS", "PTR")
TIMEOUT_S = 5


def tsig_key(view: str, read=None) -> dns.tsig.Key:
    """The executor's TSIG key for one plane, from Vault (policy: only its own key)."""
    if read is None:
        from executor.vault import read_secret as read
    k = read(f"lab/dns/{view}-executor")
    if k.get("algorithm") != "hmac-sha256":
        raise DNSIntentError(f"lab/dns/{view}-executor: algorithm {k.get('algorithm')}, expected hmac-sha256")
    return dns.tsig.Key(k["name"], k["secret"], algorithm=dns.tsig.HMAC_SHA256)


def intended(zone: Zone) -> set[tuple[str, str, str]]:
    """(owner FQDN, type, value) for every record Nautobot holds in this zone."""
    out = {(zone.name, "NS", f"{n}.") for n in zone.ns}
    out |= {(zone.fqdn(rel), "A", ip) for rel, ip in zone.a.items()}
    out |= {(zone.fqdn(rel), "PTR", f"{target}.") for rel, target in zone.ptr.items()}
    return out


def read_live(zone_name: str, primary: str, key, xfr=None, owned: dict | None = None) -> dict:
    """The zone as the hidden primary holds it: managed records, serial, anything else, and
    the records DDNS owns (owned: this zone's ownership entry), which are set aside."""
    xfr = xfr or (lambda: dns.zone.from_xfr(
        dns.query.xfr(primary, zone_name, keyring=key, relativize=False, timeout=TIMEOUT_S, lifetime=30),
        relativize=False))
    z = xfr()
    records, other, ddns, serial = set(), [], 0, None
    for name, ttl, rdata in z.iterate_rdatas():
        owner, rtype = name.to_text().rstrip("."), dns.rdatatype.to_text(rdata.rdtype)
        if rtype == "SOA":
            serial = rdata.serial
        elif ddns_owned(owner, owned):
            ddns += 1
        elif rtype in MANAGED:
            records.add((owner, rtype, rdata.to_text()))
        else:
            other.append(f"{owner} {rtype} {rdata.to_text()}")
    return {"records": records, "serial": serial, "other": sorted(other), "ddns": ddns}


def diff(want: set, have: set) -> dict:
    """What one update must add and delete so the live managed records equal intent."""
    return {"add": sorted(want - have), "delete": sorted(have - want)}


def send_update(zone_name: str, primary: str, key, ttl: int, add: list, delete: list, send=None) -> tuple[bool, str]:
    """One signed RFC 2136 update for one zone: deletes, then adds. (ok, response code)."""
    msg = dns.update.UpdateMessage(zone_name + ".", keyring=key)
    for owner, rtype, value in delete:
        msg.delete(owner + ".", rtype, value)
    for owner, rtype, value in add:
        msg.add(owner + ".", ttl, rtype, value)
    resp = (send or (lambda m: dns.query.tcp(m, primary, timeout=TIMEOUT_S)))(msg)
    rcode = dns.rcode.to_text(resp.rcode())
    return rcode == "NOERROR", rcode


def answers(server: str, owner: str, rtype: str, ask=None) -> set[str] | None:
    """What one server answers for one name and type. None when it does not answer at all."""
    q = dns.message.make_query(owner + ".", rtype)
    try:
        resp = (ask or (lambda m: dns.query.udp(m, server, timeout=2)))(q)
    except Exception:  # timeout or unreachable: unknown, never an empty (green) answer
        return None
    if dns.rcode.to_text(resp.rcode()) not in ("NOERROR", "NXDOMAIN"):
        return None
    return {r.to_text() for rrset in resp.answer for r in rrset if dns.rdatatype.to_text(r.rdtype) == rtype}


def serial_at(server: str, zone_name: str, ask=None) -> int | None:
    vals = answers(server, zone_name, "SOA", ask)
    return int(next(iter(vals)).split()[2]) if vals else None
