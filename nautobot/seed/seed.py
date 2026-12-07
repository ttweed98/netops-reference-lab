"""Load the lab's intent into Nautobot.

Reads nautobot/seed/sites.yaml, derives every object from the site numbers
(rules in docs/01-topology.md), and creates whatever is missing in Nautobot.

Safe to run again: existing objects are left alone or corrected to match the
intent. Nothing is ever deleted.

BGP intent (docs/03-bgp-design.md, D1) goes into the Nautobot BGP Models app:
one autonomous system per site, one routing instance per router (router-id =
Loopback0), an ipv4_unicast address family on each, and one peering per
session (each branch to both cores, plus iBGP between the cores on Loopback0).
Endpoint roles key the settings BGP Models does not hold, which live in config
context. Route-map names are set per endpoint as import/export policy.
The Location's native asn field is kept empty on purpose: BGP Models is the
one owner of each ASN (Adell, ch. 5).

Secrets: Nautobot holds only references; the values stay in Vault (design doc
§4.2). Each Secret sits in a Secrets Group, because Golden Config's
render_secrets resolves secrets only by group name
(get_secret_by_secret_group_name). Groups: lab-tacacs, lab-ntp,
lab-local-account (the SHA-512 hash only; the cleartext is the executor's), and
one lab-bgp-as<ASN> per BGP peer AS, named the same as its Secret so the
template can take the group name from each peer endpoint's secret.
Every router also gets the device Secrets Group lab-backup (docs/06 B4): the read-only
svc-backup login, username and password, that Golden Config's backup job uses
(nautobot-plugin-nornir's CredentialsNautobotSecrets reads the device's own group).

DNS intent (docs/02 §5.3, §5.10) goes into the Nautobot DNS Models app. Lab services
(sites.yaml `services`) are loaded into IPAM first, because an A record points at a
Nautobot IP address. One named DNS view per plane (`mgmt`, `data`), each tied to its
prefixes. The management view holds mgmt.netops.internal and 255.10.in-addr.arpa: the
hidden primary is the SOA MNAME and never in the NS set (NIST SP 800-81r3 §2.3.2); every
device's management address and every service gets an A record and its PTR. The seed
creates the PTRs itself (auto-create off), so a rerun corrects them like everything else.
The SOA serial is BIND's (dynamic updates increment it); Nautobot's field stays 0.

Usage (from the repo's top folder):
    uv run python nautobot/seed/seed.py --plan   # show the derived intent, touch nothing
    uv run python nautobot/seed/seed.py          # load it into Nautobot

Connection: NAUTOBOT_URL (default http://localhost:8080) and the API token from
NAUTOBOT_TOKEN, or else NAUTOBOT_SUPERUSER_API_TOKEN in nautobot/.env.
"""

import argparse
import ipaddress
import os
import sys
from pathlib import Path

import pynautobot
import yaml
from pynautobot.core.response import Record

SEED_DIR = Path(__file__).resolve().parent
SITES_FILE = SEED_DIR / "sites.yaml"
ENV_FILE = SEED_DIR.parent / ".env"

MGMT_PREFIX = "10.255.0.0/16"
MGMT_VRF = "MGMT"
CORES = ["dc-core-01", "dc-core-02"]
MAX_BRANCH_PORT = 5  # core Ethernet1-5 are cabled to br1-br5
AFI = "ipv4_unicast"

# Endpoint roles (docs/03 §7): config context keys the per-role BGP settings
# (maximum-routes, GTSM, BFD, communities) by these names.
ROLE_BRANCH_UPLINK = "bgp-branch-uplink"   # branch side of a branch<->core session
ROLE_CORE_DOWNLINK = "bgp-core-downlink"   # core side of a branch<->core session
ROLE_CORE_IBGP = "bgp-core-ibgp"           # either side of the core<->core session

# One MD5 key per peer AS (docs/03 §5): a Nautobot Secret pointing at Vault
# secret/lab/bgp/as<ASN>, field "password". Both ends of a session use the same one.
BGP_SECRET_PATH = "lab/bgp/as{asn}"
BGP_SECRET_NAME = "lab-bgp-as{asn}"   # also the name of its Secrets Group
BGP_SECRET_TYPE = "password"

# Secrets that render into every router's config (config context lab-services
# names the groups). Vault fields are the ones services/vault/load-secrets.sh
# writes; Nautobot's AppRole may read exactly these paths (policies/nautobot.hcl).
#   (group, secret, Vault path, Vault field, secret type)
SERVICE_SECRETS = [
    ("lab-tacacs",        "lab-tacacs-key",         "lab/aaa/tacacs",     "key",    "key"),
    ("lab-ntp",           "lab-ntp-key",            "lab/ntp",            "key",    "key"),
    ("lab-local-account", "lab-local-account-hash", "lab/aaa/local-hash", "sha512", "secret"),
]
ACCESS_TYPE = "Generic"  # Golden Config's render_secrets default

# The login Golden Config's backup job uses on every router (docs/06 B3, B4): the
# read-only account svc-backup. Set as each router's device Secrets Group; never on
# hosts or servers. Nautobot's AppRole may read this one account (policies/nautobot.hcl).
#   (secret, Vault path, Vault field, secret type)
BACKUP_GROUP = "lab-backup"
BACKUP_SECRETS = [
    ("lab-backup-username", "lab/aaa/accounts/svc-backup", "username", "username"),
    ("lab-backup-password", "lab/aaa/accounts/svc-backup", "password", "password"),
]


# --------------------------------------------------------------------------
# 1. Derive the intent from sites.yaml (pure data, no Nautobot involved)
# --------------------------------------------------------------------------


def iface(device, name, **kw):
    """One intended interface. Keys left out are not managed."""
    return {"device": device, "name": name, "ips": [], **kw}


def derive(cfg):
    sites = cfg["sites"]
    dc = next(s for s in sites if s["kind"] == "dc")
    branches = [s for s in sites if s["kind"] == "branch"]
    branch_nums = {b["number"] for b in branches}
    branch_vlans = cfg["branch_vlans"]
    dc_vlans = cfg["dc_vlans"]
    l2_vlans = cfg["l2_vlans"]

    out = {"sites": [], "vlans": [], "prefixes": [], "devices": [], "interfaces": [], "cables": []}

    # Sites, VLANs and the site-level prefixes
    out["prefixes"].append(
        {"prefix": MGMT_PREFIX, "type": "network", "vrf": MGMT_VRF, "description": "Out-of-band management"}
    )
    for s in sites:
        n = s["number"]
        out["sites"].append({"name": s["name"], "description": s["description"]})
        routed = dc_vlans if s["kind"] == "dc" else branch_vlans
        for vid, name in {**routed, **l2_vlans}.items():
            out["vlans"].append({"site": s["name"], "vid": vid, "name": name})
        out["prefixes"] += [
            {"prefix": f"10.{n}.0.0/16", "type": "container", "site": s["name"],
             "description": f"{s['name']} site block"},
            {"prefix": f"10.{n}.0.0/24", "type": "network", "description": f"{s['name']} loopbacks"},
            {"prefix": f"10.{n}.1.0/24", "type": "container", "description": f"{s['name']} WAN point-to-point links"},
        ]
        for vid, name in routed.items():
            out["prefixes"].append(
                {"prefix": f"10.{n}.{vid}.0/24", "type": "network", "site": None, "vlan": (s["name"], vid),
                 "description": f"{s['name']} VLAN {vid} {name}"}
            )

    # Point-to-point prefixes: core-core, and each branch to both cores
    out["prefixes"].append({"prefix": "10.0.1.0/31", "type": "network", "description": "dc-core-01 <-> dc-core-02"})
    for b in branches:
        n = b["number"]
        out["prefixes"] += [
            {"prefix": f"10.{n}.1.0/31", "type": "network", "description": f"dc-core-01 <-> br{n}-rtr-01"},
            {"prefix": f"10.{n}.1.2/31", "type": "network", "description": f"dc-core-02 <-> br{n}-rtr-01"},
        ]

    # DC cores
    for k, core in enumerate(CORES, start=1):
        other = CORES[2 - k]
        out["devices"].append({"name": core, "site": dc["name"], "role": "dc-core", "device_type": "cEOS-lab",
                               "platform": "arista_eos", "mgmt": f"10.255.0.{k}/16"})
        out["interfaces"] += [
            iface(core, "Management0", vrf=MGMT_VRF, ips=[f"10.255.0.{k}/16"]),
            iface(core, "Loopback0", create_type="virtual", ips=[f"10.0.0.{k}/32"], description="Router ID"),
        ]
        for n in range(1, MAX_BRANCH_PORT + 1):
            if n in branch_nums:
                # core-01 takes .0 of 10.N.1.0/31, core-02 takes .2 of 10.N.1.2/31
                out["interfaces"].append(iface(core, f"Ethernet{n}", enabled=True, ips=[f"10.{n}.1.{2 * (k - 1)}/31"],
                                               description=f"to br{n}-rtr-01 Ethernet{k}"))
            else:
                out["interfaces"].append(iface(core, f"Ethernet{n}", enabled=False, mode="access", untagged=998,
                                               description=f"reserved for br{n}-rtr-01 (not in service)"))
        out["interfaces"].append(iface(core, "Ethernet6", enabled=True, ips=[f"10.0.1.{k - 1}/31"],
                                       description=f"to {other} Ethernet6"))
    # Server ports (docs/02 5.4). Each core gateways its own server VLAN: core-01 VLAN 30
    # (Ethernet7 dc-srv-01, Ethernet8 dc-ns-01), core-02 VLAN 31 (Ethernet7 dc-srv-02).
    # Ethernet8 exists on the cores only; the cEOS-lab device type stays at Ethernet1-7,
    # so a router created later (br5) gets no port that intent doesn't describe.
    out["interfaces"] += [
        iface("dc-core-01", "Ethernet7", enabled=True, mode="access", untagged=30, description="to dc-srv-01 eth1"),
        iface("dc-core-01", "Ethernet8", enabled=True, mode="access", untagged=30, description="to dc-ns-01 eth1"),
        iface("dc-core-01", "Vlan30", create_type="virtual", ips=["10.0.30.1/24"], description="SERVERS gateway"),
        iface("dc-core-02", "Ethernet7", enabled=True, mode="access", untagged=31, description="to dc-srv-02 eth1"),
        iface("dc-core-02", "Ethernet8", enabled=False, mode="access", untagged=998, description="unused"),
        iface("dc-core-02", "Vlan31", create_type="virtual", ips=["10.0.31.1/24"], description="SERVERS2 gateway"),
    ]
    out["cables"].append(("dc-core-01", "Ethernet6", "dc-core-02", "Ethernet6"))

    # DC servers: the data-plane address ends in the same number as the management address.
    #   (name, mgmt last octet, VLAN, core, core port)
    dc_servers = [
        ("dc-srv-01", 10, 30, "dc-core-01", "Ethernet7"),
        ("dc-srv-02", 11, 31, "dc-core-02", "Ethernet7"),
        ("dc-ns-01", 12, 30, "dc-core-01", "Ethernet8"),
    ]
    for name, host, vid, core, port in dc_servers:
        out["devices"].append({"name": name, "site": dc["name"], "role": "server", "device_type": "alpine-container",
                               "platform": "linux", "mgmt": f"10.255.0.{host}/16"})
        out["interfaces"] += [
            iface(name, "eth0", ips=[f"10.255.0.{host}/16"]),
            iface(name, "eth1", enabled=True, ips=[f"10.0.{vid}.{host}/24"], description=f"to {core} {port}"),
        ]
        out["cables"].append((core, port, name, "eth1"))

    # Branches
    for b in branches:
        n = b["number"]
        rtr, host = f"br{n}-rtr-01", f"br{n}-host-01"
        vids = sorted(branch_vlans)
        out["devices"] += [
            {"name": rtr, "site": b["name"], "role": "branch-router", "device_type": "cEOS-lab",
             "platform": "arista_eos", "mgmt": f"10.255.{n}.1/16"},
            {"name": host, "site": b["name"], "role": "host", "device_type": "alpine-container",
             "platform": "linux", "mgmt": f"10.255.{n}.10/16"},
        ]
        out["interfaces"] += [
            iface(rtr, "Management0", vrf=MGMT_VRF, ips=[f"10.255.{n}.1/16"]),
            iface(rtr, "Loopback0", create_type="virtual", ips=[f"10.{n}.0.1/32"], description="Router ID"),
            iface(rtr, "Ethernet1", enabled=True, ips=[f"10.{n}.1.1/31"], description="to dc-core-01"),
            iface(rtr, "Ethernet2", enabled=True, ips=[f"10.{n}.1.3/31"], description="to dc-core-02"),
            iface(rtr, "Ethernet3", enabled=True, mode="tagged", untagged=999, tagged=vids,
                  description=f"to {host} eth1 (trunk)"),
        ]
        for p in range(4, 8):
            out["interfaces"].append(iface(rtr, f"Ethernet{p}", enabled=False, mode="access", untagged=998,
                                           description="unused"))
        for vid in vids:
            out["interfaces"].append(iface(rtr, f"Vlan{vid}", create_type="virtual", ips=[f"10.{n}.{vid}.1/24"],
                                           description=f"{branch_vlans[vid]} gateway"))
            # DHCP pool for Kea (docs/02 5.11): .128-.191; the host's reservation (.10) and the
            # gateway (.1) stay outside it
            out["prefixes"].append({"prefix": f"10.{n}.{vid}.128/26", "type": "pool",
                                    "description": f"{b['name']} VLAN {vid} {branch_vlans[vid]} DHCP pool"})
        out["interfaces"] += [
            iface(host, "eth0", ips=[f"10.255.{n}.10/16"]),
            iface(host, "eth1", enabled=True, description=f"to {rtr} Ethernet3 (trunk)"),
        ]
        for vid in vids:
            out["interfaces"].append(iface(host, f"eth1.{vid}", create_type="virtual", parent="eth1",
                                           ips=[f"10.{n}.{vid}.10/24"], description=branch_vlans[vid]))
        out["cables"] += [
            ("dc-core-01", f"Ethernet{n}", rtr, "Ethernet1"),
            ("dc-core-02", f"Ethernet{n}", rtr, "Ethernet2"),
            (rtr, "Ethernet3", host, "eth1"),
        ]

    out["bgp"] = derive_bgp(sites, branches)
    return out


def derive_bgp(sites, branches):
    """BGP intent from the site numbers (docs/03 §2-§4). Addresses match derive()."""
    bgp = {"asns": [], "instances": [], "peerings": [], "secrets": []}
    for s in sites:
        bgp["asns"].append({"asn": 65000 + s["number"], "description": f"{s['name']} ({s['description']})"})
        bgp["secrets"].append(65000 + s["number"])
    for k, core in enumerate(CORES, start=1):
        bgp["instances"].append({"device": core, "asn": 65000, "router_id": f"10.0.0.{k}/32"})
    for b in branches:
        n = b["number"]
        bgp["instances"].append({"device": f"br{n}-rtr-01", "asn": 65000 + n, "router_id": f"10.{n}.0.1/32"})

    # Branch <-> core eBGP: core-01 holds 10.N.1.0, core-02 10.N.1.2; the branch the odd address
    for b in branches:
        n = b["number"]
        for k, core in enumerate(CORES, start=1):
            base = 2 * (k - 1)
            bgp["peerings"].append({
                "label": f"{core} <-> br{n}-rtr-01",
                "secret": BGP_SECRET_NAME.format(asn=65000 + n),
                "endpoints": [
                    {"device": core, "ip": f"10.{n}.1.{base}/31", "role": ROLE_CORE_DOWNLINK,
                     "import": f"RM-BR{n}-IN", "export": "RM-BRANCH-OUT"},
                    {"device": f"br{n}-rtr-01", "ip": f"10.{n}.1.{base + 1}/31", "role": ROLE_BRANCH_UPLINK,
                     "import": "RM-CORE-IN", "export": "RM-CORE-OUT"},
                ]})
    # Core <-> core iBGP on Loopback0 (D5: one route-map, both directions)
    bgp["peerings"].append({
        "label": "dc-core-01 <-> dc-core-02 (iBGP)",
        "secret": BGP_SECRET_NAME.format(asn=65000),
        "endpoints": [
            {"device": core, "ip": f"10.0.0.{k}/32", "interface": "Loopback0", "role": ROLE_CORE_IBGP,
             "import": "RM-IBGP", "export": "RM-IBGP"}
            for k, core in enumerate(CORES, start=1)
        ]})
    return bgp


def reverse_zone(prefix):
    """10.255.0.0/16 -> 255.10.in-addr.arpa: the reverse zone of an octet-aligned prefix."""
    net = ipaddress.ip_network(prefix)
    if net.prefixlen % 8:
        sys.exit(f"sites.yaml dns: {prefix} is not on an octet boundary, so it has no reverse zone of its own")
    octets = str(net.network_address).split(".")[: net.prefixlen // 8]
    return ".".join(reversed(octets)) + ".in-addr.arpa"


def data_names(devices, interfaces):
    """Data-plane names: Loopback0 -> <router>; other router interfaces -> <interface>.<router>;
    a server's data address -> <server>. Branch hosts (role host) are left to DHCP and DDNS."""
    roles = {d["name"]: d["role"] for d in devices}
    out = []
    for i in interfaces:
        role = roles[i["device"]]
        if not i["ips"] or i["name"] in ("Management0", "eth0") or role == "host":
            continue
        if role == "server" or i["name"] == "Loopback0":
            name = i["device"]
        else:
            name = f"{i['name'].lower()}.{i['device']}"
        out += [(name, addr) for addr in i["ips"]]
    return out


def derive_dns(cfg, devices, interfaces=()):
    """DNS intent: service addresses, views, zones and records. Pure data."""
    dns, services = cfg["dns"], cfg["services"]
    sources = {
        "management": [(d["name"], d["mgmt"]) for d in devices] + [(n, f"{a}/16") for n, a in services.items()],
        "data": data_names(devices, interfaces),
    }
    out = {"services": [{"name": n, "address": f"{a}/16"} for n, a in services.items()],
           "views": [], "zones": [], "ns": [], "a": [], "ptr": []}
    t = dns["timers"]
    for view, v in dns["views"].items():
        prefixes = ([f"10.{s['number']}.0.0/16" for s in cfg["sites"]] if v.get("prefixes") == "sites"
                    else v.get("prefixes", []))
        out["views"].append({"name": view, "description": v["description"], "prefixes": prefixes})
        if "zone" not in v:
            continue
        zone, nets = v["zone"], [ipaddress.ip_network(p) for p in prefixes]
        hosts = sorted((n, a) for n, a in sources[v["names"]]
                       if any(ipaddress.ip_interface(a).ip in net for net in nets))
        names = [n for n, _ in hosts]
        dupes = sorted({n for n in names if names.count(n) > 1})
        if dupes:
            sys.exit(f"sites.yaml dns.views.{view}: these names have two addresses: {', '.join(dupes)}")
        if v["primary"] in v["secondaries"]:
            sys.exit(f"sites.yaml dns.views.{view}: the hidden primary must not be in the NS set")
        for name in [v["primary"], *v["secondaries"]]:
            if name not in names:
                sys.exit(f"sites.yaml dns.views.{view}: name server {name} has no address in this view")
        reverses = [reverse_zone(p) for p in prefixes]
        common = {"view": view, "ttl": t["ttl"], "soa_mname": f"{v['primary']}.{zone}",
                  "soa_rname": f"{dns['rname']}@{zone}", "soa_refresh": t["refresh"], "soa_retry": t["retry"],
                  "soa_expire": t["expire"], "soa_minimum": t["minimum"]}
        out["zones"].append({"name": zone, "description": f"{view} plane: names", **common})
        out["zones"] += [{"name": r, "description": f"{view} plane: reverse lookups for {p}", **common}
                         for r, p in zip(reverses, prefixes)]
        for z in [zone, *reverses]:
            out["ns"] += [{"zone": z, "name": "@", "server": f"{ns}.{zone}"} for ns in v["secondaries"]]
        for name, addr in hosts:
            ip = ipaddress.ip_interface(addr).ip
            rev = next(r for r, net in zip(reverses, nets) if ip in net)
            out["a"].append({"zone": zone, "name": name, "address": addr})
            out["ptr"].append({"zone": rev, "name": ip.reverse_pointer.removesuffix(f".{rev}"),
                               "ptrdname": f"{name}.{zone}"})
    return out


def print_plan(intent):
    print(f"Sites:      {', '.join(s['name'] for s in intent['sites'])}")
    print(f"VLANs:      {len(intent['vlans'])}")
    print(f"Prefixes:   {len(intent['prefixes'])}")
    print(f"Devices:    {len(intent['devices'])}")
    print(f"Interfaces: {len(intent['interfaces'])} managed, "
          f"{sum(len(i['ips']) for i in intent['interfaces'])} IP addresses")
    print(f"Cables:     {len(intent['cables'])}")
    for d in intent["devices"]:
        print(f"\n{d['name']}  [{d['role']}, {d['site']}]  mgmt {d['mgmt']}")
        for i in (i for i in intent["interfaces"] if i["device"] == d["name"]):
            state = "" if i.get("enabled", True) else "  DISABLED"
            mode = ""
            if i.get("mode") == "access":
                mode = f"  access vlan {i['untagged']}"
            elif i.get("mode") == "tagged":
                mode = f"  trunk native {i['untagged']} allowed {','.join(map(str, i['tagged']))}"
            vrf = f"  vrf {i['vrf']}" if i.get("vrf") else ""
            print(f"  {i['name']:<12} {' '.join(i['ips']):<18}{vrf}{mode}{state}")
    print("\nCables:")
    for a, ai, b, bi in intent["cables"]:
        print(f"  {a} {ai}  <->  {b} {bi}")
    print("\nSecrets Groups (Nautobot reference -> Vault path, field):")
    for group, secret, path, field, stype in SERVICE_SECRETS:
        print(f"  {group:<18} {stype:<9} {secret:<24} secret/{path} [{field}]")
    for asn in intent["bgp"]["secrets"]:
        name = BGP_SECRET_NAME.format(asn=asn)
        print(f"  {name:<18} {BGP_SECRET_TYPE:<9} {name:<24} secret/{BGP_SECRET_PATH.format(asn=asn)} [password]")
    bgp = intent["bgp"]
    print(f"\nBGP (BGP Models app): {len(bgp['asns'])} autonomous systems, "
          f"{len(bgp['instances'])} routing instances, {len(bgp['peerings'])} peerings")
    for ri in bgp["instances"]:
        print(f"  {ri['device']:<12} AS {ri['asn']}  router-id {ri['router_id']}")
    for p in bgp["peerings"]:
        a, b = p["endpoints"]
        print(f"  {p['label']}  key {p['secret']}")
        for e in (a, b):
            src = f" via {e['interface']}" if e.get("interface") else ""
            print(f"    {e['device']:<12} {e['ip']:<14}{src:<15} {e['role']:<18} in {e['import']}  out {e['export']}")
    dns = intent["dns"]
    print(f"\nServices (IPAM, Global namespace): {len(dns['services'])}")
    for svc in dns["services"]:
        print(f"  {svc['name']:<16} {svc['address']}")
    print(f"\nDNS (DNS Models app): {len(dns['views'])} views, {len(dns['zones'])} zones, "
          f"{len(dns['ns'])} NS, {len(dns['a'])} A, {len(dns['ptr'])} PTR")
    for v in dns["views"]:
        print(f"  view {v['name']:<6} prefixes {', '.join(v['prefixes']) or '-'}  ({v['description']})")
    for z in dns["zones"]:
        ns = ", ".join(n["server"] for n in dns["ns"] if n["zone"] == z["name"])
        print(f"  zone {z['name']:<24} view {z['view']}  SOA {z['soa_mname']} {z['soa_rname']}  "
              f"ttl {z['ttl']} refresh {z['soa_refresh']} retry {z['soa_retry']} expire {z['soa_expire']} "
              f"minimum {z['soa_minimum']}  NS {ns}")
    for a, ptr in zip(dns["a"], dns["ptr"]):
        print(f"    {a['name'] + '.' + a['zone']:<40} A {a['address'].split('/')[0]:<15} "
              f"PTR {ptr['name']}.{ptr['zone']}")


# --------------------------------------------------------------------------
# 2. Apply the intent to Nautobot
# --------------------------------------------------------------------------

counts = {"created": 0, "updated": 0, "unchanged": 0}


def _norm(value):
    """Reduce a pynautobot value to something comparable (ids, choice values, sets of ids)."""
    if isinstance(value, Record):
        if getattr(value, "id", None) is not None:
            return str(value.id)
        choice = getattr(value, "value", None)  # choice fields such as mode, type
        if choice is not None:
            return choice
        return {k: _norm(v) for k, v in dict(value).items()}  # plain JSON objects, e.g. a Secret's parameters
    if isinstance(value, list):
        return frozenset(_norm(v) for v in value)
    if isinstance(value, dict):
        return {k: _norm(v) for k, v in value.items()}
    return value


def ensure(endpoint, label, find, create, update=None):
    """Get the object matching `find`; create it if missing; correct `update` fields if they differ."""
    obj = endpoint.get(**find)
    if obj is None:
        obj = endpoint.create(**create, **(update or {}))
        counts["created"] += 1
        print(f"  + {label}")
        return obj
    changes = {}
    for key, want in (update or {}).items():
        have = _norm(getattr(obj, key, None))
        if key == "custom_fields":
            if any((have or {}).get(k) != v for k, v in want.items()):
                changes[key] = want
        elif have != _norm(want):
            changes[key] = want
    if changes:
        obj.update(changes)
        counts["updated"] += 1
        print(f"  ~ {label}  ({', '.join(changes)})")
    else:
        counts["unchanged"] += 1
    return obj


def load_token():
    if os.environ.get("NAUTOBOT_TOKEN"):
        return os.environ["NAUTOBOT_TOKEN"]
    for line in ENV_FILE.read_text().splitlines():
        if line.startswith("NAUTOBOT_SUPERUSER_API_TOKEN="):
            return line.split("=", 1)[1].strip()
    sys.exit(f"No API token: set NAUTOBOT_TOKEN or NAUTOBOT_SUPERUSER_API_TOKEN in {ENV_FILE}")


def apply(nb, intent):
    active = nb.extras.statuses.get(name="Active")
    connected = nb.extras.statuses.get(name="Connected")
    global_ns = nb.ipam.namespaces.get(name="Global")

    print("Organization")
    site_type = ensure(nb.dcim.location_types, "location type Site", {"name": "Site"},
                       {"name": "Site", "content_types": ["dcim.device", "ipam.prefix", "ipam.vlan", "ipam.vlangroup"]})
    locations = {}
    for s in intent["sites"]:
        locations[s["name"]] = ensure(
            nb.dcim.locations, f"location {s['name']}", {"name": s["name"]},
            {"name": s["name"], "location_type": site_type.id, "status": active.id},
            {"description": s["description"], "asn": None})  # ASN lives in BGP Models only

    print("Device types, platforms, roles")
    arista = ensure(nb.dcim.manufacturers, "manufacturer Arista", {"name": "Arista"}, {"name": "Arista"})
    alpine = ensure(nb.dcim.manufacturers, "manufacturer Alpine Linux", {"name": "Alpine Linux"},
                    {"name": "Alpine Linux"})
    platforms = {
        "arista_eos": ensure(nb.dcim.platforms, "platform arista_eos", {"name": "arista_eos"},
                             {"name": "arista_eos", "manufacturer": arista.id, "network_driver": "arista_eos"}),
        "linux": ensure(nb.dcim.platforms, "platform linux", {"name": "linux"}, {"name": "linux"}),
    }
    device_types = {}
    templates = {
        "cEOS-lab": (arista, [("Management0", True)] + [(f"Ethernet{p}", False) for p in range(1, 8)]),
        "alpine-container": (alpine, [("eth0", True), ("eth1", False)]),
    }
    for model, (mfr, ifaces) in templates.items():
        dt = ensure(nb.dcim.device_types, f"device type {model}", {"model": model},
                    {"model": model, "manufacturer": mfr.id, "u_height": 0})
        device_types[model] = dt
        for name, mgmt_only in ifaces:
            ensure(nb.dcim.interface_templates, f"  template {model} {name}", {"device_type": dt.id, "name": name},
                   {"device_type": dt.id, "name": name, "type": "1000base-t", "mgmt_only": mgmt_only})
    roles = {}
    for role in sorted({d["role"] for d in intent["devices"]}):
        roles[role] = ensure(nb.extras.roles, f"role {role}", {"name": role},
                             {"name": role, "content_types": ["dcim.device"]})

    print("VRF and VLANs")
    mgmt_vrf = ensure(nb.ipam.vrfs, f"vrf {MGMT_VRF}", {"name": MGMT_VRF},
                      {"name": MGMT_VRF, "namespace": global_ns.id, "description": "Out-of-band management"})
    groups, vlans = {}, {}
    for site in locations:
        groups[site] = ensure(nb.ipam.vlan_groups, f"vlan group {site}", {"name": site},
                              {"name": site, "location": locations[site].id})
    for v in intent["vlans"]:
        vlans[(v["site"], v["vid"])] = ensure(
            nb.ipam.vlans, f"vlan {v['site']} {v['vid']} {v['name']}",
            {"vid": v["vid"], "vlan_group": groups[v["site"]].id},
            {"vid": v["vid"], "vlan_group": groups[v["site"]].id, "status": active.id},
            {"name": v["name"]})

    print("Prefixes")
    for p in sorted(intent["prefixes"], key=lambda p: int(p["prefix"].split("/")[1])):
        update = {"type": p["type"], "description": p["description"]}
        if p.get("vlan"):
            update["vlan"] = vlans[p["vlan"]].id
        pfx = ensure(nb.ipam.prefixes, f"prefix {p['prefix']}", {"prefix": p["prefix"], "namespace": "Global"},
                     {"prefix": p["prefix"], "namespace": global_ns.id, "status": active.id}, update)
        if p.get("site"):
            ensure(nb.ipam.prefix_location_assignments, f"  {p['prefix']} at {p['site']}",
                   {"prefix": p["prefix"], "location": locations[p["site"]].id},
                   {"prefix": pfx.id, "location": locations[p["site"]].id})
        if p.get("vrf"):
            ensure(nb.ipam.vrf_prefix_assignments, f"  {p['prefix']} in vrf {p['vrf']}",
                   {"prefix": p["prefix"], "vrf": mgmt_vrf.id}, {"prefix": pfx.id, "vrf": mgmt_vrf.id})

    print("Devices")
    devices = {}
    # Routers are created Staged: they boot on the bootstrap config (topology/bootstrap.py),
    # so the executor logs in with the local account until a verified push makes them
    # Active (design doc §4.8). Status is set only at creation; the seed never resets it.
    staged = nb.extras.statuses.get(name="Staged")
    for d in intent["devices"]:
        first_status = staged.id if d["platform"] == "arista_eos" else active.id
        dev = ensure(nb.dcim.devices, f"device {d['name']}", {"name": d["name"]},
                     {"name": d["name"], "device_type": device_types[d["device_type"]].id, "status": first_status},
                     {"role": roles[d["role"]].id, "location": locations[d["site"]].id,
                      "platform": platforms[d["platform"]].id})
        devices[d["name"]] = dev
        if d["platform"] == "arista_eos":
            ensure(nb.ipam.vrf_device_assignments, f"  vrf {MGMT_VRF} on {d['name']}",
                   {"vrf": mgmt_vrf.id, "device": dev.id}, {"vrf": mgmt_vrf.id, "device": dev.id})

    print("Interfaces and IP addresses")
    site_of = {d["name"]: d["site"] for d in intent["devices"]}
    ifaces = {}
    for i in intent["interfaces"]:
        dev = devices[i["device"]]
        site = site_of[i["device"]]
        update = {}
        for key in ("enabled", "mode", "description"):
            if key in i:
                update[key] = i[key]
        if "untagged" in i:
            update["untagged_vlan"] = vlans[(site, i["untagged"])].id
        if "tagged" in i:
            update["tagged_vlans"] = [vlans[(site, v)].id for v in i["tagged"]]
        if i.get("vrf"):
            update["vrf"] = mgmt_vrf.id
        create = {"device": dev.id, "name": i["name"], "type": i.get("create_type", "1000base-t"),
                  "status": active.id}
        if i.get("parent"):
            create["parent_interface"] = ifaces[(i["device"], i["parent"])].id
        obj = ensure(nb.dcim.interfaces, f"interface {i['device']} {i['name']}",
                     {"device": dev.id, "name": i["name"], "exclude_m2m": False}, create, update)
        ifaces[(i["device"], i["name"])] = obj
        for addr in i["ips"]:
            ip = ensure(nb.ipam.ip_addresses, f"  ip {addr}", {"address": addr, "namespace": "Global"},
                        {"address": addr, "namespace": global_ns.id, "status": active.id})
            ensure(nb.ipam.ip_address_to_interface, f"  {addr} -> {i['device']} {i['name']}",
                   {"ip_address": ip.id, "interface": obj.id}, {"ip_address": ip.id, "interface": obj.id})

    print("Primary management IPs")
    for d in intent["devices"]:
        ip = nb.ipam.ip_addresses.get(address=d["mgmt"], namespace="Global")
        ensure(nb.dcim.devices, f"primary ip {d['name']} {d['mgmt']}", {"name": d["name"]}, {},
               {"primary_ip4": ip.id})

    print("Cables")
    for a, ai, b, bi in intent["cables"]:
        ia, ib = nb.dcim.interfaces.get(id=ifaces[(a, ai)].id), nb.dcim.interfaces.get(id=ifaces[(b, bi)].id)
        label = f"cable {a} {ai} <-> {b} {bi}"
        if ia.cable is None and ib.cable is None:
            nb.dcim.cables.create(termination_a_type="dcim.interface", termination_a_id=ia.id,
                                  termination_b_type="dcim.interface", termination_b_id=ib.id, status=connected.id)
            counts["created"] += 1
            print(f"  + {label}")
        elif ia.cable is not None and ib.cable is not None and str(ia.cable.id) == str(ib.cable.id):
            counts["unchanged"] += 1
        else:
            sys.exit(f"  ! {label}: one end is already cabled elsewhere. Fix it in Nautobot, then rerun.")


def ensure_secret_in_group(nb, group, secret, path, field, stype, description):
    """One Vault-backed Secret and the Secrets Group that holds it (Generic access, one type)."""
    sec = ensure(nb.extras.secrets, f"secret {secret}", {"name": secret},
                 {"name": secret, "provider": "hashicorp-vault"},
                 {"parameters": {"path": path, "key": field},
                  "description": f"{description} (Vault secret/{path})"})
    grp = ensure(nb.extras.secrets_groups, f"secrets group {group}", {"name": group},
                 {"name": group}, {"description": description})
    ensure(nb.extras.secrets_groups_associations, f"  {group}: {ACCESS_TYPE}/{stype} -> {secret}",
           {"secrets_group": grp.id, "access_type": ACCESS_TYPE, "secret_type": stype},
           {"secrets_group": grp.id, "access_type": ACCESS_TYPE, "secret_type": stype},
           {"secret": sec.id})
    return sec


def apply_secrets(nb):
    """Secrets Groups for the services every router uses. Values stay in Vault."""
    print("Secrets Groups for router services (references to Vault)")
    labels = {"lab-tacacs": "TACACS+ shared key", "lab-ntp": "NTP authentication key 1 (SHA1)",
              "lab-local-account": "Local account of last resort: SHA-512 hash for the config"}
    for group, secret, path, field, stype in SERVICE_SECRETS:
        ensure_secret_in_group(nb, group, secret, path, field, stype, labels[group])


def apply_backup_login(nb, devices):
    """The lab-backup Secrets Group (svc-backup, read only) on every router (docs/06 B4)."""
    print("Backup login: Secrets Group lab-backup on every router")
    label = "Golden Config backups: read-only login svc-backup"
    for secret, path, field, stype in BACKUP_SECRETS:
        ensure_secret_in_group(nb, BACKUP_GROUP, secret, path, field, stype, label)
    grp = nb.extras.secrets_groups.get(name=BACKUP_GROUP)
    for d in devices:
        if d["platform"] == "arista_eos":
            ensure(nb.dcim.devices, f"  secrets group {BACKUP_GROUP} on {d['name']}", {"name": d["name"]},
                   {}, {"secrets_group": grp.id})


def apply_bgp(nb, bgp):
    """Load the BGP intent into the BGP Models app. Adds objects; never touches the ones above."""
    active = nb.extras.statuses.get(name="Active")
    plugin = nb.plugins.bgp

    def ip(addr):
        found = nb.ipam.ip_addresses.get(address=addr, namespace="Global")
        if found is None:
            sys.exit(f"  ! IP {addr} is not in Nautobot; run the rest of the seed first.")
        return found

    print("BGP: autonomous systems")
    asns = {}
    for a in bgp["asns"]:
        asns[a["asn"]] = ensure(plugin.autonomous_systems, f"AS {a['asn']}", {"asn": a["asn"]},
                                {"asn": a["asn"]}, {"description": a["description"], "status": active.id})

    print("BGP: endpoint roles")
    roles = {}
    for name in (ROLE_BRANCH_UPLINK, ROLE_CORE_DOWNLINK, ROLE_CORE_IBGP):
        roles[name] = ensure(nb.extras.roles, f"role {name}", {"name": name},
                             {"name": name, "content_types": ["nautobot_bgp_models.peerendpoint"]})

    print("BGP: MD5 key references (Nautobot Secrets in Secrets Groups -> Vault)")
    secrets = {}
    for asn in bgp["secrets"]:
        name = BGP_SECRET_NAME.format(asn=asn)
        secrets[name] = ensure_secret_in_group(nb, name, name, BGP_SECRET_PATH.format(asn=asn), "password",
                                               BGP_SECRET_TYPE, f"BGP MD5 key for AS {asn}")

    print("BGP: routing instances and address families")
    instances = {}
    for r in bgp["instances"]:
        dev = nb.dcim.devices.get(name=r["device"])
        ri = ensure(plugin.routing_instances, f"routing instance {r['device']}", {"device": dev.id},
                    {"device": dev.id},
                    {"autonomous_system": asns[r["asn"]].id, "router_id": ip(r["router_id"]).id,
                     "status": active.id})
        instances[r["device"]] = ri
        ensure(plugin.address_families, f"  {AFI} on {r['device']}", {"routing_instance": ri.id, "afi_safi": AFI},
               {"routing_instance": ri.id, "afi_safi": AFI})

    print("BGP: peerings")
    for p in bgp["peerings"]:
        sides = []
        for e in p["endpoints"]:
            ri = instances[e["device"]]
            sides.append((e, ri, ip(e["ip"]), plugin.peer_endpoints.get(routing_instance=ri.id, source_ip=ip(e["ip"]).id)))
        found = {str(ep.peering.id) for _, _, _, ep in sides if ep is not None}
        if len(found) > 1:
            sys.exit(f"  ! {p['label']}: its endpoints belong to different peerings. Fix it in Nautobot, then rerun.")
        if found:
            peering = plugin.peerings.get(id=found.pop())
            counts["unchanged"] += 1
        else:
            peering = plugin.peerings.create(status=active.id)
            counts["created"] += 1
            print(f"  + peering {p['label']}")
        endpoints = []
        for e, ri, src, _ in sides:
            update = {"role": roles[e["role"]].id, "source_ip": src.id, "secret": secrets[p["secret"]].id}
            if e.get("interface"):
                update["source_interface"] = nb.dcim.interfaces.get(device=e["device"], name=e["interface"]).id
            ep = ensure(plugin.peer_endpoints, f"  endpoint {e['device']} {e['ip']}",
                        {"routing_instance": ri.id, "source_ip": src.id},
                        {"routing_instance": ri.id, "peering": peering.id}, update)
            ensure(plugin.peer_endpoint_address_families, f"    {AFI} {e['device']} in {e['import']} out {e['export']}",
                   {"peer_endpoint": ep.id, "afi_safi": AFI},
                   {"peer_endpoint": ep.id, "afi_safi": AFI},
                   {"import_policy": e["import"], "export_policy": e["export"]})
            endpoints.append(ep)
        a, b = endpoints
        ensure(plugin.peer_endpoints, f"  {p['label']}: endpoints point at each other (a)", {"id": a.id}, {},
               {"peer": b.id})
        ensure(plugin.peer_endpoints, f"  {p['label']}: endpoints point at each other (b)", {"id": b.id}, {},
               {"peer": a.id})


def apply_dns(nb, dns):
    """Service addresses into IPAM, then the DNS Models objects. Adds and corrects; never deletes."""
    active = nb.extras.statuses.get(name="Active")
    global_ns = nb.ipam.namespaces.get(name="Global")
    plugin = nb.plugins.dns
    print("Service addresses (IPAM)")
    for svc in dns["services"]:
        ensure(nb.ipam.ip_addresses, f"ip {svc['address']} ({svc['name']})",
               {"address": svc["address"], "namespace": "Global"},
               {"address": svc["address"], "namespace": global_ns.id, "status": active.id},
               {"description": f"service {svc['name']}"})

    print("DNS views")
    views = {}
    for v in dns["views"]:
        views[v["name"]] = ensure(plugin.dns_views, f"view {v['name']}", {"name": v["name"]},
                                  {"name": v["name"]}, {"description": v["description"]})
        for prefix in v["prefixes"]:
            pfx = nb.ipam.prefixes.get(prefix=prefix, namespace="Global")
            if pfx is None:
                sys.exit(f"  ! prefix {prefix} for view {v['name']} is not in Nautobot")
            ensure(plugin.dns_view_prefix_assignments, f"  {prefix} in view {v['name']}",
                   {"dns_view": views[v["name"]].id, "prefix": pfx.id},
                   {"dns_view": views[v["name"]].id, "prefix": pfx.id})

    print("DNS zones")
    zones = {}
    for z in dns["zones"]:
        view = views[z["view"]]
        zones[z["name"]] = ensure(
            plugin.dns_zones, f"zone {z['name']} ({z['view']})", {"name": z["name"], "dns_view": view.id},
            {"name": z["name"], "dns_view": view.id, "filename": f"db.{z['name']}"},
            {"description": z["description"], "ttl": z["ttl"], "soa_mname": z["soa_mname"],
             "soa_rname": z["soa_rname"], "soa_refresh": z["soa_refresh"], "soa_retry": z["soa_retry"],
             "soa_expire": z["soa_expire"], "soa_minimum": z["soa_minimum"], "auto_create_ptr": False})

    print("DNS records")
    for n in dns["ns"]:
        zone = zones[n["zone"]]
        ensure(plugin.ns_records, f"  NS {n['zone']} -> {n['server']}",
               {"name": n["name"], "zone": zone.id, "server": n["server"]},
               {"name": n["name"], "zone": zone.id, "server": n["server"]})
    for a in dns["a"]:
        ip = nb.ipam.ip_addresses.get(address=a["address"], namespace="Global")
        if ip is None:
            sys.exit(f"  ! {a['address']} for {a['name']} is not in IPAM")
        zone = zones[a["zone"]]
        ensure(plugin.a_records, f"  A {a['name']}.{a['zone']} {a['address']}",
               {"name": a["name"], "zone": zone.id},
               {"name": a["name"], "zone": zone.id}, {"ip_address": ip.id})
    for p in dns["ptr"]:
        zone = zones[p["zone"]]
        ensure(plugin.ptr_records, f"  PTR {p['name']}.{p['zone']} -> {p['ptrdname']}",
               {"name": p["name"], "zone": zone.id},
               {"name": p["name"], "zone": zone.id}, {"ptrdname": p["ptrdname"]})


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--plan", action="store_true", help="show the derived intent and exit; touch nothing")
    parser.add_argument("--skip-bgp", action="store_true", help="load everything except the BGP Models objects")
    parser.add_argument("--skip-dns", action="store_true", help="load everything except service IPs and DNS")
    args = parser.parse_args()

    cfg = yaml.safe_load(SITES_FILE.read_text())
    intent = derive(cfg)
    intent["dns"] = derive_dns(cfg, intent["devices"], intent["interfaces"])
    if args.plan:
        print_plan(intent)
        return

    url = os.environ.get("NAUTOBOT_URL", "http://localhost:8080")
    nb = pynautobot.api(url, token=load_token())
    print(f"Nautobot {nb.version} at {url}")
    try:
        apply(nb, intent)
        apply_secrets(nb)
        apply_backup_login(nb, intent["devices"])
        if not args.skip_bgp:
            apply_bgp(nb, intent["bgp"])
        if not args.skip_dns:
            apply_dns(nb, intent["dns"])
    except pynautobot.RequestError as err:
        sys.exit(f"\nNautobot refused the last step above:\n{err.error}")
    print(f"\nDone: {counts['created']} created, {counts['updated']} updated, {counts['unchanged']} unchanged.")


if __name__ == "__main__":
    main()
