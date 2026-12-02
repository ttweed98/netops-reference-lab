"""Load the lab's intent into Nautobot.

Reads nautobot/seed/sites.yaml, derives every object from the site numbers
(rules in docs/01-topology.md), and creates whatever is missing in Nautobot.

Safe to run again: existing objects are left alone or corrected to match the
intent. Nothing is ever deleted.

Usage (from the repo's top folder):
    uv run python nautobot/seed/seed.py --plan   # show the derived intent, touch nothing
    uv run python nautobot/seed/seed.py          # load it into Nautobot

Connection: NAUTOBOT_URL (default http://localhost:8080) and the API token from
NAUTOBOT_TOKEN, or else NAUTOBOT_SUPERUSER_API_TOKEN in nautobot/.env.
"""

import argparse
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
        out["sites"].append({"name": s["name"], "description": s["description"], "bgp_asn": 65000 + n})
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
    # Ethernet7: core-01 serves dc-srv-01 on VLAN 30; core-02's is unused
    out["interfaces"] += [
        iface("dc-core-01", "Ethernet7", enabled=True, mode="access", untagged=30, description="to dc-srv-01 eth1"),
        iface("dc-core-01", "Vlan30", create_type="virtual", ips=["10.0.30.1/24"], description="SERVERS gateway"),
        iface("dc-core-02", "Ethernet7", enabled=False, mode="access", untagged=998, description="unused"),
    ]
    out["cables"].append(("dc-core-01", "Ethernet6", "dc-core-02", "Ethernet6"))

    # DC server
    out["devices"].append({"name": "dc-srv-01", "site": dc["name"], "role": "server", "device_type": "alpine-container",
                           "platform": "linux", "mgmt": "10.255.0.10/16"})
    out["interfaces"] += [
        iface("dc-srv-01", "eth0", ips=["10.255.0.10/16"]),
        iface("dc-srv-01", "eth1", enabled=True, ips=["10.0.30.10/24"], description="to dc-core-01 Ethernet7"),
    ]
    out["cables"].append(("dc-core-01", "Ethernet7", "dc-srv-01", "eth1"))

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

    return out


def print_plan(intent):
    print(f"Sites:      {', '.join(s['name'] + ' (AS ' + str(s['bgp_asn']) + ')' for s in intent['sites'])}")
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


# --------------------------------------------------------------------------
# 2. Apply the intent to Nautobot
# --------------------------------------------------------------------------

counts = {"created": 0, "updated": 0, "unchanged": 0}


def _norm(value):
    """Reduce a pynautobot value to something comparable (ids, choice values, sets of ids)."""
    if isinstance(value, Record):
        if getattr(value, "id", None) is not None:
            return str(value.id)
        return getattr(value, "value", None)  # choice fields such as mode, type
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
    ensure(nb.extras.custom_fields, "custom field bgp_asn", {"label": "BGP ASN"},
           {"key": "bgp_asn", "label": "BGP ASN", "type": "integer", "content_types": ["dcim.location"],
            "description": "BGP autonomous system of the site (65000 + site number)"})
    site_type = ensure(nb.dcim.location_types, "location type Site", {"name": "Site"},
                       {"name": "Site", "content_types": ["dcim.device", "ipam.prefix", "ipam.vlan", "ipam.vlangroup"]})
    locations = {}
    for s in intent["sites"]:
        locations[s["name"]] = ensure(
            nb.dcim.locations, f"location {s['name']}", {"name": s["name"]},
            {"name": s["name"], "location_type": site_type.id, "status": active.id},
            {"description": s["description"], "custom_fields": {"bgp_asn": s["bgp_asn"]}})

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
    for d in intent["devices"]:
        dev = ensure(nb.dcim.devices, f"device {d['name']}", {"name": d["name"]},
                     {"name": d["name"], "device_type": device_types[d["device_type"]].id, "status": active.id},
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


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--plan", action="store_true", help="show the derived intent and exit; touch nothing")
    args = parser.parse_args()

    intent = derive(yaml.safe_load(SITES_FILE.read_text()))
    if args.plan:
        print_plan(intent)
        return

    url = os.environ.get("NAUTOBOT_URL", "http://localhost:8080")
    nb = pynautobot.api(url, token=load_token())
    print(f"Nautobot {nb.version} at {url}")
    try:
        apply(nb, intent)
    except pynautobot.RequestError as err:
        sys.exit(f"\nNautobot refused the last step above:\n{err.error}")
    print(f"\nDone: {counts['created']} created, {counts['updated']} updated, {counts['unchanged']} unchanged.")


if __name__ == "__main__":
    main()
