"""Routers from Nautobot (intent) as a Nornir inventory.

Nautobot is the source of truth (design doc §3): the executor takes each
router's name, management IP and status from it, never from a local file.
Routers are the devices whose platform's network driver is arista_eos (handover
§3: Nornir selects routers by platform).
"""

from dataclasses import dataclass
from pathlib import Path

import requests
from nornir.core import Nornir
from nornir.core.inventory import Host, Hosts, Inventory
from nornir.plugins.runners import ThreadedRunner

ROOT = Path(__file__).resolve().parent.parent
NAUTOBOT = "http://localhost:8080"
DRIVER = "arista_eos"


@dataclass(frozen=True)
class Router:
    name: str
    ip: str       # management address, without the prefix length
    status: str   # Nautobot status name: Planned, Staged, Active, ...


def nautobot_token() -> str:
    """The API token. Read access only is needed here (design doc §4.2)."""
    for line in (ROOT / "nautobot" / ".env").read_text().splitlines():
        if line.startswith("NAUTOBOT_SUPERUSER_API_TOKEN="):
            return line.split("=", 1)[1].strip()
    raise RuntimeError("NAUTOBOT_SUPERUSER_API_TOKEN not found in nautobot/.env")


def routers_from_devices(devices: list[dict]) -> list[Router]:
    """Pick the routers out of Nautobot device records (API, depth=1)."""
    routers = []
    for d in devices:
        if ((d.get("platform") or {}).get("network_driver")) != DRIVER:
            continue
        ip = (d.get("primary_ip4") or {}).get("address")
        if not ip:
            raise ValueError(f"{d['name']}: no primary IPv4 address in Nautobot")
        routers.append(Router(d["name"], ip.split("/")[0], d["status"]["name"]))
    return sorted(routers, key=lambda r: r.name)


def routers(names: list[str] | None = None) -> list[Router]:
    """Routers from Nautobot, optionally limited to these names (each must exist)."""
    s = requests.Session()
    s.headers.update({"Authorization": f"Token {nautobot_token()}", "Accept": "application/json"})
    devices, url = [], f"{NAUTOBOT}/api/dcim/devices/?depth=1&limit=200"
    while url:
        page = s.get(url, timeout=30)
        page.raise_for_status()
        body = page.json()
        devices += body["results"]
        url = body.get("next")
    found = routers_from_devices(devices)
    if names:
        missing = set(names) - {r.name for r in found}
        if missing:
            raise ValueError(f"not routers in Nautobot: {', '.join(sorted(missing))}")
        found = [r for r in found if r.name in names]
    return found


def nornir_for(routers: list[Router], workers: int = 10) -> Nornir:
    """A Nornir object with one host per router. No credentials in the inventory:
    each task picks its account from the router's status and the change phase (§4.8)."""
    hosts = Hosts({
        r.name: Host(name=r.name, hostname=r.ip, platform="eos", data={"status": r.status})
        for r in routers
    })
    return Nornir(inventory=Inventory(hosts=hosts), runner=ThreadedRunner(num_workers=workers))
