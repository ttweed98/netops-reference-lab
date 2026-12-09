"""Routers from Nautobot (intent) as a Nornir inventory.

Nautobot is the source of truth (design doc §3): the executor takes each
router's name, management IP and status from it, never from a local file.
Routers are the devices whose platform's network driver is arista_eos (handover
§3: Nornir selects routers by platform).

The certificate file names and the management domain come from the router's
config context (lab-services: management.tls, logging.transport, dns.domain), so
the executor installs exactly what the rendered config will refer to.
"""

from dataclasses import dataclass, field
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
    tls: dict = field(default_factory=dict, compare=False)  # certificate file names and domain


# Which Nautobot token this process uses. The read path has its own (docs/07 E5): the collector
# sets TOKEN_ROLE = "collector" at start (collector/__main__.py), so every Nautobot read it makes,
# through any helper here or in executor.hosts, dns, kea, uses its view-only, read-only token,
# and never falls back to the superuser token. Everything else keeps the orchestrator's token.
TOKEN_ROLE = "orchestrator"
COLLECTOR_ENV = ROOT / "collector.env"   # git-ignored (*.env), mode 600, nautobot/setup/collector_user.py


def _env_value(path: Path, key: str) -> str | None:
    if not path.is_file():
        return None
    for line in path.read_text().splitlines():
        if line.startswith(f"{key}="):
            return line.split("=", 1)[1].strip() or None
    return None


def nautobot_token() -> str:
    """The API token for this process's role. Read access only is needed here (design doc §4.2)."""
    if TOKEN_ROLE == "collector":
        token = _env_value(COLLECTOR_ENV, "NAUTOBOT_COLLECTOR_TOKEN")
        if not token:
            raise RuntimeError("NAUTOBOT_COLLECTOR_TOKEN not found in collector.env: "
                               "run uv run python nautobot/setup/collector_user.py")
        return token
    token = _env_value(ROOT / "nautobot" / ".env", "NAUTOBOT_SUPERUSER_API_TOKEN")
    if not token:
        raise RuntimeError("NAUTOBOT_SUPERUSER_API_TOKEN not found in nautobot/.env")
    return token


def tls_from_context(name: str, ctx: dict) -> dict:
    """The certificate settings the rendered config uses, from the config context."""
    try:
        return {
            "certificate": ctx["management"]["tls"]["certificate"],   # mgmt.crt
            "key": ctx["management"]["tls"]["key"],                   # mgmt.key
            "chain": ctx["management"]["tls"]["chain"],               # lab-int.crt
            "trust": ctx["logging"]["transport"]["trust_certificate"],  # lab-root.crt
            "domain": ctx["dns"]["domain"],                           # mgmt.netops.internal
        }
    except (KeyError, TypeError) as err:
        raise ValueError(f"{name}: config context lacks certificate setting {err}") from None


def routers_from_devices(devices: list[dict]) -> list[Router]:
    """Pick the routers out of Nautobot device records (API, depth=1, include=config_context)."""
    routers = []
    for d in devices:
        if ((d.get("platform") or {}).get("network_driver")) != DRIVER:
            continue
        ip = (d.get("primary_ip4") or {}).get("address")
        if not ip:
            raise ValueError(f"{d['name']}: no primary IPv4 address in Nautobot")
        routers.append(Router(d["name"], ip.split("/")[0], d["status"]["name"],
                              tls_from_context(d["name"], d.get("config_context") or {})))
    return sorted(routers, key=lambda r: r.name)


def routers(names: list[str] | None = None) -> list[Router]:
    """Routers from Nautobot, optionally limited to these names (each must exist)."""
    s = requests.Session()
    s.headers.update({"Authorization": f"Token {nautobot_token()}", "Accept": "application/json"})
    devices, url = [], f"{NAUTOBOT}/api/dcim/devices/?depth=1&limit=200&include=config_context"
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


def intended_config(name: str) -> str:
    """Golden Config's stored intended config: secret references, never values (docs/07 M11)."""
    s = requests.Session()
    s.headers.update({"Authorization": f"Token {nautobot_token()}", "Accept": "application/json"})
    rows = s.get(f"{NAUTOBOT}/api/plugins/golden-config/golden-config/",
                 params={"limit": 200, "depth": 1}, timeout=30).json()["results"]
    for row in rows:
        if (row.get("device") or {}).get("name") == name:
            text = row.get("intended_config") or ""
            if not text.strip():
                raise ValueError(f"{name}: Golden Config holds no intended config")
            return text
    raise ValueError(f"{name}: no Golden Config record")


def postprocessed_config(name: str) -> str:
    """The config to push: Golden Config's intended config with every secret resolved from
    Vault (design doc §4.2). Held in memory only; never written to disk or a log."""
    s = requests.Session()
    s.headers.update({"Authorization": f"Token {nautobot_token()}", "Accept": "application/json"})
    found = s.get(f"{NAUTOBOT}/api/dcim/devices/", params={"name": name}, timeout=30).json()["results"]
    if len(found) != 1:
        raise ValueError(f"{name}: expected one device in Nautobot, found {len(found)}")
    r = s.get(f"{NAUTOBOT}/api/plugins/golden-config/config-postprocessing/{found[0]['id']}/", timeout=60)
    r.raise_for_status()
    config = r.json().get("config") or ""
    if not config.strip() or "get_secret_by_secret_group_name" in config:
        raise ValueError(f"{name}: postprocessed config is empty or still holds a secret reference")
    return config


def nornir_for(routers: list[Router], workers: int = 10) -> Nornir:
    """A Nornir object with one host per router. No credentials in the inventory:
    each task picks its account from the router's status and the change phase (§4.8)."""
    hosts = Hosts({
        r.name: Host(name=r.name, hostname=r.ip, platform="eos", data={"status": r.status, "tls": r.tls})
        for r in routers
    })
    return Nornir(inventory=Inventory(hosts=hosts), runner=ThreadedRunner(num_workers=workers))
