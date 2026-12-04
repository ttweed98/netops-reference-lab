"""Intent the orchestrator checks and changes (design doc §4.7 steps 2 and 9, §4.2).

  intended_hash   SHA-256 of the intended config Golden Config stored for the router.
                  Taken before the diff and again after approval: if intent changed in
                  between, what was approved is not what would be pushed, so the run stops.
  template_commit the lab repo's commit (templates, contexts) the config was built from.
  set_status      Staged -> Active after a verified push. The orchestrator's token needs
                  change on devices for this, and nothing else beyond read (§4.2).
"""

import hashlib
import subprocess
from pathlib import Path

import requests

from executor.inventory import NAUTOBOT, nautobot_token

ROOT = Path(__file__).resolve().parent.parent


def session() -> requests.Session:
    s = requests.Session()
    s.headers.update({"Authorization": f"Token {nautobot_token()}", "Accept": "application/json"})
    return s


def intended_hash(device: str) -> str:
    rows = session().get(f"{NAUTOBOT}/api/plugins/golden-config/golden-config/",
                         params={"limit": 200, "depth": 1}, timeout=30).json()["results"]
    for row in rows:
        if (row.get("device") or {}).get("name") == device:
            text = row.get("intended_config") or ""
            if not text.strip():
                raise ValueError(f"{device}: Golden Config holds no intended config")
            return hashlib.sha256(text.encode()).hexdigest()
    raise ValueError(f"{device}: no Golden Config record")


def template_commit() -> str:
    head = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True)
    dirty = subprocess.run(["git", "-C", str(ROOT), "status", "--porcelain", "templates", "config_contexts"],
                           capture_output=True, text=True).stdout.strip()
    return head.stdout.strip() + ("+uncommitted" if dirty else "")


def set_status(device: str, status_name: str) -> str:
    s = session()
    dev = s.get(f"{NAUTOBOT}/api/dcim/devices/", params={"name": device}, timeout=30).json()["results"][0]
    status = s.get(f"{NAUTOBOT}/api/extras/statuses/", params={"name": status_name}, timeout=30).json()["results"][0]
    r = s.patch(f"{NAUTOBOT}/api/dcim/devices/{dev['id']}/", json={"status": status["id"]}, timeout=30)
    r.raise_for_status()
    return status_name
