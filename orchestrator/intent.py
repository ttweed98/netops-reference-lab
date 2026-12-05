"""Intent the orchestrator checks and changes (design doc §4.7 steps 2 and 9, §4.2).

  golden_check    Golden Config's stored intended config must equal the CI golden file
                  (tests/expected/<router>.cfg) of the lab repo checked out here. Otherwise
                  the stored config was rendered from older templates (found 2026-12-04:
                  the intended job had not been rerun after sessions 8 and 9) and the run
                  stops: rerun nautobot/setup/git_repos.py, then golden_config.py --run.
  intended_hash   SHA-256 of the intended config Golden Config stored for the router.
                  Taken before the diff and again after approval: if intent changed in
                  between, what was approved is not what would be pushed, so the run stops.
  template_commit the lab repo's commit (templates, contexts) the config was built from.
  set_status      Staged -> Active after a verified push. The orchestrator's token needs
                  change on devices for this, and nothing else beyond read (§4.2).
"""

import difflib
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


def intended_config(device: str) -> str:
    rows = session().get(f"{NAUTOBOT}/api/plugins/golden-config/golden-config/",
                         params={"limit": 200, "depth": 1}, timeout=30).json()["results"]
    for row in rows:
        if (row.get("device") or {}).get("name") == device:
            text = row.get("intended_config") or ""
            if not text.strip():
                raise ValueError(f"{device}: Golden Config holds no intended config")
            return text
    raise ValueError(f"{device}: no Golden Config record")


def intended_hash(device: str) -> str:
    return hashlib.sha256(intended_config(device).encode()).hexdigest()


def golden_check(device: str) -> tuple[bool, str]:
    """(matches, detail). Golden Config never writes the final newline, so that is ignored."""
    golden = ROOT / "tests" / "expected" / f"{device}.cfg"
    if not golden.exists():
        return False, f"no golden file {golden.relative_to(ROOT)}"
    ours = golden.read_text().rstrip("\n").splitlines()
    stored = intended_config(device).rstrip("\n").splitlines()
    if ours == stored:
        return True, f"equals {golden.relative_to(ROOT)} ({len(ours)} lines)"
    diff = [l for l in difflib.unified_diff(stored, ours, lineterm="") if l[:1] in "+-" and l[:3] not in ("+++", "---")]
    return False, (f"Golden Config's intended config differs from {golden.relative_to(ROOT)} in {len(diff)} line(s), "
                   f"e.g. {diff[:3]}: rerun nautobot/setup/git_repos.py, then nautobot/setup/golden_config.py --run")


def template_commit() -> str:
    head = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True)
    dirty = subprocess.run(["git", "-C", str(ROOT), "status", "--porcelain", "templates", "config_contexts"],
                           capture_output=True, text=True).stdout.strip()
    return head.stdout.strip() + ("+uncommitted" if dirty else "")


def sotagg(device: str) -> dict:
    """The router's intent as Golden Config renders it: the SoTAgg GraphQL query."""
    s = session()
    dev = s.get(f"{NAUTOBOT}/api/dcim/devices/", params={"name": device}, timeout=30).json()["results"][0]
    query = (ROOT / "graphql_queries" / "sotagg.graphql").read_text()
    body = s.post(f"{NAUTOBOT}/api/graphql/", json={"query": query, "variables": {"device_id": dev["id"]}},
                  timeout=60).json()
    if body.get("errors"):
        raise ValueError(f"{device}: SoTAgg query failed: {body['errors'][0].get('message')}")
    return body["data"]["device"]


def device_status(device: str) -> str:
    s = session()
    dev = s.get(f"{NAUTOBOT}/api/dcim/devices/", params={"name": device, "depth": 1}, timeout=30).json()["results"]
    return dev[0]["status"]["name"] if dev else "absent"


def set_status(device: str, status_name: str) -> str:
    s = session()
    dev = s.get(f"{NAUTOBOT}/api/dcim/devices/", params={"name": device}, timeout=30).json()["results"][0]
    status = s.get(f"{NAUTOBOT}/api/extras/statuses/", params={"name": status_name}, timeout=30).json()["results"][0]
    r = s.patch(f"{NAUTOBOT}/api/dcim/devices/{dev['id']}/", json={"status": status["id"]}, timeout=30)
    r.raise_for_status()
    return status_name


def interface(device: str, name: str) -> dict | None:
    rows = session().get(f"{NAUTOBOT}/api/dcim/interfaces/", params={"device": device, "name": name, "depth": 1},
                         timeout=30).json()["results"]
    return rows[0] if rows else None


def cabled(a: str, a_if: str, b: str, b_if: str) -> tuple[bool, str]:
    """Intent for a topology change (orchestrator/topology.py): Nautobot holds a cable between
    these two interfaces. Same test as the seed: both ends carry the same cable."""
    ia, ib = interface(a, a_if), interface(b, b_if)
    if ia is None or ib is None:
        missing = [f"{d} {i}" for d, i, x in ((a, a_if, ia), (b, b_if, ib)) if x is None]
        return False, f"not in Nautobot: {', '.join(missing)}"
    ca, cb = (ia.get("cable") or {}).get("id"), (ib.get("cable") or {}).get("id")
    if ca and ca == cb:
        return True, f"cable {a} {a_if} <-> {b} {b_if}"
    return False, f"no cable between {a} {a_if} and {b} {b_if} in Nautobot"
