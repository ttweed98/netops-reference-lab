"""Export the Golden Config SoTAgg data for every router as CI fixtures.

Runs graphql_queries/sotagg.graphql against Nautobot for each device on
platform arista_eos and writes tests/fixtures/<device>.json. CI renders the
templates from these files, because GitHub's runners cannot reach the lab's
Nautobot (design doc §4.6). Rerun after any intent change and commit the diff.

The fixtures hold secret NAMES only; Nautobot never returns secret values here.

Usage (from the repo's top folder):
    uv run python nautobot/setup/export_fixtures.py
Connection: NAUTOBOT_URL (default http://localhost:8080) and NAUTOBOT_TOKEN,
or else NAUTOBOT_SUPERUSER_API_TOKEN in nautobot/.env.
"""

import json
import os
import sys
from pathlib import Path

import pynautobot

ROOT = Path(__file__).resolve().parent.parent.parent
QUERY_FILE = ROOT / "graphql_queries" / "sotagg.graphql"
FIXTURES = ROOT / "tests" / "fixtures"
ENV_FILE = ROOT / "nautobot" / ".env"
PLATFORM = "arista_eos"


def load_token():
    if os.environ.get("NAUTOBOT_TOKEN"):
        return os.environ["NAUTOBOT_TOKEN"]
    for line in ENV_FILE.read_text().splitlines():
        if line.startswith("NAUTOBOT_SUPERUSER_API_TOKEN="):
            return line.split("=", 1)[1].strip()
    sys.exit(f"No API token: set NAUTOBOT_TOKEN or NAUTOBOT_SUPERUSER_API_TOKEN in {ENV_FILE}")


def main():
    nb = pynautobot.api(os.environ.get("NAUTOBOT_URL", "http://localhost:8080"), token=load_token())
    query = QUERY_FILE.read_text()
    FIXTURES.mkdir(parents=True, exist_ok=True)
    devices = sorted(nb.dcim.devices.filter(platform=PLATFORM), key=lambda d: d.name)
    if not devices:
        sys.exit(f"No devices on platform {PLATFORM}.")
    failed = 0
    for dev in devices:
        # Posted directly rather than through nb.graphql.query: on a bad field Nautobot
        # answers 400 with the reason in the body, and pynautobot's exception drops it.
        resp = nb.http_session.post(f"{nb.base_url}/graphql/", headers=nb.headers,
                                    json={"query": query, "variables": {"device_id": str(dev.id)}})
        try:
            result = resp.json()
        except ValueError:
            sys.exit(f"  FAIL  {dev.name}: HTTP {resp.status_code}, not JSON:\n{resp.text[:500]}")
        if result.get("errors"):
            failed += 1
            print(f"  FAIL  {dev.name}")
            for e in result["errors"]:
                print(f"        {e.get('message')}")
            continue
        data = result["data"]["device"]
        out = FIXTURES / f"{dev.name}.json"
        out.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
        bgp = data["bgp_routing_instances"]
        peers = len(bgp[0]["endpoints"]) if bgp else 0
        print(f"  ok    {dev.name:<12} {len(data['interfaces']):>2} interfaces, "
              f"{peers} BGP neighbors, config context keys: {', '.join(sorted(data['config_context']))}")
    print(f"\n{len(devices) - failed} of {len(devices)} exported to {FIXTURES.relative_to(ROOT)}/")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
