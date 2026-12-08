"""Golden Config compliance features and rules, as code (docs/07 M7, step g, G1).

compliance/arista_eos.yml defines one compliance feature per template feature (docs/02 §4.14),
checked in CI by tests/check_compliance_rules.py. This script loads it into Golden Config:

  ComplianceFeature   one per feature: name and slug = the feature name, its description
  ComplianceRule      one per feature for platform arista_eos: CLI, "Config to Match" = the
                      feature's prefixes one per line, ordered and remediation as in the file
  RemediationSetting  one for platform arista_eos: hier-config, no extra options (Golden Config
                      maps arista_eos to hier-config's eos driver). Remediation text is only shown
                      in Nautobot; nothing applies it until step j (M12)

It creates what is missing and corrects what differs. It never deletes: a feature or rule in
Golden Config that the file doesn't name is reported, and left for a person to decide.

Usage (from the repo's top folder):
    uv run python nautobot/setup/compliance_rules.py           # plan: read Golden Config, show what --apply would do
    uv run python nautobot/setup/compliance_rules.py --apply   # make Golden Config match the file
"""

import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent.parent
RULES_FILE = ROOT / "compliance" / "arista_eos.yml"
URL = "http://localhost:8080"
API = f"{URL}/api/plugins/golden-config"
REMEDIATION = {"remediation_type": "hierconfig", "remediation_options": {}}


def load(path: Path = RULES_FILE) -> dict:
    return yaml.safe_load(path.read_text())


def wanted(rules: dict) -> tuple[list[dict], list[dict], dict]:
    """The features, rules and remediation setting the file asks for, as API bodies.

    Rule bodies name their feature by `feature_name` and their platform by `platform_name`;
    apply() swaps those for ids. Kept separate so the mapping is tested without Nautobot."""
    platform = rules["platform"]
    features, compliance_rules = [], []
    for f in rules["features"]:
        features.append({"name": f["name"], "slug": f["name"], "description": f["description"][:200]})
        compliance_rules.append({
            "feature_name": f["name"],
            "platform_name": platform,
            "description": f"Feature {f['name']} (template {f['template']}.j2): {f['description']}"[:200],
            "config_ordered": bool(f["ordered"]),
            "config_remediation": bool(f["remediation"]),
            "match_config": "\n".join(f["match"]),
            "config_type": "cli",
            "custom_compliance": False,
        })
    return features, compliance_rules, {"platform_name": platform, **REMEDIATION}


def _id(v):
    return v.get("id") if isinstance(v, dict) else v


def differs(have: dict, want: dict) -> list[str]:
    """Fields whose value in Golden Config differs from the wanted body (ids compared as ids).
    Nautobot trims leading and trailing whitespace from text it stores (docs/06 finding), so text
    compares stripped."""
    out = []
    for k, v in want.items():
        h = have.get(k)
        if isinstance(v, str) and isinstance(h, str):
            same = h.strip() == v.strip()
        elif k in ("feature", "platform"):
            same = _id(h) == v
        else:
            same = h == v
        if not same:
            out.append(k)
    return sorted(out)


def token() -> str:
    for line in (ROOT / "nautobot" / ".env").read_text().splitlines():
        if line.startswith("NAUTOBOT_SUPERUSER_API_TOKEN="):
            return line.split("=", 1)[1].strip()
    sys.exit("compliance_rules: NAUTOBOT_SUPERUSER_API_TOKEN not found in nautobot/.env")


def sync(s, rules: dict, write: bool, out=print) -> dict:
    """Compare Golden Config with the file; with write=True, create and correct. Returns counts."""
    counts = {"created": 0, "updated": 0, "unchanged": 0, "not in file": 0}
    verb = {True: ("created", "updated"), False: ("would create", "would update")}[write]
    features, compliance_rules, remediation = wanted(rules)

    def get_all(path, **params):
        r = s.get(f"{path}", params={"limit": 1000, **params}, timeout=30)
        r.raise_for_status()
        return r.json()["results"]

    platforms = get_all(f"{URL}/api/dcim/platforms/", name=rules["platform"])
    if not platforms:
        sys.exit(f"compliance_rules: no platform {rules['platform']} in Nautobot")
    platform_id = platforms[0]["id"]

    def put(kind, path, have, body, label):
        if have is None:
            out(f"  + {verb[0]:<13} {kind} {label}")
            counts["created"] += 1
            if write:
                r = s.post(path, json=body, timeout=30)
                if r.status_code >= 400:
                    sys.exit(f"compliance_rules: {kind} {label} refused: HTTP {r.status_code}: {r.text[:300]}")
                return r.json()
            return {**body, "id": f"<new {label}>"}
        diff = differs(have, body)
        if diff:
            out(f"  ~ {verb[1]:<13} {kind} {label}: {', '.join(diff)}")
            counts["updated"] += 1
            if write:
                r = s.patch(f"{path}{have['id']}/", json=body, timeout=30)
                if r.status_code >= 400:
                    sys.exit(f"compliance_rules: {kind} {label} refused: HTTP {r.status_code}: {r.text[:300]}")
                return r.json()
        else:
            counts["unchanged"] += 1
        return have

    out("Compliance features")
    have_features = {f["name"]: f for f in get_all(f"{API}/compliance-feature/")}
    feature_ids = {}
    for body in features:
        got = put("feature", f"{API}/compliance-feature/", have_features.get(body["name"]), body, body["name"])
        feature_ids[body["name"]] = got["id"]
    for name in sorted(set(have_features) - {f["name"] for f in features}):
        counts["not in file"] += 1
        out(f"  ! not in file  feature {name} (left alone; delete it in Nautobot if it should go)")

    out(f"Compliance rules (platform {rules['platform']})")
    have_rules = {}
    for r in get_all(f"{API}/compliance-rule/", platform=platform_id, depth=1):
        have_rules[(r.get("feature") or {}).get("name")] = r
    for body in compliance_rules:
        name = body["feature_name"]
        api_body = {k: v for k, v in body.items() if k not in ("feature_name", "platform_name")}
        api_body.update({"feature": feature_ids[name], "platform": platform_id})
        put("rule", f"{API}/compliance-rule/", have_rules.get(name), api_body, f"{rules['platform']} - {name}")
    for name in sorted(set(have_rules) - {f["name"] for f in features}, key=str):
        counts["not in file"] += 1
        out(f"  ! not in file  rule {rules['platform']} - {name} (left alone)")

    out(f"Remediation setting (platform {rules['platform']})")
    # Golden Config 3.1.0's remediation-setting filter takes the platform NAME in `platform`
    # (its id goes in `platform_id`); an id there is a 400 (session 27).
    have_rem = get_all(f"{API}/remediation-setting/", platform=rules["platform"])
    body = {"platform": platform_id, **{k: v for k, v in remediation.items() if k != "platform_name"}}
    put("remediation", f"{API}/remediation-setting/", have_rem[0] if have_rem else None, body, rules["platform"])

    out("\n" + ", ".join(f"{v} {k}" for k, v in counts.items())
        + ("" if write else "  (plan only: nothing written; --apply to write)"))
    return counts


def main() -> int:
    import requests  # only needed here, on the lab host

    rules = load()
    s = requests.Session()
    s.headers.update({"Authorization": f"Token {token()}", "Accept": "application/json"})
    sync(s, rules, write="--apply" in sys.argv)
    return 0


if __name__ == "__main__":
    sys.exit(main())
