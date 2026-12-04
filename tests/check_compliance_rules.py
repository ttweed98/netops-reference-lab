"""Check the Golden Config compliance rules against every rendered config (design doc §4.14).

compliance/arista_eos.yml defines one compliance feature per template feature, by
"Config to Match" prefixes. This check uses the same netutils code Golden Config
uses (EOS parser + section_config, pinned to the Nautobot image's version) and
proves, for every router's golden file in tests/expected/:

  1. every top-level line matches EXACTLY ONE feature (no blind spot, no overlap)
  2. the features' sections, taken together, hold every parsed line once
     (so child lines and the multi-line banner land in the right feature)
  3. every feature names an existing template and has a well-formed entry
  4. no prefix of one feature starts with a prefix of another feature
     (a future line could then match both)

Then it proves the check itself works (self-tests): an uncovered line, an
overlapping rule and a missing template must each be refused.

Usage (from the repo's top folder):
    uv run python tests/check_compliance_rules.py
"""

import copy
import sys
from pathlib import Path

import yaml
from netutils.config.compliance import parser_map, section_config

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "compliance" / "arista_eos.yml"
EXPECTED = ROOT / "tests" / "expected"
TEMPLATES = ROOT / "templates" / "arista_eos"
IGNORED_TOP_LINES = {"end"}  # EOS's end-of-config marker, not configuration
FEATURE_KEYS = {"name", "template", "description", "ordered", "remediation", "match"}


def problems_in(rules, configs):
    """Return a list of problems; empty means the rules are sound for these configs."""
    out = []
    os_name = rules.get("platform")
    if os_name not in parser_map:
        return [f"platform {os_name!r} has no netutils parser"]

    features = rules.get("features") or []
    names = [f.get("name") for f in features]
    if len(set(names)) != len(names):
        out.append("feature names are not unique")
    for f in features:
        if set(f) != FEATURE_KEYS:
            out.append(f"feature {f.get('name')!r}: keys must be exactly {sorted(FEATURE_KEYS)}")
            continue
        if not (TEMPLATES / f"{f['template']}.j2").is_file():
            out.append(f"feature {f['name']!r}: template {f['template']!r} not found")
        if not f["match"] or not all(isinstance(m, str) and m for m in f["match"]):
            out.append(f"feature {f['name']!r}: match must be a list of prefixes")
    if out:
        return out

    for a in features:
        for b in features:
            if a is b:
                continue
            for pa in a["match"]:
                for pb in b["match"]:
                    if pa.startswith(pb):
                        out.append(f"prefix {pa!r} ({a['name']}) starts with {pb!r} ({b['name']})")

    for device, cfg in configs.items():
        parsed = [line for line in parser_map[os_name](cfg).config_lines if line.config_line]
        top = [line.config_line for line in parsed if not line.parents]
        for line in top:
            if line.strip() in IGNORED_TOP_LINES:
                continue
            owners = [f["name"] for f in features if any(line.startswith(p) for p in f["match"])]
            if len(owners) != 1:
                what = "no feature" if not owners else f"{len(owners)} features ({', '.join(owners)})"
                out.append(f"{device}: {line.splitlines()[0]!r} matches {what}")

        sections = []
        for f in features:
            text = section_config(
                {"name": f["name"], "ordered": f["ordered"], "section": f["match"]}, cfg, os_name
            )
            sections += [ln for ln in text.splitlines() if ln.strip()]
        wanted = []
        for line in parsed:
            if line.config_line.strip() in IGNORED_TOP_LINES and not line.parents:
                continue
            wanted += [ln for ln in line.config_line.splitlines() if ln.strip()]
        if sorted(sections) != sorted(wanted):
            missing = set(wanted) - set(sections)
            extra = set(sections) - set(wanted)
            out.append(f"{device}: sections differ from the parsed config "
                       f"(missing {sorted(missing)[:3]}, extra {sorted(extra)[:3]})")
    return out


def main():
    rules = yaml.safe_load(RULES.read_text())
    configs = {p.stem: p.read_text() for p in sorted(EXPECTED.glob("*.cfg"))}
    if not configs:
        print("FAIL  no golden files in tests/expected/")
        return 1

    failed = 0
    found = problems_in(rules, configs)
    lines = sum(
        len([ln for ln in parser_map[rules["platform"]](c).config_lines
             if ln.config_line and not ln.parents and ln.config_line.strip() not in IGNORED_TOP_LINES])
        for c in configs.values()
    )
    if found:
        failed += 1
        print(f"FAIL  {RULES.relative_to(ROOT)} against {len(configs)} routers:")
        for p in found:
            print(f"        {p}")
    else:
        print(f"ok    {len(rules['features'])} features cover every top-level line of {len(configs)} routers "
              f"exactly once ({lines} top-level lines)")

    any_cfg = next(iter(configs.values()))
    bad = {
        "an uncovered line": (rules, {"x": any_cfg.replace("\nend", "\nsnmp-server contact lab\nend")}),
        "an overlapping rule": (
            {**rules, "features": rules["features"] + [{**copy.deepcopy(rules["features"][-1]), "name": "dup"}]},
            configs,
        ),
        "a missing template": (
            {**rules, "features": [{**copy.deepcopy(rules["features"][0]), "template": "nope"}]
             + rules["features"][1:]},
            configs,
        ),
    }
    for label, (r, c) in bad.items():
        if problems_in(r, c):
            print(f"ok    self-test: refuses {label}")
        else:
            failed += 1
            print(f"FAIL  self-test: accepted {label}")

    print("All checks passed." if not failed else f"{failed} check(s) FAILED.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
