"""Render every router's intended config from the committed fixtures and check it.

This is what CI runs (design doc §4.6). GitHub's runners cannot reach the lab's
Nautobot, so the input is tests/fixtures/<device>.json, exported from Nautobot's
SoTAgg query by nautobot/setup/export_fixtures.py.

For each device:
  1. Render templates/arista_eos.j2 with Golden Config's Jinja settings
     (StrictUndefined, trim_blocks, no lstrip_blocks): a missing value fails the
     render instead of leaving a gap.
  2. Postprocessing dry run: render the result a second time with a stand-in for
     Golden Config's get_secret_by_secret_group_name filter. Every secret reference
     must name a Secrets Group the seed creates and a secret type it holds; nothing
     may be left unrendered. Real values are never used here.
  3. Must-have lines (design doc §4.5): the lines that keep the router reachable and
     manageable. A missing one fails CI.
  4. Golden-file diff: the rendered config must equal tests/expected/<device>.cfg.
     Any change to templates or intent shows up as a reviewable diff.

Usage (from the repo's top folder):
    uv run python tests/render_configs.py            # check (what CI runs)
    uv run python tests/render_configs.py --update   # accept: rewrite tests/expected/
"""

import argparse
import difflib
import json
import re
import sys
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, StrictUndefined
from jinja2.sandbox import SandboxedEnvironment

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"
EXPECTED = ROOT / "tests" / "expected"
TEMPLATE = "templates/arista_eos.j2"

# Secrets Groups the seed creates (nautobot/seed/seed.py) and the type each holds.
KNOWN_GROUPS = {"lab-tacacs": "key", "lab-ntp": "key", "lab-local-account": "secret"}
BGP_GROUP = re.compile(r"^lab-bgp-as650\d\d$")

# Stand-in values for the postprocessing dry run and the on-device check. Not secrets:
# the hash is of the public string "dummy-not-a-real-password" with a fixed salt.
DUMMY_SHA512 = ("$6$dummysaltdummy1$y2RHSbrdKz31Q3XrYoIIW11LlN3qu3C2HkZmLP5NfkEgdmF0VJX3"
                "wwhPS5zj6JbugCBb.0krpdGw71gFaqlWv0")

# Must-have lines (design doc §4.5). Each is a regex matched against whole lines.
MUST_HAVE = {
    "VRF MGMT": r"vrf instance MGMT",
    "Management0 in VRF MGMT": r"interface Management0\n   vrf MGMT\n   ip address 10\.255\.\d+\.\d+/16",
    "MGMT default route": r"ip route vrf MGMT 0\.0\.0\.0/0 10\.255\.255\.254",
    "eAPI in VRF MGMT": r"management api http-commands\n(   .*\n)*?   vrf MGMT\n      no shutdown",
    "gNMI in VRF MGMT": r"management api gnmi\n   transport grpc default\n(      .*\n)*?      vrf MGMT",
    # docs/07 M3: without these, a read-only account could run a gNMI Set (docs/07 section 10)
    "gNMI calls authorized per call": r"management api gnmi\n   transport grpc default\n(      .*\n)*?      authorization requests",
    "gNMI calls accounted": r"management api gnmi\n   transport grpc default\n(      .*\n)*?      accounting requests",
    "AAA login with local fallback": r"aaa authentication login default group \S+ local",
    "AAA exec authorization with local fallback": r"aaa authorization exec default group \S+ local",
    "local account of last resort": r"username breakglass privilege 15 role network-admin secret sha512 \S+",
    "built-in admin removed": r"no username admin",
    "SSH reachable in VRF MGMT": r"management ssh\n(   .*\n)*?   vrf MGMT\n      no shutdown",
}


# How Golden Config hands the query result to the template (nornir-nautobot 5.0.1):
# generate_config calls task.run(**task.host, task=template_file, template=..., path=...,
# jinja_filters=..., jinja_env=..., logger=...), and template_file renders with
# (host=..., obj=..., **rest). Nornir's Task takes `name` and `severity_level` for
# itself, so a top-level key with any of these names never reaches the template
# (or breaks the call). The query must not return them; CI fails if it does.
NORNIR_RESERVED = {"name", "severity_level", "task", "template", "path", "jinja_filters",
                   "jinja_env", "logger", "nornir", "processors", "global_dry_run",
                   "parent_task", "host", "obj"}


def first_pass_env():
    """Golden Config's environment: a SandboxedEnvironment with its jinja_env settings.
    keep_trailing_newline keeps the golden files' final newline; Golden Config's stored
    copy has none, which nautobot/setup/golden_config.py allows for."""
    return SandboxedEnvironment(loader=FileSystemLoader(str(ROOT)), undefined=StrictUndefined,
                                trim_blocks=True, lstrip_blocks=False, keep_trailing_newline=True)


def render_intended(env, data):
    """Render one device the way Golden Config does; refuse keys Golden Config would drop."""
    clash = sorted(NORNIR_RESERVED & set(data))
    if clash:
        raise ValueError(f"query returns top-level key(s) {clash}, which Golden Config never passes to "
                         "the template; alias them in graphql_queries/sotagg.graphql (e.g. hostname: name)")
    return env.get_template(TEMPLATE).render(**data)


def postprocess(config, device):
    """Second render, as Golden Config's render_secrets does, with dummy values."""
    problems = []

    def fake_secret(group, secret_type, secret_access_type="Generic"):
        wanted = "password" if BGP_GROUP.match(group) else KNOWN_GROUPS.get(group)
        if wanted is None:
            problems.append(f"unknown Secrets Group '{group}'")
        elif secret_type != wanted:
            problems.append(f"group '{group}' holds '{wanted}', template asks for '{secret_type}'")
        if secret_type == "secret":
            return DUMMY_SHA512  # EOS checks the hash format, so the stand-in must be a real one
        return "Dummy" + re.sub(r"[^A-Za-z0-9]", "", group.title())

    env = Environment(undefined=StrictUndefined, keep_trailing_newline=True)
    env.filters["get_secret_by_secret_group_name"] = fake_secret
    rendered = env.from_string(config).render()
    if re.search(r"\{\{|\{%|\}\}|%\}", rendered):
        problems.append("unrendered Jinja left after postprocessing")
    return rendered, problems


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--update", action="store_true", help="write the rendered configs as the new golden files")
    args = parser.parse_args()

    env = first_pass_env()
    fixtures = sorted(FIXTURES.glob("*.json"))
    if not fixtures:
        sys.exit(f"No fixtures in {FIXTURES.relative_to(ROOT)}/; run nautobot/setup/export_fixtures.py first.")
    EXPECTED.mkdir(parents=True, exist_ok=True)
    failed = 0

    for path in fixtures:
        data = json.loads(path.read_text())
        device = path.stem
        errors = []
        try:
            config = render_intended(env, data)
        except Exception as err:  # noqa: BLE001 - report any render failure per device
            print(f"  FAIL  {device}: render error: {err}")
            failed += 1
            continue

        resolved, problems = postprocess(config, device)
        errors += problems
        errors += [f"must-have missing: {label}" for label, rx in MUST_HAVE.items()
                   if not re.search(rx, resolved)]

        golden = EXPECTED / f"{device}.cfg"
        if args.update:
            golden.write_text(config)
        elif not golden.exists():
            errors.append(f"no golden file {golden.relative_to(ROOT)} (run with --update after review)")
        elif golden.read_text() != config:
            diff = difflib.unified_diff(golden.read_text().splitlines(), config.splitlines(),
                                        f"expected/{device}.cfg", f"rendered/{device}", lineterm="")
            errors.append("differs from its golden file:\n" + "\n".join(diff))

        if errors:
            failed += 1
            print(f"  FAIL  {device}")
            for e in errors:
                print("        " + e.replace("\n", "\n        "))
        else:
            refs = len(re.findall(r"get_secret_by_secret_group_name", config))
            print(f"  ok    {device:<12} {len(config.splitlines()):>4} lines, {refs} secret references"
                  f"{', golden file written' if args.update else ''}")

    print(f"\n{len(fixtures) - failed} of {len(fixtures)} passed.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
