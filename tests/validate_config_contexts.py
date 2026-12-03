"""Validate the Git-sourced config contexts the way Nautobot would, before they reach main.

Nautobot enforces a context's JSON Schema on UI/API edits, but a Git sync saves
config contexts without that check. This script closes the gap in CI:

  - every schema in config_context_schemas/ is a valid Draft 7 schema
  - every context in config_contexts/ names a schema that exists here, and its
    data validates with the same call Nautobot makes:
        Draft7Validator(schema, format_checker=Draft7Validator.FORMAT_CHECKER)
  - semantic checks JSON Schema can't express (CIDR prefixes are real prefixes)
  - a self-test proves the schemas REJECT known-bad data (a bad address,
    one server instead of two, an exec timeout over 5, an unknown key)

Usage (from the repo's top folder):
    uv run python tests/validate_config_contexts.py
"""

import copy
import ipaddress
import sys
from pathlib import Path

import yaml
from jsonschema.exceptions import SchemaError, ValidationError
from jsonschema.validators import Draft7Validator

ROOT = Path(__file__).resolve().parent.parent
failed = 0


def report(ok, name, detail=""):
    global failed
    failed += not ok
    print(f"  {'PASS' if ok else 'FAIL'}  {name}{f' ({detail})' if detail and not ok else ''}")


def load_dir(folder):
    out = {}
    for path in sorted((ROOT / folder).glob("*.y*ml")) + sorted((ROOT / folder).glob("*.json")):
        out[path.name] = yaml.safe_load(path.read_text())
    return out


def validate(schema, data):
    """Nautobot's own check (nautobot/extras/models/models.py)."""
    Draft7Validator(schema, format_checker=Draft7Validator.FORMAT_CHECKER).validate(data)


def semantic(data):
    for prefix in data.get("management", {}).get("allowed_sources", []):
        ipaddress.IPv4Network(prefix, strict=True)  # raises on a bad or host-bit-set prefix


def main():
    schemas = {}
    print("Schemas")
    for fname, doc in load_dir("config_context_schemas").items():
        name = doc["_metadata"]["name"]
        try:
            Draft7Validator.check_schema(doc["data_schema"])
            schemas[name] = doc["data_schema"]
            report(True, f"{fname}: valid Draft 7 schema '{name}'")
        except SchemaError as err:
            report(False, f"{fname}: schema '{name}'", err.message)

    print("Config contexts")
    contexts = load_dir("config_contexts")
    for fname, doc in contexts.items():
        meta = doc.get("_metadata", {})
        schema_name = meta.get("config_context_schema")
        data = {k: v for k, v in doc.items() if k != "_metadata"}
        if schema_name not in schemas:
            report(False, f"{fname}: names a schema", f"schema '{schema_name}' not found")
            continue
        try:
            validate(schemas[schema_name], data)
            semantic(data)
            report(True, f"{fname}: validates against '{schema_name}'")
        except (ValidationError, ValueError) as err:
            report(False, f"{fname}: validates against '{schema_name}'", getattr(err, "message", str(err)))

    print("Self-test: the schema must reject bad data")
    base = {k: v for k, v in contexts.get("lab-services.yml", {}).items() if k != "_metadata"}
    bad_cases = {
        "an impossible address (10.255.100.311)": lambda d: d["ntp"]["servers"].__setitem__(0, "10.255.100.311"),
        "one TACACS+ server instead of two": lambda d: d["aaa"]["tacacs"]["servers"].pop(),
        "exec timeout over 5 minutes": lambda d: d["login"].__setitem__("exec_timeout_minutes", 10),
        "an unknown key": lambda d: d["ntp"].__setitem__("sever", "typo"),
        "a secret value where a group name belongs": lambda d: d["ntp"].__setitem__("secrets_group", "S3cr3t!"),
        "DNS on with one server": lambda d: (d["dns"].__setitem__("enabled", True), d["dns"]["servers"].pop()),
    }
    for label, mutate in bad_cases.items():
        data = copy.deepcopy(base)
        mutate(data)
        try:
            validate(schemas["lab-services"], data)
            report(False, f"rejects {label}", "accepted")
        except ValidationError:
            report(True, f"rejects {label}")

    print(f"\n{'All checks passed.' if not failed else f'{failed} check(s) FAILED.'}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
