"""Validate the Git-sourced config contexts the way Nautobot would, before they reach main.

Nautobot enforces a context's JSON Schema on UI/API edits, but a Git sync saves
config contexts without that check. This script closes the gap in CI:

  - every schema in config_context_schemas/ is a valid Draft 7 schema
  - every context in config_contexts/ names a schema that exists here, and its
    data validates with the same call Nautobot makes:
        Draft7Validator(schema, format_checker=Draft7Validator.FORMAT_CHECKER)
  - semantic checks JSON Schema can't express (CIDR prefixes are real prefixes)
  - every service address lab-services names (TACACS+, NTP, syslog, DNS servers) is
    declared in nautobot/seed/sites.yaml `services`, which the seed loads into IPAM and
    DNS: one declaration per address (docs/02 §5.10)
  - a self-test proves each schema REJECTS known-bad data: for lab-services a
    bad address, one server instead of two, an exec timeout over 5, an unknown
    key; for lab-bgp a missing or unknown endpoint role, GTSM over 254, a 100 %
    warning, BFD as a string, a public community ASN; for lab-nornir the SSH port, a
    port written as a string, an unknown key, enable sent, the certificate check off,
    plain HTTP, a missing NAPALM block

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
    # RFC 4271 §10: keepalive one third of the hold time. A schema cannot compare two fields.
    for role, r in data.get("bgp", {}).get("roles", {}).items():
        t = r.get("timers")
        if t and t["keepalive_s"] * 3 > t["hold_s"]:
            raise ValueError(f"{role}: keepalive {t['keepalive_s']} s is more than a third of hold {t['hold_s']} s")


SERVICE_PATHS = (("aaa", "tacacs", "servers"), ("ntp", "servers"), ("logging", "servers"), ("dns", "servers"))


def undeclared_services(context: dict, services: dict) -> list[str]:
    """Service addresses the context names that sites.yaml `services` does not declare."""
    declared = set(services.values())
    out = []
    for path in SERVICE_PATHS:
        node = context
        for key in path:
            node = (node or {}).get(key)
        out += [f"{'.'.join(path)} {a}" for a in node or [] if a not in declared]
    return out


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

    print("Service addresses: declared once, in nautobot/seed/sites.yaml")
    services = yaml.safe_load((ROOT / "nautobot" / "seed" / "sites.yaml").read_text()).get("services", {})
    ctx = contexts.get("lab-services.yml", {})
    missing = undeclared_services(ctx, services)
    report(not missing, "lab-services: every server address is in sites.yaml services", "; ".join(missing))
    probe = copy.deepcopy(ctx)
    probe["ntp"]["servers"] = ["10.255.100.31", "10.255.100.39"]
    report(bool(undeclared_services(probe, services)), "self-test: an undeclared NTP server address is caught")

    print("Self-test: each schema must reject bad data")
    roles = lambda d: d["bgp"]["roles"]  # noqa: E731
    napalm = lambda d: d["nautobot_plugin_nornir"]["connection_options"]["napalm"]["extras"]["optional_args"]  # noqa: E731
    bad_cases = {
        ("lab-services.yml", "lab-services"): {
            "an impossible address (10.255.100.311)": lambda d: d["ntp"]["servers"].__setitem__(0, "10.255.100.311"),
            "one TACACS+ server instead of two": lambda d: d["aaa"]["tacacs"]["servers"].pop(),
            "exec timeout over 5 minutes": lambda d: d["login"].__setitem__("exec_timeout_minutes", 10),
            "an unknown key": lambda d: d["ntp"].__setitem__("sever", "typo"),
            "a secret value where a group name belongs": lambda d: d["ntp"].__setitem__("secrets_group", "S3cr3t!"),
            "DNS on with one server": lambda d: (d["dns"].__setitem__("enabled", True), d["dns"]["servers"].pop()),
            "TLS 1.1 allowed": lambda d: d["management"]["tls"]["versions"].append("1.1"),
            "a TLS profile without the intermediate chain": lambda d: d["management"]["tls"].pop("chain"),
            "a 1-minute lockout": lambda d: d["login"].__setitem__("lockout_minutes", 1),
            "an SSH MAC using SHA-1": lambda d: d["login"]["ssh"]["macs"].append("hmac-sha1"),
            "SHA-1 SSH key exchange": lambda d: d["login"]["ssh"]["key_exchange"].append("diffie-hellman-group14-sha1"),
            "SSH without FIPS restrictions": lambda d: d["login"]["ssh"].__setitem__("fips_restrictions", False),
            "an 8-character password minimum": lambda d: d["management"]["security"].__setitem__("password_min_length", 8),
            "one syslog server instead of two": lambda d: d["logging"]["servers"].pop(),
            "plain UDP syslog": lambda d: d["logging"]["transport"].__setitem__("protocol", "udp"),
            "BSD (RFC 3164) syslog format": lambda d: d["logging"].__setitem__("format", "rfc3164"),
            "one DHCP relay server instead of the HA pair": lambda d: d["dhcp"]["relay"]["servers"].pop(),
            "three DHCP relay servers": lambda d: d["dhcp"]["relay"]["servers"].append("10.0.30.12"),
            "DHCP relay without roles": lambda d: d["dhcp"]["relay"].pop("roles"),
            "a DHCP lease of 60 seconds": lambda d: d["dhcp"].update(lease_seconds=60),
            "no DHCP lease time": lambda d: d["dhcp"].pop("lease_seconds"),
            "a DDNS TTL of 300 seconds (NIST minimum 1800)": lambda d: d["dhcp"]["ddns"].update(ttl_seconds=300),
            "no DDNS block": lambda d: d["dhcp"].pop("ddns"),
            "a pool subdomain of two labels": lambda d: d["dhcp"]["ddns"].update(pool_subdomain="dyn.x"),
            "a generated prefix with a capital": lambda d: d["dhcp"]["ddns"].update(generated_prefix="DHCP"),
        },
        ("lab-bgp.yml", "lab-bgp"): {
            "a missing endpoint role": lambda d: roles(d).pop("bgp-core-downlink"),
            "an endpoint role the seed does not create": lambda d: roles(d).__setitem__("bgp-typo", roles(d)["bgp-core-ibgp"]),
            "GTSM hops over 254": lambda d: roles(d)["bgp-branch-uplink"].__setitem__("gtsm_max_hops", 255),
            "a maximum-routes warning at 100 %": lambda d: d["bgp"]["maximum_routes"].__setitem__("warning_percent", 100),
            "BFD written as a string": lambda d: roles(d)["bgp-core-downlink"].__setitem__("bfd", "yes"),
            "a public community ASN": lambda d: d["bgp"].__setitem__("community_asn", 3356),
            "a hold time under 3 s (RFC 4271)": lambda d: roles(d)["bgp-core-ibgp"]["timers"].__setitem__("hold_s", 2),
            "timers without a hold time": lambda d: roles(d)["bgp-core-ibgp"]["timers"].pop("hold_s"),
            "a keepalive over a third of the hold time": lambda d: roles(d)["bgp-core-ibgp"]["timers"].__setitem__("keepalive_s", 5),
        },
        ("lab-nornir.yml", "lab-nornir"): {
            "the SSH port (22): the backups read over eAPI": lambda d: d.__setitem__("tcp_port", 22),
            "the port written as a string": lambda d: d.__setitem__("tcp_port", "443"),
            "an unknown key": lambda d: d.__setitem__("tcp-port", 443),
            "enable sent (force_no_enable false)": lambda d: napalm(d).__setitem__("force_no_enable", False),
            "the certificate check off": lambda d: napalm(d).__setitem__("enforce_verification", False),
            "eAPI over plain HTTP": lambda d: napalm(d).__setitem__("transport", "http"),
            "no NAPALM block": lambda d: d["nautobot_plugin_nornir"]["connection_options"].pop("napalm"),
            "a NAPALM secret in the context": lambda d: napalm(d).__setitem__("secret", "S3cr3t"),
        },
    }
    for (fname, schema_name), cases in bad_cases.items():
        base = {k: v for k, v in contexts.get(fname, {}).items() if k != "_metadata"}
        for label, mutate in cases.items():
            data = copy.deepcopy(base)
            try:
                mutate(data)
                validate(schemas[schema_name], data)
                semantic(data)
                report(False, f"{schema_name}: rejects {label}", "accepted")
            except (ValidationError, ValueError):
                report(True, f"{schema_name}: rejects {label}")
            except (KeyError, IndexError) as err:
                report(False, f"{schema_name}: rejects {label}", f"test data missing {err}")

    print(f"\n{'All checks passed.' if not failed else f'{failed} check(s) FAILED.'}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
