"""Offline tests for the backup Config Replace rules (docs/06 B5, section 4).

The rules are applied exactly as Golden Config 3.1.0 applies them: every rule for the
platform, ordered by name, through netutils' sanitize_config (re.sub, re.MULTILINE).
A router's running config is simulated from each intended config by writing every secret
the way EOS shows it (type 7, or a SHA-512 hash) with a stand-in value.
"""

import importlib.util
import re
from pathlib import Path

import pytest
import yaml
from netutils.config.clean import sanitize_config

ROOT = Path(__file__).resolve().parents[2]
EXPECTED = ROOT / "tests" / "expected"
_spec = importlib.util.spec_from_file_location("backup_rules", ROOT / "nautobot" / "setup" / "backup_rules.py")
backup_rules = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(backup_rules)

STAND_IN_7 = "0A1B2C3D4E5F60718293A4B5C6D7E8F9STANDIN7"
STAND_IN_HASH = "$6$standinSALT$STANDINhashSTANDINhashSTANDINhashSTANDINhashSTANDINhash/"
ROUTERS = sorted(p.stem for p in EXPECTED.glob("*.cfg"))


def rules_in_golden_config_order() -> list[dict]:
    """As Golden Config applies them: ordered by name, and as Nautobot stores them, trimmed
    (its API strips leading and trailing spaces from text fields)."""
    data = yaml.safe_load(backup_rules.RULES_FILE.read_text())
    return [{"regex": r["regex"].strip(), "replace": r["replace"].strip()}
            for r in sorted(data["rules"], key=lambda r: r["name"])]


def as_router_shows_it(intended: str) -> str:
    """The intended config with every secret written as EOS writes it (a stand-in value)."""
    out = []
    for line in intended.splitlines():
        m = backup_rules.SECRET_LINE.match(line)
        if m and m["form"] == "0":
            line = f"{m['head']} 7 {STAND_IN_7}"
        elif m:
            line = f"{m['head']} sha512 {STAND_IN_HASH}"
        out.append(line)
    return "\n".join(out) + "\n"


def backup_of(running: str) -> str:
    return sanitize_config(running, rules_in_golden_config_order())


def test_rules_file_is_what_intent_gives():
    assert backup_rules.RULES_FILE.read_text() == backup_rules.dump(backup_rules.generate()), \
        "backup_rules/arista_eos.yml is stale: run nautobot/setup/backup_rules.py and commit it"


def test_one_intent_rule_per_distinct_secret_line_plus_catch_alls():
    lines = {line for r in ROUTERS for line in (EXPECTED / f"{r}.cfg").read_text().splitlines()
             if "get_secret_by_secret_group_name" in line}
    names = [r["name"] for r in yaml.safe_load(backup_rules.RULES_FILE.read_text())["rules"]]
    assert sum(n.startswith("10-intent-") for n in names) == len(lines)
    assert sum(n.startswith("90-catchall-") for n in names) == len(backup_rules.CATCHALL)
    assert len(names) == len(set(names))


@pytest.mark.parametrize("router", ROUTERS)
def test_backup_equals_intended_and_holds_no_secret(router):
    intended = (EXPECTED / f"{router}.cfg").read_text()
    running = as_router_shows_it(intended)
    assert STAND_IN_7 in running or STAND_IN_HASH in running  # the simulation did put secrets in
    backup = backup_of(running)
    assert "STANDIN" not in backup
    assert backup.rstrip("\n") == intended.rstrip("\n")


@pytest.mark.parametrize("line, kept", [
    ("   neighbor 10.9.9.9 password 7 ABCDEF0123456789", "   neighbor 10.9.9.9 password 7 <removed>"),
    ("tacacs-server host 10.255.100.99 vrf MGMT key 7 ABCDEF0123456789",
     "tacacs-server host 10.255.100.99 vrf MGMT key 7 <removed>"),
    ("ntp authentication-key 9 sha1 7 ABCDEF0123456789", "ntp authentication-key 9 sha1 7 <removed>"),
    ("username someone privilege 1 role network-operator secret sha512 $6$salt$hash",
     "username someone privilege 1 role network-operator secret sha512 <removed>"),
    ("enable password sha512 $6$salt$hash", "enable password sha512 <removed>"),
])
def test_a_secret_added_by_hand_is_removed_not_stored(line, kept):
    running = as_router_shows_it((EXPECTED / "br1-rtr-01.cfg").read_text()) + line + "\n"
    backup = backup_of(running)
    assert kept in backup.splitlines()
    assert "ABCDEF0123456789" not in backup and "$6$salt$hash" not in backup


def test_no_rule_touches_an_intended_line():
    """Rules turn router values into references; a line already in intended form stays as it is."""
    for router in ROUTERS:
        intended = (EXPECTED / f"{router}.cfg").read_text()
        assert backup_of(intended) == intended


def test_an_unknown_secret_line_in_intent_stops_the_generator(tmp_path):
    (tmp_path / "x.cfg").write_text('snmp-server user x 7 {{ "lab-x" | get_secret_by_secret_group_name("key") }}\n')
    with pytest.raises(ValueError):
        backup_rules.intent_rules(tmp_path)


def test_no_rule_starts_or_ends_with_a_space():
    """Nautobot trims stored text, so a leading indent in a replacement would be lost."""
    for r in yaml.safe_load(backup_rules.RULES_FILE.read_text())["rules"]:
        for field in ("name", "regex", "replace", "description"):
            assert r[field] == r[field].strip(), f"{r['name']}: {field}"


def test_regexes_compile_and_replacements_reference_only_their_groups():
    for r in yaml.safe_load(backup_rules.RULES_FILE.read_text())["rules"]:
        compiled = re.compile(r["regex"], re.MULTILINE)
        refs = {int(g) for g in re.findall(r"\\(\d)", r["replace"])}
        assert refs <= set(range(1, compiled.groups + 1)), r["name"]
