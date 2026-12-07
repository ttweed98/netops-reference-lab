"""The diagram (docs/img/topology-v1.svg, also on devnetauto.com/lab) never lags the lab.

A build that adds a node or a service fails CI here until the diagram shows it: the nodes come
from topology/lab.clab.yml, the services from nautobot/seed/sites.yaml, the same files the lab
is built from.
"""

import importlib.util
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent.parent
spec = importlib.util.spec_from_file_location("topology_diagram", ROOT / "docs" / "img" / "topology.py")
topo = importlib.util.module_from_spec(spec)
spec.loader.exec_module(topo)

SEED = yaml.safe_load((ROOT / "nautobot" / "seed" / "sites.yaml").read_text())
SVG = (ROOT / "docs" / "img" / "topology-v1.svg").read_text()
TEXTS = set(re.findall(r">([^<]+)</text>", SVG))


def test_every_lab_node_is_drawn():
    nodes = yaml.safe_load((ROOT / "topology" / "lab.clab.yml").read_text())["topology"]["nodes"]
    missing = sorted(n for n in nodes if n not in TEXTS)
    assert not missing, f"nodes in topology/lab.clab.yml not on the diagram: {missing} (docs/img/topology.py)"


def test_every_declared_service_is_on_a_card():
    on_cards = {n for c in topo.CARDS for n in c.get("services", [])}
    missing = sorted(set(SEED["services"]) - on_cards)
    assert not missing, f"services in sites.yaml not on the diagram: {missing} (add them to a card in docs/img/topology.py)"
    unknown = sorted(on_cards - set(SEED["services"]))
    assert not unknown, f"cards name services the seed does not declare: {unknown}"


def test_a_planned_card_names_nothing_already_built():
    built = {n for c in topo.CARDS if "planned" in c for n in c["planned"] if n in SEED["services"]}
    assert not built, f"declared in the seed, so built: draw them as built, not planned: {sorted(built)}"


def test_the_committed_svg_is_the_scripts_output():
    assert SVG == topo.draw(SEED), "docs/img/topology-v1.svg differs: run uv run python docs/img/topology.py and commit it"


def test_card_addresses_come_from_the_seed():
    assert topo.addresses(SEED, ["tacacs-01", "tacacs-02"]) == "10.255.100.21 · .22"
