"""gnmic's targets file (docs/07 step d) is what Nautobot's intent says, never hand-edited.

CI can't reach Nautobot, so it renders from the committed fixtures (the SoTAgg exports, which
`nautobot/setup/export_fixtures.py` keeps equal to Nautobot); on the lab host,
`uv run python -m collector targets --check` compares with Nautobot itself.
"""

import json
from pathlib import Path

import pytest

from collector import targets

ROOT = Path(__file__).resolve().parent.parent.parent
FIXTURES = sorted((ROOT / "tests" / "fixtures").glob("*.json"))


def fixtures():
    return [json.loads(p.read_text()) for p in FIXTURES]


def test_committed_file_is_rendered_from_intent():
    assert targets.OUT.read_text() == targets.render(targets.from_fixtures(fixtures())), \
        "observability/gnmic/targets.yaml differs from intent: run uv run python -m collector targets"


def test_every_active_router_and_only_those():
    names = {t.name for t in targets.from_fixtures(fixtures())}
    active = {f["hostname"] for f in fixtures() if f["status"]["name"] == "Active"}
    assert names == active and names, names


def test_target_carries_mgmt_address_port_and_certificate_name():
    text = targets.render([targets.Target("br9-rtr-01", "10.255.9.1", "mgmt.netops.internal")])
    assert "br9-rtr-01:\n  address: 10.255.9.1:6030\n  tls-server-name: br9-rtr-01.mgmt.netops.internal\n" in text


def test_a_router_not_active_is_left_out():
    f = fixtures()[0] | {"status": {"name": "Staged"}}
    assert targets.from_fixtures([f]) == []


def test_another_platform_is_left_out():
    f = fixtures()[0] | {"platform": {"name": "linux", "network_driver": "linux"}}
    assert targets.from_fixtures([f]) == []


def test_refuses_an_empty_list():
    with pytest.raises(ValueError):
        targets.render([])


def test_live_routers_filtered_on_status():
    class R:
        def __init__(self, name, status):
            self.name, self.ip, self.status, self.tls = name, "10.255.1.1", status, {"domain": "mgmt.netops.internal"}
    got = targets.from_routers([R("a", "Active"), R("b", "Staged"), R("c", "Planned")])
    assert [t.name for t in got] == ["a"]


def test_no_credentials_in_the_file():
    text = targets.OUT.read_text().lower()
    assert "password" not in text and "username" not in text and "skip-verify" not in text
