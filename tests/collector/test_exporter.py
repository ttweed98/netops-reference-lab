"""The collector exporter (docs/07 step e, E1-E8), offline.

Intent comes from the committed fixtures (the same SoTAgg shape the exporter reads live); the eAPI
replies are trimmed copies of what br1 and dc-core-01 returned to svc-collector on 2026-12-08
(tests/ceos/collector_eapi_check.py, step-e-eapi-20261208T104952Z).
"""

import json
import re
import threading
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from collector import exporter as ex

ROOT = Path(__file__).resolve().parent.parent.parent
FIXTURES = [json.loads(p.read_text()) for p in sorted((ROOT / "tests" / "fixtures").glob("*.json"))]
BRANCHES = ["br1-rtr-01", "br2-rtr-01", "br3-rtr-01", "br4-rtr-01"]
CORES = ["dc-core-01", "dc-core-02"]

BFD_BR1 = {"vrfs": {"default": {
    "ipv4Neighbors": {
        "10.1.1.2": {"peerStats": {"Ethernet2": {"status": "up", "lastDown": 0.0, "l3intf": "Ethernet2"}}},
        "10.1.1.0": {"peerStats": {"Ethernet1": {"status": "up", "lastDown": 0.0, "l3intf": "Ethernet1"}}}},
    "ipv6Neighbors": {}, "ipv4InitiatorNeighbors": {}}}}
DOT1X_BR1 = {"interfaces": {"Ethernet3": {"portControl": "controlled", "hostMode": "singleHost",
                                          "portAuthorizationState": "authorized",
                                          "supplicantMacs": {"aa:c1:ab:90:0f:e9": 3600}}}}
SNOOPING_BR1 = {"enabled": True, "detail_": {}, "vlanCounters": {
    "60": {"vlan": 60, "requestsReceived": 73, "requestsForwarded": 73, "requestsDropped": 0,
           "repliesReceived": 73, "repliesForwarded": 73, "repliesDropped": 0, "resetTime": 1796596935.8,
           "interfaces": {}},
    "10": {"vlan": 10, "requestsReceived": 72, "requestsForwarded": 72, "requestsDropped": 0,
           "repliesReceived": 72, "repliesForwarded": 72, "repliesDropped": 0, "resetTime": 1796596935.8,
           "interfaces": {}}}}


@pytest.fixture(scope="module")
def intent():
    return ex.intent_from(FIXTURES)


# --- intent ------------------------------------------------------------------------------------

def test_every_router_and_only_routers(intent):
    assert sorted(intent) == sorted(BRANCHES + CORES)
    assert {r["status"] for r in intent.values()} == {"Active"}


def test_bgp_sessions_as_docs_03(intent):
    """9 sessions, 18 ends: 2 per branch, 5 per core (4 branches + iBGP)."""
    assert {n: len(r["bgp"]) for n, r in intent.items()} == {**{b: 2 for b in BRANCHES}, **{c: 5 for c in CORES}}
    assert {b["peer_device"] for b in intent["br1-rtr-01"]["bgp"]} == set(CORES)
    assert {(b["peer"], b["peer_device"]) for b in intent["br1-rtr-01"]["bgp"]} == \
        {("10.1.1.0", "dc-core-01"), ("10.1.1.2", "dc-core-02")}
    assert "dc-core-02" in {b["peer_device"] for b in intent["dc-core-01"]["bgp"]}


def test_ports_are_physical_and_management_only(intent):
    ports = {p["interface"]: p["enabled"] for p in intent["br1-rtr-01"]["ports"]}
    assert ports == {**{f"Ethernet{i}": True for i in (1, 2, 3)}, **{f"Ethernet{i}": False for i in (4, 5, 6, 7)},
                     "Management0": True}
    assert "Ethernet8" in {p["interface"] for p in intent["dc-core-01"]["ports"]}


def test_cables_give_the_expected_lldp_neighbours(intent):
    cables = {(c["interface"], c["peer_device"], c["peer_interface"]) for c in intent["br1-rtr-01"]["cables"]}
    assert cables == {("Ethernet1", "dc-core-01", "Ethernet1"), ("Ethernet2", "dc-core-02", "Ethernet1"),
                      ("Ethernet3", "br1-host-01", "eth1")}
    for r in intent.values():
        assert "Management0" not in {c["interface"] for c in r["cables"]}, r["device"]


def test_dot1x_where_the_router_enforces_it(intent):
    for b in BRANCHES:
        assert intent[b]["dot1x"] == [{"interface": "Ethernet3", "host": b.replace("rtr", "host")}]
    for c in CORES:
        assert intent[c]["dot1x"] == []    # role dc-core is not in dot1x.roles


def test_a_router_not_active_enforces_nothing():
    f = json.loads((ROOT / "tests" / "fixtures" / "br1-rtr-01.json").read_text())
    f["status"]["name"] = "Staged"
    assert ex.router_intent(f)["dot1x"] == []


def test_snooping_on_the_relay_gateways_only(intent):
    assert {n for n, r in intent.items() if r["snooping"]} == set(BRANCHES)


def test_query_drops_secret_names_only():
    q = ex.sotagg_query()
    assert "secret" not in q
    full = (ROOT / "graphql_queries" / "sotagg.graphql").read_text()
    assert q.count("{") == q.count("}") and full.count("{") - q.count("{") == full.count("secret {")
    for keep in ("endpoints", "peer {", "connected_interface", "config_context", "primary_ip4"):
        assert keep in q


# --- eAPI replies --------------------------------------------------------------------------------

def test_parse_bfd():
    assert ex.parse_bfd(BFD_BR1) == [{"peer": "10.1.1.0", "interface": "Ethernet1", "up": True},
                                     {"peer": "10.1.1.2", "interface": "Ethernet2", "up": True}]
    down = json.loads(json.dumps(BFD_BR1))
    down["vrfs"]["default"]["ipv4Neighbors"]["10.1.1.0"]["peerStats"]["Ethernet1"]["status"] = "down"
    assert ex.parse_bfd(down)[0]["up"] is False
    assert ex.parse_bfd({}) == []


def test_parse_dot1x():
    assert ex.parse_dot1x(DOT1X_BR1, "Ethernet3") is True
    other = {"interfaces": {"Ethernet3": {"portAuthorizationState": "unauthorized"}}}
    assert ex.parse_dot1x(other, "Ethernet3") is False
    assert ex.parse_dot1x(DOT1X_BR1, "Ethernet4") is None   # not in the reply: unknown, never green


def test_parse_snooping():
    rows = ex.parse_snooping(SNOOPING_BR1)
    assert [r["vlan"] for r in rows] == ["10", "60"]
    assert rows[0]["requestsReceived"] == 72 and rows[1]["repliesDropped"] == 0


def test_parse_wpa():
    w = ex.parse_wpa("bssid=01:80:c2:00:00:03\nSupplicant PAE state=AUTHENTICATED\nsuppPortStatus=Authorized\n")
    assert w["Supplicant PAE state"] == "AUTHENTICATED" and w["suppPortStatus"] == "Authorized"


# --- config_version (M8) -------------------------------------------------------------------------

RECORDS = {
    "runs/2026/12/R20261207T221156Z-br1-rtr-01-56f9.json":
        {"run_id": "R20261207T221156Z-br1-rtr-01-56f9", "device": "br1-rtr-01", "mode": "push",
         "outcome": "confirmed", "finished_at": "2026-12-07T22:12:20Z"},
    "runs/2026/12/R20261208T090000Z-br1-rtr-01-aaaa.json":
        {"run_id": "R20261208T090000Z-br1-rtr-01-aaaa", "device": "br1-rtr-01", "mode": "rehearse",
         "outcome": "rehearsed"},
    "runs/2026/12/R20261208T091000Z-br1-rtr-01-bbbb.json":
        {"run_id": "R20261208T091000Z-br1-rtr-01-bbbb", "device": "br1-rtr-01", "mode": "renew",
         "outcome": "renewed"},
    "runs/2026/12/R20261208T092000Z-br1-rtr-01-cccc.json":
        {"run_id": "R20261208T092000Z-br1-rtr-01-cccc", "device": "br1-rtr-01", "mode": "push",
         "outcome": "rolled back"},
    "runs/2026/12/R20261206T185109Z-as65001-cb57.json":
        {"run_id": "R20261206T185109Z-as65001-cb57", "device": "as65001", "mode": "rekey",
         "outcome": "confirmed", "routers": ["br1-rtr-01", "dc-core-01", "dc-core-02"],
         "finished_at": "2026-12-06T18:52:00Z"},
    "runs/2026/12/R20261207T221524Z-dc-core-01-6b6a.json":
        {"run_id": "R20261207T221524Z-dc-core-01-6b6a", "device": "dc-core-01", "mode": "push",
         "outcome": "confirmed", "finished_at": "2026-12-07T22:16:00Z"},
    "runs/2026/12/R20261207T230000Z-as65002-dddd.json":
        {"run_id": "R20261207T230000Z-as65002-dddd", "device": "as65002", "mode": "rekey",
         "outcome": "confirmed", "routers": ["br2-rtr-01", "dc-core-01", "dc-core-02"],
         "finished_at": "2026-12-07T23:01:00Z"},
    "runs/2026/12/R20261205T224929Z-hosts-8ee4.json":
        {"run_id": "R20261205T224929Z-hosts-8ee4", "device": "hosts", "mode": "hosts", "outcome": "applied"},
    "runs/2026/12/R20261209T210000Z-br4-rtr-01-eeee.json":
        {"run_id": "R20261209T210000Z-br4-rtr-01-eeee", "device": "br4-rtr-01", "mode": "plan",
         "outcome": "confirmed", "finished_at": "2026-12-09T21:02:00Z"},
    "runs/2026/12/R20261209T220000Z-br4-rtr-01-ffff.json":
        {"run_id": "R20261209T220000Z-br4-rtr-01-ffff", "device": "br4-rtr-01", "mode": "plan",
         "outcome": "refused"},
    "runs/2026/12/notes.txt": None,
}


def test_config_version_is_the_newest_confirmed_change():
    got = ex.config_versions({"br1-rtr-01", "dc-core-01", "dc-core-02", "br4-rtr-01"},
                             lambda: list(RECORDS), RECORDS.get)
    assert got["br1-rtr-01"]["run_id"] == "R20261207T221156Z-br1-rtr-01-56f9"   # rehearse, renew, rollback skipped
    assert got["dc-core-01"]["run_id"] == "R20261207T230000Z-as65002-dddd"     # a later rekey listing it
    assert got["dc-core-02"]["run_id"] == "R20261207T230000Z-as65002-dddd"
    assert got["br4-rtr-01"]["run_id"] == "R20261209T210000Z-br4-rtr-01-eeee"   # a plan push counts (M12)
    assert got["br1-rtr-01"]["time"] == ex.iso_seconds("2026-12-07T22:12:20Z")


# --- rendering -----------------------------------------------------------------------------------

LINE = re.compile(r'^[a-z_][a-z0-9_]*(\{([a-z_]+="([^"\\]|\\.)*",?)*\})? -?[0-9.e+-]+$')


def parse(text: str) -> dict:
    """{(name, labels as text): value}; fails on a malformed line or a duplicate series."""
    out = {}
    for line in text.splitlines():
        if line.startswith("#"):
            continue
        assert LINE.match(line), line
        key, value = line.rsplit(" ", 1)
        assert key not in out, f"duplicate series {key}"
        out[key] = float(value)
    return out


def series(parsed: dict, name: str) -> dict:
    return {k: v for k, v in parsed.items() if k.split("{")[0] == name}


@pytest.fixture
def state(intent):
    now = 1796727000.0
    return {
        "started": now - 60, "loops": {"intent": now, "eapi": now, "runs": now},
        "intent": {"ok": True, "time": now, "routers": intent},
        "eapi": {
            ("br1-rtr-01", "bfd"): {"ok": True, "time": now, "value": ex.parse_bfd(BFD_BR1)},
            ("br1-rtr-01", "dot1x"): {"ok": True, "time": now, "value": {"Ethernet3": True}},
            ("br1-rtr-01", "snooping"): {"ok": True, "time": now, "value": ex.parse_snooping(SNOOPING_BR1)},
            ("br2-rtr-01", "bfd"): {"ok": False, "time": now - 600},
        },
        "supplicants": {"br1-host-01": {"ok": True, "time": now, "value": True},
                        "br2-host-01": {"ok": False, "time": None}},
        "runs": {"ok": True, "time": now, "versions": {"br1-rtr-01": {"run_id": "R1-br1-rtr-01-56f9", "time": now - 9}}},
    }


TOOLS = {"backups": {"status": "red", "started": "2026-12-08T11:00:06Z", "finished": "2026-12-08T11:00:07Z",
                     "checks": [{"group": "backup br1-rtr-01", "check": "login", "status": "red",
                                 "detail": "x", "source": 'nautobot "q"', "read_at": "2026-12-08T11:00:06Z"},
                                {"group": "backup br1-rtr-01", "check": "fresh", "status": "green",
                                 "detail": "x", "source": "nautobot", "read_at": "2026-12-08T11:00:06Z"}]},
         "ddi": None}


def test_render_is_valid_and_has_no_duplicate_series(state):
    parse(ex.render(state, TOOLS))


def test_render_intent(state):
    p = parse(ex.render(state, TOOLS))
    assert len(series(p, "netops_intent_bgp_session")) == 18
    assert 'netops_intent_bgp_session{device="br1-rtr-01",peer="10.1.1.0",peer_device="dc-core-01",peer_status="Active"}' in p
    assert p['netops_intent_port_enabled{device="br1-rtr-01",interface="Ethernet4"}'] == 0
    assert p['netops_intent_port_enabled{device="br1-rtr-01",interface="Management0"}'] == 1
    assert len(series(p, "netops_intent_dot1x_port")) == 4
    assert len(series(p, "netops_intent_dhcp_snooping")) == 4
    assert p['netops_intent_read_ok{source="nautobot"}'] == 1


def test_render_readings_and_failures(state):
    p = parse(ex.render(state, TOOLS))
    assert p['netops_bfd_peer_up{device="br1-rtr-01",peer="10.1.1.0",interface="Ethernet1"}'] == 1
    assert p['netops_dot1x_port_authorized{device="br1-rtr-01",interface="Ethernet3"}'] == 1
    assert p['netops_dhcp_snooping_requests_received_total{device="br1-rtr-01",vlan="10"}'] == 72
    # a failed reading: read_ok 0, the last success's time, and no value at all (never green)
    assert p['netops_eapi_read_ok{device="br2-rtr-01",command="bfd"}'] == 0
    assert 'netops_eapi_read_time_seconds{device="br2-rtr-01",command="bfd"}' in p
    assert not [k for k in series(p, "netops_bfd_peer_up") if "br2-rtr-01" in k]
    assert p['netops_supplicant_authenticated{host="br1-host-01"}'] == 1
    assert p['netops_supplicant_read_ok{host="br2-host-01"}'] == 0
    assert 'netops_supplicant_authenticated{host="br2-host-01"}' not in p
    assert 'netops_supplicant_read_time_seconds{host="br2-host-01"}' not in p   # never read: no time


def test_render_tools(state):
    p = parse(ex.render(state, TOOLS))
    assert p['netops_tool_present{tool="backups"}'] == 1 and p['netops_tool_present{tool="ddi"}'] == 0
    assert p['netops_tool_status{tool="backups"}'] == 1
    key = 'netops_check_status{tool="backups",group="backup br1-rtr-01",check="login",device="br1-rtr-01",source="nautobot \\"q\\""}'
    assert p[key] == 1
    assert not series(p, "netops_tool_status").get('netops_tool_status{tool="ddi"}')


def test_unknown_status_is_grey():
    tools = {"backups": {**TOOLS["backups"], "status": "purple",
                         "checks": [{**TOOLS["backups"]["checks"][0], "status": None}]}}
    p = parse(ex.render({}, tools))
    assert p['netops_tool_status{tool="backups"}'] == 2
    assert list(series(p, "netops_check_status").values()) == [2]


def test_config_version_rendered(state):
    p = parse(ex.render(state, TOOLS))
    assert p['netops_config_version_info{device="br1-rtr-01",run_id="R1-br1-rtr-01-56f9"}'] == 1
    assert p["netops_config_version_read_ok"] == 1


def test_empty_state_renders():
    p = parse(ex.render({}, {}))
    assert p['netops_intent_read_ok{source="nautobot"}'] == 0
    assert p["netops_config_version_read_ok"] == 0


def test_merge_drops_a_failed_value_and_keeps_its_last_time():
    e = ex.Exporter()
    e._merge({("br1-rtr-01", "bfd"): {"ok": True, "time": 100.0, "value": []}}, {"br1-host-01": {"ok": True, "time": 5.0, "value": True}})
    e._merge({("br1-rtr-01", "bfd"): {"ok": False, "error": "x"}}, {"br1-host-01": {"ok": False, "error": "y"}})
    assert e.state["eapi"][("br1-rtr-01", "bfd")] == {"ok": False, "time": 100.0}
    assert e.state["supplicants"]["br1-host-01"] == {"ok": False, "time": 5.0}


def test_metrics_copies_the_live_state(state, monkeypatch):
    """Exporter.metrics() renders a copy of its state (the eAPI readings are keyed by tuples)."""
    e = ex.Exporter()
    e.state = state
    monkeypatch.setattr(ex.evidence, "load", lambda t: None)
    p = parse(e.metrics())
    assert p['netops_bfd_peer_up{device="br1-rtr-01",peer="10.1.1.2",interface="Ethernet2"}'] == 1


def test_http_serves_metrics():
    class Fake(ex.Exporter):
        def metrics(self):
            return "netops_x 1\n"
    server = ThreadingHTTPServer(("127.0.0.1", 0), ex.handler_for(Fake()))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}"
        with urllib.request.urlopen(f"{url}/metrics", timeout=5) as r:
            assert r.status == 200 and r.read() == b"netops_x 1\n"
            assert r.headers["Content-Type"].startswith("text/plain; version=0.0.4")
        with pytest.raises(urllib.error.HTTPError):
            urllib.request.urlopen(f"{url}/other", timeout=5)
    finally:
        server.shutdown()


# --- one unreachable router (docs/07 §15, the pause proof) -------------------------------------------

ROUTER = {"device": "br4-rtr-01", "ip": "10.255.4.1", "status": "Active",
          "dot1x": [{"interface": "Ethernet3", "host": "br4-host-01"}], "snooping": True}


def test_a_router_that_does_not_answer_costs_one_timeout_not_one_per_command(monkeypatch):
    from executor import eapi
    calls = []

    def run(ip, account, commands, status):
        calls.append(commands)
        raise eapi.EapiUnreachable("ConnectTimeout")
    monkeypatch.setattr(eapi, "run", run)
    out = ex.Exporter().read_router(ROUTER, account=None)
    assert len(calls) == 1 and set(out) == {"bfd", "dot1x", "snooping"}
    assert not any(v["ok"] for v in out.values())


def test_an_error_that_is_not_unreachable_still_tries_the_next_command(monkeypatch):
    from executor import eapi
    calls = []

    def run(ip, account, commands, status):
        calls.append(commands)
        raise eapi.EapiError("invalid command")
    monkeypatch.setattr(eapi, "run", run)
    ex.Exporter().read_router(ROUTER, account=None)
    assert len(calls) == 3


def test_a_slow_router_does_not_hold_back_the_others_readings(monkeypatch):
    import threading
    e = ex.Exporter()
    fast = {**ROUTER, "device": "br1-rtr-01", "dot1x": [], "snooping": False}
    slow = {**ROUTER, "dot1x": [], "snooping": False}
    e.state["intent"] = {"ok": True, "routers": {"br1-rtr-01": fast, "br4-rtr-01": slow}}
    monkeypatch.setattr(e, "account", lambda: None)
    release, seen_fast = threading.Event(), []

    def read_router(r, account):
        if r["device"] == "br4-rtr-01":
            release.wait(5)
            return {"bfd": {"ok": False, "error": "timeout", "unreachable": True}}
        return {"bfd": {"ok": True, "time": 1.0, "value": []}}
    monkeypatch.setattr(e, "read_router", read_router)
    t = threading.Thread(target=e.eapi_cycle)
    t.start()
    for _ in range(100):                      # the fast router's reading is stored while br4 still waits
        if ("br1-rtr-01", "bfd") in e.state["eapi"]:
            seen_fast.append(True)
            break
        threading.Event().wait(0.02)
    release.set()
    t.join(5)
    assert seen_fast and e.state["eapi"][("br1-rtr-01", "bfd")]["ok"] is True
    assert e.state["eapi"][("br4-rtr-01", "bfd")]["ok"] is False
