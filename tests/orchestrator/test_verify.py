"""Verification (design doc §4.7 steps 7-8) against br1's real intent (tests/fixtures/br1-rtr-01.json)
with the router reads and the syslog receivers simulated in EOS's JSON shapes."""

import json
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from orchestrator import intent, receivers
from orchestrator import verify as v

SOT = json.loads(Path("tests/fixtures/br1-rtr-01.json").read_text())
# The tests set 802.1X themselves (off here, on in dot1x_on), whatever the fixture holds now.
SOT["config_context"]["dot1x"]["enabled"] = False
PUSHED = "! device: x\nhostname br1-rtr-01\ntacacs-server key 0 Secret123\nend\n"
RUNNING = "! Command: show running-config\n! device: br1-rtr-01 (cEOSLab)\nhostname br1-rtr-01\ntacacs-server key 7 0A0B\nend\n"


def port(link="connected", proto="up"):
    return {"linkStatus": link, "lineProtocolStatus": proto}


def statuses(**over):
    s = {"Ethernet1": port(), "Ethernet2": port(), "Ethernet3": port()}   # br1's container has three
    s.update(over)
    return {"interfaceStatuses": s}


def bgp(state1="Active", state2="Active"):
    return {"vrfs": {"default": {"peers": {"10.1.1.0": {"peerState": state1}, "10.1.1.2": {"peerState": state2}}}}}


class Client:
    def __init__(self, rounds, running=RUNNING, send_ok=True):
        self.device, self.rounds, self.running, self.send_ok = "br1-rtr-01", list(rounds), running, send_ok
        self.n = 0

    def postprocessed_config(self):
        return PUSHED

    def send_log(self, phase, message):
        self.marker = message
        return {"ok": self.send_ok, "error": "" if self.send_ok else "invalid command"}

    def collect(self, phase, commands, fmt="json"):
        assert phase.value == "pending"
        if commands == ["show running-config"]:
            return {"ok": True, "results": [{"output": self.running}]}
        if commands[0].startswith("ping vrf"):
            self.pinged = commands[0]
            # the fixture has dns.enabled (step g, 1784f7b): by default the router resolves its own
            # name to its management address, as EOS's ping prints it
            ok = f"PING {SOT['hostname']}.mgmt.netops.internal ({SOT['primary_ip4']['host']}) 72(100) bytes of data."
            return getattr(self, "dns_reply", {"ok": True, "results": [{"output": ok}]})
        r = self.rounds[min(self.n, len(self.rounds) - 1)]
        self.n += 1
        if r is None:
            return {"ok": False, "unreachable": True, "error": "eAPI not serving yet (HTTP 404)"}
        return {"ok": True, "account": "svc-executor", "results": r}


class Hosts:
    """The executor's host reads, simulated: every attached host green unless told otherwise."""
    red: set = set()
    unreadable: set = set()
    pae = "AUTHENTICATED"

    def intent(self, name):
        if name in self.unreadable:
            raise ConnectionError("Nautobot unreachable")
        return name

    def host_checks(self, h):
        st = "red" if h in self.red else "green"
        return [{"check": "eth1.10 gateway", "status": st, "detail": "10.1.10.1 from 10.1.10.10"}]

    def supplicant(self, name):
        return {"pae": self.pae, "running": True}


def reads(st=None, b=None, ntp="synchronised", priv=15):
    return [st or statuses(), b or bgp(), {"status": ntp, "ntpServer": "10.255.100.31"}, {"privilegeLevel": priv}]


@pytest.fixture
def env(monkeypatch):
    peers = {"dc-core-01": "Staged", "dc-core-02": "Staged"}
    got = {"syslog-01": [True], "syslog-02": [True]}
    monkeypatch.setattr(v, "POLL_S", 0)
    Hosts.red, Hosts.unreadable, Hosts.pae = set(), set(), "AUTHENTICATED"
    monkeypatch.setattr(v, "HOSTS", Hosts)
    monkeypatch.setattr(intent, "sotagg", lambda d: SOT)
    monkeypatch.setattr(intent, "device_status", lambda n: peers[n])
    monkeypatch.setattr(receivers, "check_all", lambda ip, text: {
        k: ((got[k].pop(0) if len(got[k]) > 1 else got[k][0]), "f") for k in got})
    return SimpleNamespace(peers=peers, got=got)


def run(client, deadline_in=300):
    rec = SimpleNamespace(run_id="R1")
    return v.verify(client, rec, time.monotonic() + deadline_in)


def by(result):
    return {x["check"]: x["status"] for x in result["checks"]}


def test_first_branch_push_passes_with_core_sessions_expected_down(env):
    r = run(Client([reads()]))
    assert r["ok"] and r["attempts"] == 1, r["checks"]
    s = by(r)
    assert s["config"] == s["ntp"] == s["tacacs login"] == s["syslog syslog-01"] == s["syslog syslog-02"] == "green"
    assert s["port Ethernet1"] == s["port Ethernet2"] == s["port Ethernet3"] == "green"
    assert s["bgp 10.1.1.0 (dc-core-01, Staged)"] == "grey" and s["br1-host-01 eth1.10 gateway"] == "green"
    assert all(not x["blocking"] for x in r["checks"] if x["status"] == "grey")
    assert r["status"] == "green"


def test_ports_missing_on_the_container_do_not_block(env):
    s = by(run(Client([reads()])))
    assert s["port Ethernet4"] == "grey"   # modelled in Nautobot, absent on the branch container


def test_ntp_converges_within_the_window(env):
    r = run(Client([reads(ntp="unsynchronised"), reads(ntp="unsynchronised"), reads()]))
    assert r["ok"] and r["attempts"] == 3


def test_ntp_that_never_syncs_blocks(env):
    r = run(Client([reads(ntp="unsynchronised")]), deadline_in=30)   # window ends at once
    assert not r["ok"] and by(r)["ntp"] == "red" and r["status"] == "red"


def test_running_config_that_differs_from_the_pushed_one_blocks(env):
    r = run(Client([reads()], running=RUNNING.replace("hostname br1-rtr-01", "hostname other")), deadline_in=30)
    assert not r["ok"] and by(r)["config"] == "red"


def test_cabled_port_down_blocks(env):
    r = run(Client([reads(st=statuses(Ethernet1=port("notconnect", "down")))]), deadline_in=30)
    assert not r["ok"] and by(r)["port Ethernet1"] == "red"


def test_active_peer_must_be_established(env):
    env.peers["dc-core-01"] = "Active"
    r = run(Client([reads(b=bgp("Connect", "Active"))]), deadline_in=30)
    assert not r["ok"] and by(r)["bgp 10.1.1.0 (dc-core-01, Active)"] == "red"
    r = run(Client([reads(b=bgp("Established", "Active"))]))
    assert r["ok"] and by(r)["bgp 10.1.1.0 (dc-core-01, Active)"] == "green"


def test_bgp_not_running_blocks(env):
    r = run(Client([reads(b={"errors": ["BGP inactive"]})]), deadline_in=30)
    assert not r["ok"] and by(r)["bgp"] == "red"


def test_syslog_must_reach_both_receivers(env, monkeypatch):
    # syslog-02 lost the first message (its TLS session was reopening) and holds the second:
    # verification sends a fresh message each round and passes on round 2.
    monkeypatch.setattr(receivers, "check_all", lambda ip, text: {
        "syslog-01": (True, "f"), "syslog-02": (text.endswith("-2"), "f")})
    client = Client([reads()])
    r = run(client)
    assert r["ok"] and r["attempts"] == 2 and r["syslog_messages_sent"] == 2 and client.marker.endswith("-2")
    monkeypatch.setattr(receivers, "check_all", lambda ip, text: {
        k: ((env.got[k].pop(0) if len(env.got[k]) > 1 else env.got[k][0]), "f") for k in env.got})
    env.got["syslog-02"] = [False]
    r = run(Client([reads()]), deadline_in=30)
    assert not r["ok"] and by(r)["syslog syslog-02"] == "red"


def test_syslog_message_that_could_not_be_sent_blocks(env):
    r = run(Client([reads()], send_ok=False), deadline_in=30)
    assert not r["ok"] and by(r)["syslog"] == "red"


def test_unreadable_router_is_grey_and_blocks(env):
    r = run(Client([None]), deadline_in=30)
    assert not r["ok"] and r["status"] == "grey"


def test_router_that_comes_back_after_a_restart_passes(env):
    r = run(Client([None, None, reads()]))
    assert r["ok"] and r["attempts"] == 3


def test_tacacs_login_below_privilege_15_blocks(env):
    r = run(Client([reads(priv=1)]), deadline_in=30)
    assert not r["ok"] and by(r)["tacacs login"] == "red"


def test_raw_replies_are_kept_for_the_record_but_never_the_config(env):
    r = run(Client([reads()]))
    assert set(r["raw"]) == set(v.READS) and "Secret123" not in json.dumps(r) and "0A0B" not in json.dumps(r)


# ---------- DNS client (docs/02 5.14): only when config context turns it on ----------

def dns_on(monkeypatch, sot=SOT):
    on = json.loads(json.dumps(sot))
    on["config_context"]["dns"]["enabled"] = True
    monkeypatch.setattr(intent, "sotagg", lambda d: on)
    return on


def ping_out(addr):
    return {"ok": True, "results": [{"output": f"PING br1-rtr-01.mgmt.netops.internal ({addr}) 72(100) bytes of data.\n"
                                                "80 bytes from {addr}: icmp_seq=1 ttl=64 time=0.05 ms\n"}]}


def test_dns_check_is_absent_while_the_client_is_off(env, monkeypatch):
    off = json.loads(json.dumps(SOT))      # the fixtures have it on since step g: turn it off here
    off["config_context"]["dns"]["enabled"] = False
    monkeypatch.setattr(intent, "sotagg", lambda d: off)
    client = Client([reads(b=bgp("Established", "Established"))])
    r = run(client)
    assert "dns" not in by(r) and not hasattr(client, "pinged")


def test_dns_green_when_the_router_resolves_its_own_name_to_its_management_address(env, monkeypatch):
    on = dns_on(monkeypatch)
    client = Client([reads(b=bgp("Established", "Established"))])
    client.dns_reply = ping_out(on["primary_ip4"]["host"])
    r = run(client)
    assert by(r)["dns"] == "green" and client.pinged == "ping vrf MGMT br1-rtr-01.mgmt.netops.internal repeat 1 timeout 2"


@pytest.mark.parametrize("reply, status", [
    (ping_out("10.255.9.9"), "red"),
    ({"ok": False, "error": "ping: unknown host br1-rtr-01.mgmt.netops.internal"}, "red"),
    ({"ok": True, "results": [{"output": "ping: br1-rtr-01.mgmt.netops.internal: Name or service not known"}]}, "red"),
    ({"ok": False, "error": "eAPI not serving yet (HTTP 404)"}, "grey"),
    ({"ok": True, "results": [{"output": ""}]}, "grey"),
])
def test_dns_wrong_address_or_no_answer_blocks(env, monkeypatch, reply, status):
    dns_on(monkeypatch)
    client = Client([reads(b=bgp("Established", "Established"))])
    client.dns_reply = reply
    r = run(client, deadline_in=31)    # until = deadline - 2 x 15 s margin: about one round
    assert by(r)["dns"] == status and not r["ok"]


# --- the hosts behind the router (docs/02 5.16, h6, P1-P2) -----------------------------------

def test_a_host_that_loses_its_gateway_blocks(env):
    Hosts.red = {"br1-host-01"}
    r = run(Client([reads()]), deadline_in=30)
    assert not r["ok"] and by(r)["br1-host-01 eth1.10 gateway"] == "red"


def test_an_unreadable_host_intent_is_grey_and_blocks(env):
    Hosts.unreadable = {"br1-host-01"}
    r = run(Client([reads()]), deadline_in=30)
    assert not r["ok"] and by(r)["br1-host-01 intent"] == "grey" and r["status"] == "grey"


def dot1x_on(monkeypatch):
    import copy
    on = copy.deepcopy(SOT)
    on["config_context"]["dot1x"]["enabled"] = True
    monkeypatch.setattr(intent, "sotagg", lambda d: on)


class Dot1xClient(Client):
    def __init__(self, rounds, port_states):
        super().__init__(rounds)
        self.port_states = list(port_states)

    def collect(self, phase, commands, fmt="json"):
        if commands[0].startswith("show dot1x interface"):
            self.asked = commands[0]
            st = self.port_states.pop(0) if len(self.port_states) > 1 else self.port_states[0]
            return {"ok": True, "results": [{"output": f"Dot1X Authenticator Client\n\nPort status: {st}\n"}]}
        return super().collect(phase, commands, fmt)


def test_8021x_router_needs_the_host_authenticated_and_the_port_authorised(env, monkeypatch):
    dot1x_on(monkeypatch)
    cl = Dot1xClient([reads()], ["Unauthorized", "Authorized"])     # authenticates on the second round
    r = run(cl)
    assert r["ok"] and r["attempts"] == 2, r["checks"]
    s = by(r)
    assert s["br1-host-01 802.1X supplicant"] == "green" and s["Ethernet3 802.1X port"] == "green"
    assert cl.asked == "show dot1x interface Ethernet3 details"


def test_8021x_port_never_authorised_blocks(env, monkeypatch):
    dot1x_on(monkeypatch)
    r = run(Dot1xClient([reads()], ["Unauthorized"]), deadline_in=30)
    assert not r["ok"] and by(r)["Ethernet3 802.1X port"] == "red"


def test_8021x_supplicant_not_authenticated_blocks(env, monkeypatch):
    dot1x_on(monkeypatch)
    Hosts.pae = "CONNECTING"
    r = run(Dot1xClient([reads()], ["Authorized"]), deadline_in=30)
    assert not r["ok"] and by(r)["br1-host-01 802.1X supplicant"] == "red"


def test_no_8021x_checks_while_the_flag_is_off(env):
    r = run(Client([reads()]))
    assert not any("802.1X" in x["check"] for x in r["checks"])


def test_cores_check_their_servers_and_never_8021x():
    core = json.loads(Path("tests/fixtures/dc-core-01.json").read_text())
    core["config_context"]["dot1x"]["enabled"] = True
    from orchestrator import hostcheck
    edge = hostcheck.attached(core)
    assert {(n, r) for _, n, r in edge} == {("dc-srv-01", "server"), ("dc-ns-01", "server")}
    assert hostcheck.dot1x_ports(core, edge) == {}


def test_branch_router_8021x_ports_are_its_host_ports_only():
    from orchestrator import hostcheck
    br = json.loads(Path("tests/fixtures/br3-rtr-01.json").read_text())
    edge = hostcheck.attached(br)
    assert edge == [("Ethernet3", "br3-host-01", "host")]
    br["config_context"]["dot1x"]["enabled"] = False
    assert hostcheck.dot1x_ports(br, edge) == {}
    br["config_context"]["dot1x"]["enabled"] = True
    assert hostcheck.dot1x_ports(br, edge) == {"Ethernet3": "br3-host-01"}


def test_port_status_reads_the_line_not_the_settings():
    from orchestrator import hostcheck
    text = ("Unauthorized access VLAN egress: No\nDot1X Authenticator Client\n\nPort status: Authorized\n")
    assert hostcheck.port_status(text) == "authorized"
    assert hostcheck.port_status("Unauthorized access VLAN egress: No\n") == "none"


def test_plan_mode_config_check_feature_at_intent_and_nothing_else_changed():
    """docs/07 M12, J7: after a plan push, its feature equals intent and the rest is as before."""
    from pathlib import Path
    from orchestrator.verify import check_plan_config
    golden = (Path(__file__).resolve().parents[2] / "tests" / "expected" / "br4-rtr-01.cfg").read_text()
    before = golden.replace("   no lldp transmit\n   no lldp receive\n", "", 1)       # the boot drift
    ok = check_plan_config(golden, before, golden, "interfaces")
    assert [(c["check"], c["status"]) for c in ok] == [("config", "green"), ("config scope", "green")]
    other = before.replace("hostname br4-rtr-01", "hostname br4-rtr-01\nip host x 10.4.20.10", 1)
    still = check_plan_config(golden, other, golden, "interfaces")    # drift outside the feature, kept
    assert still[1]["status"] == "red" and "lines in no feature" in still[1]["detail"]
    short = check_plan_config(golden, before, before, "interfaces")
    assert short[0]["status"] == "red" and "no lldp transmit" in short[0]["detail"]
