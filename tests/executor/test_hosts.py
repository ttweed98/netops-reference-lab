"""executor/hosts.py with Nautobot and the containers simulated.

What must hold: every value comes from Nautobot (the gateway from the cabled core's
SVI, never typed); a management or out-of-subnet address is refused; the plan adds
only what intent needs, never touches eth0 or the management default route, and
treats anything else on eth1 as a conflict; every action carries its exact undo.
"""

import pytest

from executor import hosts as h

UP = ("45: eth1@if46: <BROADCAST,MULTICAST,UP,LOWER_UP,M-DOWN> mtu 9500 qdisc noqueue \n"
      "    link/ether aa:c1:ab:12:34:56 brd ff:ff:ff:ff:ff:ff\n")
DOWN = UP.replace("UP,LOWER_UP,", "")
ADDR = "    inet 10.0.30.10/24 scope global eth1\n       valid_lft forever preferred_lft forever\n"
ROUTES0 = "default via 10.255.255.254 dev eth0 \n10.255.0.0/16 dev eth0 scope link  src 10.255.0.10 \n"
ROUTES1 = ROUTES0 + "10.0.0.0/8 via 10.0.30.1 dev eth1 \n10.0.30.0/24 dev eth1 scope link  src 10.0.30.10 \n"


def nautobot(server_ip="10.0.30.10/24", svi_ip="10.0.30.1/24", mode="access", cable=True, vid=30):
    """A fake Nautobot GET for dc-srv-01 eth1 -> dc-core-01 Ethernet7 (VLAN 30) -> Vlan30."""
    def get(path, params=None):
        params = params or {}
        if path == "/api/dcim/devices/":
            return {"results": [
                {"name": "dc-srv-01", "platform": {"name": "linux"}, "role": {"name": "server"}},
                {"name": "br1-host-01", "platform": {"name": "linux"}, "role": {"name": "host"}},
                {"name": "dc-core-01", "platform": {"name": "arista_eos"}, "role": {"name": "dc-core"}}]}
        if path == "/api/dcim/interfaces/" and params.get("device") == "dc-srv-01":
            return {"results": [{"id": "if-srv", "name": "eth1", "cable": {"id": "c1"} if cable else None,
                                 "ip_addresses": [{"address": server_ip}] if server_ip else []}]}
        if path == "/api/dcim/cables/c1/":
            return {"termination_a_id": "if-core", "termination_b_id": "if-srv"}
        if path == "/api/dcim/interfaces/if-core/":
            return {"id": "if-core", "name": "Ethernet7", "device": {"name": "dc-core-01"},
                    "mode": {"value": mode, "label": mode.title()}, "untagged_vlan": {"vid": vid}}
        if path == "/api/dcim/interfaces/" and params == {"device": "dc-core-01", "name": f"Vlan{vid}", "depth": 1,
                                                          "exclude_m2m": "false"}:
            return {"results": [{"id": "if-svi", "name": f"Vlan{vid}", "ip_addresses": [{"address": svi_ip}]}]}
        raise AssertionError(f"unexpected GET {path} {params}")
    return get


INTENT = h.HostIntent(name="dc-srv-01", role="server", address="10.0.30.10/24", gateway="10.0.30.1",
                      gateway_from="dc-core-01 Vlan30 (via Ethernet7)")


def state(addr=UP, routes=ROUTES0):
    return {"ok": True, **h.parse_addr(addr), "routes": h.parse_routes(routes)}


# ---------------------------------------------------------------- intent

def test_intent_comes_from_nautobot_and_the_gateway_from_the_cabled_svi():
    assert h.derive("dc-srv-01", "server", nautobot()) == INTENT


def test_only_servers_by_default_and_branch_hosts_refused_by_name():
    assert [x.name for x in h.hosts(None, nautobot())] == ["dc-srv-01"]
    with pytest.raises(h.IntentError, match="DHCP"):
        h.hosts(["br1-host-01"], nautobot())
    with pytest.raises(h.IntentError, match="not Linux devices"):
        h.hosts(["dc-core-01"], nautobot())


@pytest.mark.parametrize("kw, words", [
    ({"server_ip": "10.255.0.10/16"}, "not a data-plane address"),
    ({"server_ip": "192.168.1.10/24"}, "not a data-plane address"),
    ({"server_ip": None}, "holds 0 IPv4"),
    ({"svi_ip": "10.0.31.1/24"}, "not another address in"),
    ({"svi_ip": "10.0.30.10/24"}, "not another address in"),
    ({"mode": "tagged"}, "not an access port"),
    ({"cable": False}, "no cable"),
])
def test_intent_that_is_not_safe_is_refused(kw, words):
    with pytest.raises(h.IntentError, match=words):
        h.derive("dc-srv-01", "server", nautobot(**kw))


# ---------------------------------------------------------------- reading the node

def test_busybox_output_parses():
    s = state(UP + ADDR, ROUTES1)
    assert s["up"] and s["addresses"] == ["10.0.30.10/24"]
    assert s["routes"]["default"] == {"via": "10.255.255.254", "dev": "eth0"}
    assert s["routes"]["10.0.0.0/8"] == {"via": "10.0.30.1", "dev": "eth1"}
    assert not h.parse_addr(DOWN)["up"]


# ---------------------------------------------------------------- the plan

def test_bare_node_gets_link_address_and_route_each_with_its_undo():
    actions, conflicts = h.plan(INTENT, state(DOWN))
    assert not conflicts
    assert [a["what"] for a in actions] == ["eth1 up", "address 10.0.30.10/24 on eth1", "route 10.0.0.0/8 via 10.0.30.1"]
    assert actions[1]["undo"] == ["ip", "addr", "del", "10.0.30.10/24", "dev", "eth1"]
    assert actions[2]["do"] == ["ip", "route", "add", "10.0.0.0/8", "via", "10.0.30.1", "dev", "eth1"]
    assert all("eth0" not in a["do"] and "default" not in a["do"] for a in actions)


def test_node_already_on_intent_needs_nothing():
    assert h.plan(INTENT, state(UP + ADDR, ROUTES1)) == ([], [])


@pytest.mark.parametrize("addr, routes, words", [
    (UP + ADDR + "    inet 10.0.30.99/24 scope global secondary eth1\n", ROUTES1, "addresses intent does not hold"),
    (UP + ADDR, ROUTES0 + "10.0.0.0/8 via 10.0.30.254 dev eth1 \n", "intent is via 10.0.30.1"),
    (UP, "default via 10.0.30.1 dev eth1 \n", "management must keep it on eth0"),
])
def test_anything_intent_does_not_hold_is_a_conflict_and_nothing_is_planned(addr, routes, words):
    actions, conflicts = h.plan(INTENT, state(addr, routes))
    assert actions == [] and any(words in c for c in conflicts)


# ---------------------------------------------------------------- apply, undo, check

class Run:
    """Fake subprocess.run for docker exec: records commands, fails the ones asked."""
    def __init__(self, fail=(), outputs=None):
        self.cmds, self.fail, self.outputs = [], fail, outputs or {}

    def __call__(self, argv, **kw):
        cmd = argv[3:]
        self.cmds.append(cmd)
        rc = 1 if any(f in " ".join(cmd) for f in self.fail) else 0
        out = next((v for k, v in self.outputs.items() if k in " ".join(cmd)), "")
        return type("P", (), {"returncode": rc, "stdout": out, "stderr": "RTNETLINK answers: denied" if rc else ""})()


def test_apply_stops_at_the_first_failure_and_undo_takes_back_only_what_was_applied():
    actions, _ = h.plan(INTENT, state(DOWN))
    run = Run(fail=("route add",))
    res = h.apply(INTENT, actions, run)
    assert not res["ok"] and [a["what"] for a in res["applied"]] == ["eth1 up", "address 10.0.30.10/24 on eth1"]
    assert "denied" in res["error"]
    run = Run()
    assert h.undo(INTENT, res["applied"], run)["ok"]
    assert run.cmds == [["ip", "addr", "del", "10.0.30.10/24", "dev", "eth1"], ["ip", "link", "set", "dev", "eth1", "down"]]


def test_docker_exec_targets_the_containerlab_container():
    seen = []
    h.docker("clab-netops-ref-dc-srv-01", "ip", "-4", "route", "show",
             run=lambda argv, **kw: seen.append(argv) or type("P", (), {"returncode": 0, "stdout": "", "stderr": ""})())
    assert seen == [["docker", "exec", "clab-netops-ref-dc-srv-01", "ip", "-4", "route", "show"]]


def test_check_is_green_only_with_intent_present_and_the_gateway_answering():
    on = {"addr show": UP + ADDR, "route show": ROUTES1, "ping": "2 packets transmitted, 2 packets received"}
    assert h.check(INTENT, Run(outputs=on))["status"] == "green"
    assert h.check(INTENT, Run(outputs=on, fail=("ping",)))["status"] == "red"
    bare = h.check(INTENT, Run(outputs={"addr show": DOWN, "route show": ROUTES0}))
    assert bare["status"] == "red" and not any(c["check"] == "gateway" for c in bare["checks"])
    assert h.check(INTENT, Run(fail=("addr show",)))["status"] == "grey"
