"""orchestrator/hosts.py running a branch host (DHCP clients, design doc §5.13), with the
host and Kea simulated.

What must hold: a bare host gets its clients after a typed run ID, and the run is green
only when every VLAN's lease is Nautobot's reservation, reaches its gateway and has its
name; a lease that isn't the reservation turns the run red and the run takes back exactly
what it added (clients stopped, links removed, script removed), proved by reading again;
a branch host with a conflict refuses the run; the run record carries the host's VLANs.
"""

import pytest

from executor import dhcp_hosts as dhcp
from executor import hosts as real
from orchestrator import hosts as orch

V10 = dhcp.Vlan("eth1.10", 10, "10.1.10.10/24", "10.1.10.1", "00aa", "eth1-10.br1-host-01")
V20 = dhcp.Vlan("eth1.20", 20, "10.1.20.10/24", "10.1.20.1", "00bb", "eth1-20.br1-host-01")
HOST = dhcp.DhcpHostIntent("br1-host-01", "host", "br1-rtr-01", "Ethernet3", (V10, V20), "eth1.10")
DEFAULT = {"via": "10.255.255.254", "dev": "eth0"}


class Host:
    """One branch host in memory, in the shape dhcp_hosts.parse() returns."""
    def __init__(self, lease_ip=None):
        self.links = {"eth1": {"parent": "if222", "up": True}}
        self.clients, self.script, self.main = set(), "", ""
        self.lease_ip = lease_ip or {}          # iface -> the address Kea would give (default: the reservation)
        self.extra_addr = None

    def state(self):
        leases, addrs, rules, tables = {}, {}, [], {}
        routes = {"default": dict(DEFAULT)}
        for v in HOST.vlans:
            tables[v.table] = {}
            if v.iface in self.clients and self.links.get(v.iface, {}).get("up"):
                ip = self.lease_ip.get(v.iface, v.ip)
                leases[v.iface] = {"ip": ip, "mask": "24", "router": v.gateway, "server": "10.0.30.10"}
                addrs[v.iface] = [f"{ip}/24"]
                rules.append({"pref": v.table, "from": ip, "table": str(v.table)})
                tables[v.table] = {"10.0.0.0/8": {"via": v.gateway, "dev": v.iface}}
                if self.main == v.iface:
                    routes["10.0.0.0/8"] = {"via": v.gateway, "dev": v.iface}
        if self.extra_addr:
            addrs["eth1"] = [self.extra_addr]
        return {"ok": True, "links": {k: dict(v) for k, v in self.links.items()}, "addrs": addrs, "rules": rules,
                "routes": routes, "tables": tables, "leases": leases, "main": self.main, "script": self.script,
                "clients": {i: {"pid": "1", "alive": True, "comm": "udhcpc"} for i in self.clients},
                "up": True, "addresses": addrs.get("eth1", [])}

    def do(self, cmd):
        if cmd[:1] == ["udhcpc"]:
            self.clients.add(cmd[cmd.index("-i") + 1])
        elif "kill -TERM" in cmd[-1]:
            self.clients.discard(next(v.iface for v in HOST.vlans if v.pidfile in cmd[-1]))
        elif cmd[:3] == ["ip", "link", "add"]:
            self.links[cmd[6]] = {"parent": "eth1", "up": False}
        elif cmd[:3] == ["ip", "link", "set"]:
            self.links[cmd[4]]["up"] = cmd[5] == "up"
        elif cmd[:3] == ["ip", "link", "del"]:
            self.links.pop(cmd[3])
        elif "cat >" in cmd[-1]:
            self.script = dhcp.script_sha()
        elif cmd == ["rm", "-f", dhcp.SCRIPT]:
            self.script = ""
        elif "echo eth1.10 >" in cmd[-1]:
            self.main = "eth1.10"
        elif cmd == ["rm", "-f", dhcp.MAIN_FILE]:
            self.main = ""
        else:
            raise AssertionError(f"unexpected command {cmd}")


class Ex:
    IntentError = real.IntentError
    plan = staticmethod(real.plan)
    conformance = staticmethod(real.conformance)
    is_dhcp = staticmethod(real.is_dhcp)
    describe = staticmethod(real.describe)
    summary = staticmethod(real.summary)

    def __init__(self, host, gateways_ok=True):
        self.host, self.gateways_ok, self.calls = host, gateways_ok, []

    def hosts(self, names):
        return [HOST]

    def read_state(self, h):
        return self.host.state()

    def apply(self, h, actions):
        self.calls.append("apply")
        for a in actions:
            self.host.do(a["do"])
        return {"ok": True, "applied": list(actions)}

    def undo(self, h, applied):
        self.calls.append("undo")
        for a in reversed(applied):
            self.host.do(a["undo"])
        return {"ok": True, "errors": []}

    def reach(self, h, st):
        return [{"check": f"{v.iface} gateway", "status": "green" if self.gateways_ok else "red", "detail": ""}
                for v in h.vlans if v.iface in st["leases"]]

    def ping(self, h, target):
        return True, "1 received"


class Store:
    def __init__(self):
        self.saved = []

    def ready(self):
        return None

    def save(self, rec):
        self.saved.append(rec)
        return {"file": "runs/x.json", "pushed": True}


RUN_ID = [None]


@pytest.fixture(autouse=True)
def typed_run_id(monkeypatch):
    real_init = orch.RunRecord.__init__

    def init(self, *a, **kw):
        real_init(self, *a, **kw)
        RUN_ID[0] = self.run_id
    monkeypatch.setattr(orch.RunRecord, "__init__", init)
    yield


def run(ex, tmp_path):
    out = []
    rec = orch.run_hosts(["br1-host-01"], Store(), ex=ex, read=lambda p: RUN_ID[0], write=out.append,
                         lock_root=tmp_path, sleep=lambda s: None, clock=iter(range(0, 10_000, 10)).__next__)
    return rec, out


def test_bare_branch_host_gets_its_clients_and_is_green_with_every_reservation(tmp_path):
    host = Host()
    rec, out = run(Ex(host), tmp_path)
    assert rec.data["outcome"] == "applied", rec.data["reason"]
    assert host.clients == {"eth1.10", "eth1.20"} and host.main == "eth1.10" and host.script
    checks = {c["check"]: c["status"] for c in rec.data["steps"][-1]["evidence"]["checks"]}
    assert checks["br1-host-01 eth1.20"] == "green" and checks["br1-host-01 eth1.20 gateway"] == "green"
    assert checks["br1-host-01 mgmt default unchanged"] == "green"
    assert rec.data["hosts"][0]["vlans"][1]["reservation"] == "10.1.20.10/24"
    assert any("DHCP clients" in line for line in out)


def test_a_lease_that_is_not_the_reservation_takes_back_everything_the_run_added(tmp_path):
    host = Host(lease_ip={"eth1.20": "10.1.20.150"})
    ex = Ex(host)
    rec, _ = run(ex, tmp_path)
    assert rec.data["outcome"] == "rolled back", rec.data["reason"]
    assert host.clients == set() and set(host.links) == {"eth1"} and not host.script and not host.main
    verify = next(s for s in rec.data["steps"] if s["name"] == "verify")
    bad = [c for c in verify["evidence"]["checks"] if c["status"] != "green"]
    assert any("reservation is 10.1.20.10" in c["detail"] for c in bad)
    # a window of 90 s for DHCP hosts: several rounds before giving up
    assert "round(s)" in verify["evidence"]["checks"][-1]["detail"] and not verify["evidence"]["checks"][-1]["detail"].startswith("1 ")


def test_an_unreachable_gateway_is_red_and_rolls_back(tmp_path):
    host = Host()
    rec, _ = run(Ex(host, gateways_ok=False), tmp_path)
    assert rec.data["outcome"] == "rolled back" and host.clients == set()


def test_host_already_on_intent_is_no_change_without_approval(tmp_path):
    host = Host()
    host.script, host.main = dhcp.script_sha(), "eth1.10"
    for v in HOST.vlans:
        host.links[v.iface] = {"parent": "eth1", "up": True}
        host.clients.add(v.iface)
    ex = Ex(host)
    rec, _ = run(ex, tmp_path)
    assert rec.data["outcome"] == "no change" and "apply" not in ex.calls


def test_a_conflict_on_the_host_refuses_with_nothing_changed(tmp_path):
    host = Host()
    host.extra_addr = "10.1.10.99/24"
    ex = Ex(host)
    rec, _ = run(ex, tmp_path)
    assert rec.data["outcome"] == "refused" and "trunk but holds" in rec.data["reason"] and ex.calls == []
