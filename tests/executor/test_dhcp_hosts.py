"""executor/dhcp_hosts.py with Nautobot, the host and DNS simulated (design doc §5.13).

What must hold: every value comes from Nautobot (each VLAN's reservation, its gateway on
the router's SVI, a VLAN only if the trunk carries it, the client ID and the name); the
executor never sets an address, the lease does, and a lease other than the reservation is
red; the plan only adds what is missing, each action with its exact undo, and never
touches eth0 or the management default route; anything intent doesn't hold is a
conflict; and the lease script itself puts the address, the per-VLAN rule and routes in
place and takes them away again.
"""

import os
import subprocess
from pathlib import Path

import pytest

from executor import dhcp_hosts as d
from executor import hosts as h

CID10 = "00" + b"br1-host-01/eth1.10".hex()


def nautobot(tagged=(10, 20), eth1_ip=None, mode="tagged", child_ips=None, svi20="10.1.20.1/24",
             child_names=("eth1.10", "eth1.20")):
    """br1-host-01 eth1 -> br1-rtr-01 Ethernet3 (trunk) with eth1.10 and eth1.20 under eth1."""
    child_ips = child_ips or {"eth1.10": ["10.1.10.10/24"], "eth1.20": ["10.1.20.10/24"]}

    def get(path, params=None):
        params = params or {}
        if path == "/api/dcim/devices/":
            return {"results": [
                {"name": "br1-host-01", "platform": {"name": "linux"}, "role": {"name": "host"}},
                {"name": "br1-rtr-01", "platform": {"name": "arista_eos"}, "role": {"name": "branch-router"}}]}
        if path == "/api/dcim/interfaces/" and params.get("device") == "br1-host-01" and "name" in params:
            assert params["name"] == "eth1"
            return {"results": [{"id": "h-eth1", "name": "eth1", "cable": {"id": "c3"},
                                 "ip_addresses": [{"address": eth1_ip}] if eth1_ip else []}]}
        if path == "/api/dcim/interfaces/" and params.get("device") == "br1-host-01":
            rows = [{"id": "h-eth0", "name": "eth0", "parent_interface": None,
                     "ip_addresses": [{"address": "10.255.1.10/16"}]},
                    {"id": "h-eth1", "name": "eth1", "parent_interface": None, "ip_addresses": []}]
            for n, real in zip(child_names, ("eth1.10", "eth1.20")):
                rows.append({"id": f"h-{n}", "name": n, "parent_interface": {"id": "h-eth1"},
                             "ip_addresses": [{"address": a} for a in child_ips.get(real, [])]})
            return {"results": rows}
        if path == "/api/dcim/cables/c3/":
            return {"termination_a_id": "r-e3", "termination_b_id": "h-eth1"}
        if path == "/api/dcim/interfaces/r-e3/":
            return {"id": "r-e3", "name": "Ethernet3", "device": {"name": "br1-rtr-01"},
                    "mode": {"value": mode, "label": mode.title()}, "tagged_vlans": [{"vid": v} for v in tagged]}
        if path == "/api/dcim/interfaces/" and params.get("device") == "br1-rtr-01":
            svi = {"Vlan10": "10.1.10.1/24", "Vlan20": svi20}[params["name"]]
            return {"results": [{"id": "r-" + params["name"], "name": params["name"], "ip_addresses": [{"address": svi}]}]}
        raise AssertionError(f"unexpected GET {path} {params}")
    return get


INTENT = d.derive("br1-host-01", "host", nautobot())
V10, V20 = INTENT.vlans


# ---------------------------------------------------------------- intent

def test_intent_comes_from_nautobot():
    assert (INTENT.router, INTENT.router_port, INTENT.main) == ("br1-rtr-01", "Ethernet3", "eth1.10")
    assert V10 == d.Vlan("eth1.10", 10, "10.1.10.10/24", "10.1.10.1", CID10, "eth1-10.br1-host-01")
    assert (V20.gateway, V20.table, V10.table) == ("10.1.20.1", 320, 310)
    assert INTENT.ip == "10.1.10.10"


def test_branch_hosts_are_in_the_default_run_and_get_dhcp_intent():
    got = h.hosts(None, nautobot())
    assert [x.name for x in got] == ["br1-host-01"] and h.is_dhcp(got[0])
    assert h.describe(got[0])["vlans"][0]["client_id"] == CID10


@pytest.mark.parametrize("kw, words", [
    ({"tagged": (10,)}, "VLAN 20 is not tagged"),
    ({"eth1_ip": "10.1.10.99/24"}, "is a trunk"),
    ({"mode": "access"}, "not a trunk"),
    ({"child_ips": {"eth1.10": ["10.1.10.10/24", "10.1.10.11/24"], "eth1.20": ["10.1.20.10/24"]}}, "holds 2 IPv4"),
    ({"child_ips": {"eth1.10": ["10.255.1.11/16"], "eth1.20": ["10.1.20.10/24"]}}, "not a data-plane address"),
    ({"svi20": "10.1.21.1/24"}, "is not another address in"),
    ({"child_names": ("eth1.10", "vlan20")}, "must be named eth1.<vid>"),
    ({"child_names": ("eth1.10", "eth1.998"), "tagged": (10, 998)}, "outside the routed VLANs 10-255"),
])
def test_intent_that_is_not_safe_is_refused(kw, words):
    with pytest.raises(h.IntentError, match=words):
        d.derive("br1-host-01", "host", nautobot(**kw))


# ---------------------------------------------------------------- reading the host

def host_text(vlans=(), clients=(), leases=None, rules=None, tables=None, main_route=True, main="eth1.10",
              script=None, eth1_addr=None, extra_links=(), default_dev="eth0", vlan_addrs=None, up=True):
    """What the read command prints on a BusyBox host. vlans: links present."""
    leases = leases if leases is not None else {}
    vlan_addrs = vlan_addrs if vlan_addrs is not None else {i: [f"{l[0]}/24"] for i, l in leases.items()}
    flags = "BROADCAST,MULTICAST,UP,LOWER_UP"
    lines = ["## link", "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN",
             "2: eth0@if214: <BROADCAST,MULTICAST,UP,LOWER_UP,M-DOWN> mtu 1500 qdisc noqueue state UP",
             "223: eth1@if222: <BROADCAST,MULTICAST,UP,LOWER_UP,M-DOWN> mtu 9500 qdisc noqueue state UP"]
    for n, i in enumerate(list(vlans) + list(extra_links)):
        lines.append(f"{300 + n}: {i}@eth1: <{flags if up else 'BROADCAST,MULTICAST'}> mtu 9500 qdisc noqueue state UP")
    lines += ["## addr", "2: eth0    inet 10.255.1.10/16 brd 10.255.255.255 scope global eth0\\       valid_lft forever"]
    if eth1_addr:
        lines.append(f"223: eth1    inet {eth1_addr} scope global eth1\\       valid_lft forever")
    for i, addrs in vlan_addrs.items():
        for a in addrs:
            lines.append(f"300: {i}    inet {a} brd x scope global {i}\\       valid_lft 3500sec")
    lines += ["## rule", "0:\tfrom all lookup local "]
    for i, l in leases.items():
        if rules is None or i in rules:
            t = 300 + int(i.split(".")[1])
            lines.append(f"{t}:\tfrom {l[0]} lookup {t} ")
    lines += ["32766:\tfrom all lookup main ", "32767:\tfrom all lookup default ",
              "## route", f"default via 10.255.255.254 dev {default_dev} ", "10.255.0.0/16 dev eth0 scope link  src 10.255.1.10 "]
    if main_route and "eth1.10" in leases:
        lines.append(f"10.0.0.0/8 via {leases['eth1.10'][1]} dev eth1.10 ")
    for v in INTENT.vlans:
        lines.append(f"## table {v.table}")
        if v.iface in leases and (tables is None or v.iface in tables):
            lines.append(f"10.0.0.0/8 via {leases[v.iface][1]} dev {v.iface} ")
    lines.append("## run")
    for i in clients:
        lines.append(f"pid {i} {100 + len(i)} udhcpc")
    for i, l in leases.items():
        lines.append(f"lease {i} {l[0]} 24 {l[1]} 10.0.30.10 3600 1765000000")
    lines.append(f"main {main or ''}")
    lines.append(f"script {d.script_sha() if script is None else script}")
    return "\n".join(lines) + "\n"


GOOD = {"eth1.10": ("10.1.10.10", "10.1.10.1"), "eth1.20": ("10.1.20.10", "10.1.20.1")}
ALL = ("eth1.10", "eth1.20")


def on(**kw):
    return d.parse(host_text(**kw))


def test_busybox_output_parses():
    s = on(vlans=ALL, clients=ALL, leases=GOOD)
    assert s["links"]["eth1.10"] == {"parent": "eth1", "up": True} and s["links"]["eth1"]["parent"] == "if222"
    assert s["addrs"]["eth1.20"] == ["10.1.20.10/24"] and s["addrs"]["eth0"] == ["10.255.1.10/16"]
    assert {"pref": 310, "from": "10.1.10.10", "table": "310"} in s["rules"] and len(s["rules"]) == 2
    assert s["tables"][320]["10.0.0.0/8"] == {"via": "10.1.20.1", "dev": "eth1.20"}
    assert s["clients"]["eth1.10"]["alive"] and s["leases"]["eth1.20"]["server"] == "10.0.30.10"
    assert s["routes"]["default"]["dev"] == "eth0" and s["main"] == "eth1.10" and s["up"]


# ---------------------------------------------------------------- the plan

def test_bare_host_gets_script_marker_links_and_clients_each_with_its_undo():
    actions, conflicts = d.plan(INTENT, on(main="", script=""))
    assert not conflicts
    assert [a["what"] for a in actions] == [
        "lease script /usr/local/sbin/netops-udhcpc", "main route on eth1.10",
        "eth1.10 link (VLAN 10)", "eth1.10 up", "eth1.10 DHCP client (client ID br1-host-01/eth1.10)",
        "eth1.20 link (VLAN 20)", "eth1.20 up", "eth1.20 DHCP client (client ID br1-host-01/eth1.20)"]
    assert actions[0]["input"] == d.SCRIPT_SRC.read_text() and actions[0]["undo"] == ["rm", "-f", d.SCRIPT]
    assert actions[2]["do"] == ["ip", "link", "add", "link", "eth1", "name", "eth1.10", "type", "vlan", "id", "10"]
    assert actions[2]["undo"] == ["ip", "link", "del", "eth1.10"]
    client = actions[4]
    assert client["detach"] and f"0x3d:{CID10}" in client["do"] and "-q" not in client["do"]
    assert {"-f", "-R", "-C"} <= set(client["do"]) and client["do"][client["do"].index("-s") + 1] == d.SCRIPT
    assert "kill -TERM" in client["undo"][-1]
    assert all("eth0" not in a["do"] and "default" not in " ".join(a["do"]) for a in actions)


def test_host_on_intent_needs_nothing():
    assert d.plan(INTENT, on(vlans=ALL, clients=ALL, leases=GOOD)) == ([], [])


def test_a_dead_client_is_started_again_and_nothing_else():
    actions, _ = d.plan(INTENT, on(vlans=ALL, clients=("eth1.10",), leases={"eth1.10": GOOD["eth1.10"]}))
    assert [a["what"] for a in actions] == ["eth1.20 DHCP client (client ID br1-host-01/eth1.20)"]


@pytest.mark.parametrize("kw, words", [
    ({"eth1_addr": "10.1.10.99/24"}, "eth1 is a trunk but holds"),
    ({"extra_links": ("eth1.999",)}, "intent does not list: eth1.999"),
    ({"vlan_addrs": {"eth1.10": ["10.1.10.50/24"]}}, "no DHCP client of ours"),
    ({"script": "0" * 64}, "differs from the repo"),
    ({"main": "eth1.20"}, "intent is eth1.10"),
    ({"default_dev": "eth1.10"}, "management must keep it on eth0"),
])
def test_anything_intent_does_not_hold_is_a_conflict_and_nothing_is_planned(kw, words):
    actions, conflicts = d.plan(INTENT, on(vlans=ALL, **kw))
    assert actions == [] and any(words in c for c in conflicts), conflicts


# ---------------------------------------------------------------- apply and undo

class Run:
    """Fake subprocess.run for docker exec: records argv and input, fails the ones asked."""
    def __init__(self, fail=(), outputs=None):
        self.calls, self.fail, self.outputs = [], fail, outputs or {}

    def __call__(self, argv, **kw):
        self.calls.append((argv, kw.get("input")))
        line = " ".join(argv)
        rc = 1 if any(f in line for f in self.fail) else 0
        out = next((v for k, v in self.outputs.items() if k in line), "")
        return type("P", (), {"returncode": rc, "stdout": out, "stderr": "RTNETLINK answers: denied" if rc else ""})()


def test_apply_sends_the_script_on_stdin_starts_clients_detached_and_undo_reverses():
    actions, _ = d.plan(INTENT, on(main="", script=""))
    run = Run(fail=("eth1.20 type vlan",))
    res = d.apply(INTENT, actions, run)
    assert not res["ok"] and len(res["applied"]) == 5 and "denied" in res["error"]
    argv, stdin = run.calls[0]
    assert argv[:4] == ["docker", "exec", "-i", "clab-netops-ref-br1-host-01"] and stdin == d.script_text()
    assert run.calls[4][0][:4] == ["docker", "exec", "-d", "clab-netops-ref-br1-host-01"]
    run = Run()
    assert d.undo(INTENT, res["applied"], run)["ok"]
    assert [c[0][3:] for c in run.calls][:3] == [d.stop_cmd(V10), ["ip", "link", "set", "dev", "eth1.10", "down"],
                                                ["ip", "link", "del", "eth1.10"]]
    assert run.calls[-1][0][3:] == ["rm", "-f", d.SCRIPT]


# ---------------------------------------------------------------- checks

@pytest.mark.parametrize("kw, check, words", [
    ({"leases": {**GOOD, "eth1.20": ("10.1.20.150", "10.1.20.1")}}, "eth1.20", "reservation is 10.1.20.10"),
    ({"leases": {**GOOD, "eth1.20": ("10.1.20.10", "10.1.20.254")}}, "eth1.20", "gateway is 10.1.20.1"),
    ({"leases": GOOD, "rules": ("eth1.10",)}, "eth1.20", "no rule from 10.1.20.10 table 320"),
    ({"leases": GOOD, "tables": ("eth1.10",)}, "eth1.20", "table 320 lacks"),
    ({"leases": GOOD, "main_route": False}, "main route", "no 10.0.0.0/8"),
    ({"leases": {"eth1.10": GOOD["eth1.10"]}}, "eth1.20", "no lease"),
])
def test_conformance_is_red_for_each_way_a_vlan_can_be_off(kw, check, words):
    checks = {c["check"]: c for c in d.conformance(INTENT, on(vlans=ALL, clients=ALL, **kw))}
    assert checks[check]["status"] == "red" and words in checks[check]["detail"], checks[check]


def test_conformance_green_when_every_lease_is_its_reservation():
    checks = d.conformance(INTENT, on(vlans=ALL, clients=ALL, leases=GOOD))
    assert all(c["status"] == "green" for c in checks), checks
    assert d.conformance(INTENT, {"ok": False, "error": "no such container"})[0]["status"] == "grey"


CTX = {"zone": "netops.internal", "secondaries": [("dc-srv-01.netops.internal", "10.255.0.10"),
                                                   ("dc-srv-02.netops.internal", "10.255.0.11")]}


def dns_ask(answers):
    """Fake dnspython query: answers[(server, name, type)] -> set, or missing -> timeout."""
    import dns.message, dns.rrset

    def ask_for(server):
        def ask(q):
            qname, rtype = q.question[0].name.to_text().rstrip("."), q.question[0].rdtype
            import dns.rdatatype
            t = dns.rdatatype.to_text(rtype)
            if (server, qname, t) not in answers:
                raise TimeoutError
            r = dns.message.make_response(q)
            vals = answers[(server, qname, t)]
            if vals:
                r.answer.append(dns.rrset.from_text(qname + ".", 1800, "IN", t, *vals))
            return r
        return ask
    return ask_for


def test_names_green_on_both_secondaries_red_when_wrong_grey_when_silent(monkeypatch):
    from executor import dns as exdns
    want = {}
    for srv in ("10.255.0.10", "10.255.0.11"):
        for v in INTENT.vlans:
            want[(srv, f"{v.name}.netops.internal", "A")] = {v.ip}
            want[(srv, d.ptr_owner(v.ip), "PTR")] = {f"{v.name}.netops.internal."}
    asker = dns_ask(want)
    real_answers = exdns.answers
    monkeypatch.setattr(exdns, "answers", lambda server, owner, rtype, ask=None: real_answers(server, owner, rtype, asker(server)))
    assert all(c["status"] == "green" for c in d.name_checks(INTENT, CTX))
    want[("10.255.0.11", "eth1-20.br1-host-01.netops.internal", "A")] = {"10.1.20.99"}
    assert {c["check"]: c["status"] for c in d.name_checks(INTENT, CTX)} == {"eth1.10 name": "green", "eth1.20 name": "red"}
    del want[("10.255.0.10", d.ptr_owner("10.1.10.10"), "PTR")]
    assert d.name_checks(INTENT, CTX)[0]["status"] == "grey"


def test_reach_pings_each_gateway_from_its_own_address_and_skips_vlans_not_ready(monkeypatch):
    monkeypatch.setattr(d, "name_checks", lambda h, ctx, ask=None: [{"check": f"{v.iface} name", "status": "green", "detail": ""}
                                                                      for v in h.vlans])
    run = Run(outputs={"ping": "1 packets transmitted, 1 packets received"})
    st = on(vlans=ALL, clients=ALL, leases={"eth1.10": GOOD["eth1.10"]})
    checks = d.reach(INTENT, st, CTX, run)
    assert [c["check"] for c in checks] == ["eth1.10 gateway", "eth1.10 name"]
    assert run.calls[0][0][3:] == ["ping", "-c", "1", "-W", "2", "-I", "10.1.10.10", "10.1.10.1"]


def test_check_is_green_only_with_every_vlan_leased_reachable_and_named(monkeypatch):
    monkeypatch.setattr(d, "name_checks", lambda h, ctx, ask=None: [{"check": f"{v.iface} name", "status": "green", "detail": ""}
                                                                      for v in h.vlans])
    good = host_text(vlans=ALL, clients=ALL, leases=GOOD)
    assert d.check(INTENT, Run(outputs={"sh -c": good}), ctx=CTX)["status"] == "green"
    assert d.check(INTENT, Run(outputs={"sh -c": good}, fail=("ping",)), ctx=CTX)["status"] == "red"
    assert d.check(INTENT, Run(fail=("sh -c",)), ctx=CTX)["status"] == "grey"


# ---------------------------------------------------------------- the lease script itself

def run_script(tmp_path, event, **env):
    """Run executor/files/netops-udhcpc.sh with a stand-in `ip` that logs its arguments."""
    bin_ = tmp_path / "bin"
    bin_.mkdir(exist_ok=True)
    log = tmp_path / "ip.log"
    (bin_ / "ip").write_text('#!/bin/sh\necho "$*" >> "$IPLOG"\n'
                             '# BusyBox ip refuses routing tables above 1023 (found live 2026-12-06)\n'
                             'n=; for a in "$@"; do [ "$n" = t ] && [ "$a" -gt 1023 ] 2>/dev/null && exit 1; '
                             '[ "$a" = table ] && n=t || n=; done\n'
                             'case "$*" in "rule del"*) [ -e "$IPLOG.ruledel" ] && exit 2; : > "$IPLOG.ruledel";; esac\n'
                             'exit 0\n')
    (bin_ / "ip").chmod(0o755)
    run_dir = tmp_path / "run"
    run_dir.mkdir(exist_ok=True)
    e = {"PATH": f"{bin_}:{os.environ['PATH']}", "IPLOG": str(log), "NETOPS_DHCP_RUN": str(run_dir), **env}
    for f in (log, Path(f"{log}.ruledel")):
        f.unlink(missing_ok=True)
    r = subprocess.run(["sh", str(d.SCRIPT_SRC), event], env=e, capture_output=True, text=True, timeout=10)
    assert r.returncode == 0, r.stderr
    return (log.read_text().splitlines() if log.exists() else []), run_dir


LEASE_ENV = {"interface": "eth1.20", "ip": "10.1.20.10", "mask": "24", "router": "10.1.20.1 10.1.20.2",
             "serverid": "10.0.30.10", "lease": "3600"}


def test_script_bound_places_address_rule_and_table_route_and_writes_the_record(tmp_path):
    ip, run_dir = run_script(tmp_path, "bound", **LEASE_ENV)
    assert "-4 addr add 10.1.20.10/24 dev eth1.20" in ip
    assert "rule add from 10.1.20.10 table 320 pref 320" in ip
    assert "-4 route replace 10.0.0.0/8 via 10.1.20.1 dev eth1.20 table 320" in ip
    assert not any("default" in l or "eth0" in l for l in ip)
    assert not any(l.startswith("-4 route replace 10.0.0.0/8") and "table" not in l for l in ip)   # not the main VLAN
    rec = (run_dir / "eth1.20.lease").read_text().split()
    assert rec[:5] == ["10.1.20.10", "24", "10.1.20.1", "10.0.30.10", "3600"]


def test_script_main_vlan_also_sets_the_main_table_route(tmp_path):
    (tmp_path / "run").mkdir()
    (tmp_path / "run" / "main").write_text("eth1.10\n")
    ip, _ = run_script(tmp_path, "bound", **{**LEASE_ENV, "interface": "eth1.10", "ip": "10.1.10.10", "router": "10.1.10.1"})
    assert "-4 route replace 10.0.0.0/8 via 10.1.10.1 dev eth1.10" in ip


def test_script_renew_with_the_same_address_keeps_it_and_deconfig_clears_everything(tmp_path):
    run_script(tmp_path, "bound", **LEASE_ENV)
    ip, run_dir = run_script(tmp_path, "renew", **LEASE_ENV)
    assert not any("addr add" in l or "addr flush" in l for l in ip)
    ip, run_dir = run_script(tmp_path, "deconfig", interface="eth1.20")
    assert "rule del pref 320" in ip and "-4 route flush table 320" in ip and "-4 addr flush dev eth1.20" in ip
    assert not (run_dir / "eth1.20.lease").exists()


def test_script_tables_stay_within_busybox_limit_for_every_routed_vlan(tmp_path):
    """BusyBox ip refuses tables above 1023: the live run on 2026-12-06 (R20261206T131611Z)
    got every lease right but no rule or table route on VLANs 30-200 (tables 1030-1200)."""
    ip, _ = run_script(tmp_path, "bound", **{**LEASE_ENV, "interface": "eth1.255", "ip": "10.1.255.10", "router": "10.1.255.1"})
    assert "rule add from 10.1.255.10 table 555 pref 555" in ip
    assert "-4 route replace 10.0.0.0/8 via 10.1.255.1 dev eth1.255 table 555" in ip
