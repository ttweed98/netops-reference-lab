"""collector/ddi.py and collector/kea_api.py with DNS and Kea simulated (docs/02 §5.5, I1-I8).

What must hold: an answer equal to intent is green, a wrong or missing one red, no answer grey;
a stopped server makes every check on it grey (never green) and is not asked once per name; a
lagging serial is asked again before it is red; a reservation leased to its own client is
green, to another client or not at all red; a lease outside every pool red; DDNS names checked
on both secondaries; the run is green only when every check is; the collector can send Kea only
reads.
"""

import contextlib
import ipaddress

import pytest

from collector import ddi, kea_api
from executor.dns import Zone
from executor.kea import Server, Subnet, client_id

GREEN, RED, GREY = ddi.GREEN, ddi.RED, ddi.GREY


def zone(name, a=None, ptr=None):
    return Zone(name=name, ttl=3600, mname="pri." + name, rname="h@" + name, refresh=3600, retry=600,
                expire=1209600, minimum=3600, ns=["s1", "s2"], a=a or {}, ptr=ptr or {})


MGMT = [zone("mgmt.netops.internal", a={"vault": "10.255.100.51"}),
        zone("255.10.in-addr.arpa", ptr={"51.100": "vault.mgmt.netops.internal"})]
DATA = [zone("netops.internal", a={"dc-srv-01": "10.0.30.10"}),
        zone("1.10.in-addr.arpa", ptr={})]
SERVERS = {"mgmt": {"primary": ("ns-mgmt-pri.mgmt.netops.internal", "10.255.100.60"),
                    "secondaries": [("ns-mgmt-01.mgmt.netops.internal", "10.255.100.61"),
                                    ("ns-mgmt-02.mgmt.netops.internal", "10.255.100.62")]},
           "data": {"primary": ("dc-ns-01.netops.internal", "10.255.0.12"),
                    "secondaries": [("dc-srv-01.netops.internal", "10.255.0.10"),
                                    ("dc-srv-02.netops.internal", "10.255.0.11")]}}
CID = client_id("br1-host-01", "eth1.10")
NAME = "eth1-10.br1-host-01.netops.internal."
SUB = Subnet(id=1010, network="10.1.10.0/24", router="10.1.10.1", pools=["10.1.10.128/26"], label="br1",
             reservations=[{"client-id": CID, "ip-address": "10.1.10.10",
                            "user-context": {"nautobot": "br1-host-01 eth1.10"}}],
             hosts=[("br1-host-01", "eth1.10", "10.1.10.10")])
PAIR = [Server("primary", "dc-srv-01", "10.0.30.10", "10.255.0.10"),
        Server("standby", "dc-srv-02", "10.0.31.11", "10.255.0.11")]


class Fake:
    """Name servers and Kea in memory. Every server answers from `records` unless it is down."""

    def __init__(self):
        self.serial = {a: 7 for v in SERVERS.values() for a in [v["primary"][1]] + [x[1] for x in v["secondaries"]]}
        self.records = {}
        for zs in (MGMT, DATA):
            for z in zs:
                for rel, ip in z.a.items():
                    self.records[(z.fqdn(rel), "A")] = {ip}
                for rel, t in z.ptr.items():
                    self.records[(z.fqdn(rel), "PTR")] = {t + "."}
        self.records[(NAME.rstrip("."), "A")] = {"10.1.10.10"}
        self.records[(ipaddress.ip_address("10.1.10.10").reverse_pointer, "PTR")] = {NAME}
        self.down, self.asked, self.wrong = set(), [], {}
        # Kea's API gives hostnames without the final dot (live, 2026-12-07)
        self.leases = {"10.255.0.10": [{"ip-address": "10.1.10.10", "client-id": CID, "hostname": NAME.rstrip("."), "state": 0}],
                       "10.255.0.11": [{"ip-address": "10.1.10.10", "client-id": CID, "hostname": NAME.rstrip("."), "state": 0}]}
        self.ha = {"10.255.0.10": ("hot-standby", True), "10.255.0.11": ("hot-standby", True)}
        self.kea_down, self.commands, self.lag_once = set(), [], {}

    def zones(self, view):
        return MGMT if view == "mgmt" else DATA

    def dns_servers(self, zs):
        return SERVERS["mgmt" if zs is MGMT else "data"]

    def ask(self, server, owner, rtype):
        self.asked.append((server, owner, rtype))
        if server in self.down:
            return None
        if rtype == "SOA":
            n = self.serial[server]
            if self.lag_once.get(server):
                self.lag_once[server] -= 1
                n -= 1
            return {f"pri. h. {n} 3600 600 1209600 3600"}
        return self.wrong.get((server, owner, rtype), self.records.get((owner, rtype), set()))

    def kea_intent(self):
        return PAIR, [SUB], "netops.internal"

    def kea_certificate(self):
        return {"certificate": "C", "private_key": "K", "issuing_ca": "A"}

    @contextlib.contextmanager
    def tls_files(self, cert):
        yield {"certificate": "c", "private_key": "k", "issuing_ca": "a"}

    def kea(self, ip, command, files):
        self.commands.append(command)
        if command not in kea_api.READ_ONLY:
            raise kea_api.NotReadOnly(command)
        if ip in self.kea_down:
            raise ConnectionError("refused")
        if command == "status-get":
            st, touch = self.ha[ip]
            return [{"result": 0, "arguments": {"high-availability": [{"ha-servers": {
                "local": {"state": st}, "remote": {"in-touch": touch}}}]}}]
        leases = self.leases[ip]
        return [{"result": 0 if leases else 3, "arguments": {"leases": leases}}]


def run(f):
    return ddi.run(f, sleep=lambda s: None)


def by(result, status):
    return [ch for ch in result["checks"] if ch["status"] == status]


def test_all_as_intended_is_green_and_every_check_has_source_and_time():
    r = run(Fake())
    assert r["status"] == GREEN, [c for c in r["checks"] if c["status"] != GREEN]
    assert all(c["source"] and c["read_at"].endswith("Z") for c in r["checks"])
    groups = set(r["groups"])
    assert {"dns mgmt serials", "dns data serials", "kea dc-srv-01", "kea dc-srv-02",
            "ddns names on dc-srv-01", "ddns names on dc-srv-02"} <= groups


def test_a_wrong_answer_is_red():
    f = Fake()
    f.wrong[("10.255.100.62", "vault.mgmt.netops.internal", "A")] = {"10.255.100.99"}
    r = run(f)
    assert r["status"] == RED and [c["check"] for c in by(r, RED)] == ["vault.mgmt.netops.internal A"]


def test_a_missing_record_is_red():
    f = Fake()
    del f.records[("vault.mgmt.netops.internal", "A")]
    assert run(f)["status"] == RED


def test_a_stopped_secondary_is_grey_never_green_and_asked_once_per_zone():
    f = Fake()
    f.down.add("10.255.0.11")
    r = run(f)
    assert r["status"] == GREY and not by(r, RED)
    # 10.255.0.11 is dc-srv-02's management address: its name server (stopped) and its Kea
    # server (running) share it, so only the DNS checks on it go grey
    dns_on_it = [c for c in r["checks"] if "10.255.0.11" in c["source"] and "dns" in c["group"]]
    assert dns_on_it and all(c["status"] == GREY for c in dns_on_it)
    asked = [a for a in f.asked if a[0] == "10.255.0.11"]
    assert all(rtype == "SOA" for _, _, rtype in asked) and len(asked) == len(DATA)
    others = [c for c in r["checks"] if c not in dns_on_it]
    assert all(c["status"] == GREEN for c in others)


def test_a_lagging_serial_is_asked_again_before_red():
    f = Fake()
    f.lag_once["10.255.100.61"] = 1          # behind once, caught up on the second ask
    slept = []
    r = ddi.run(f, sleep=slept.append)
    assert r["status"] == GREEN and slept == [ddi.RECHECK_S]
    f = Fake()
    f.lag_once["10.255.100.61"] = 9          # still behind
    r = run(f)
    assert r["status"] == RED and "still behind" in by(r, RED)[0]["detail"]


def test_a_reservation_leased_to_another_client_or_not_leased_is_red():
    f = Fake()
    f.leases["10.255.0.11"][0]["client-id"] = "01:02:03"
    f.leases["10.255.0.10"] = []
    r = run(f)
    reds = {(c["group"], c["detail"].split(": ", 1)[-1]) for c in by(r, RED)}
    assert ("kea dc-srv-02", "leased to client 01:02:03") in reds and ("kea dc-srv-01", "not leased") in reds


def test_pool_lease_is_listed_and_a_lease_outside_every_pool_is_red():
    f = Fake()
    extra = {"ip-address": "10.1.10.130", "client-id": "01:aa", "hostname": "dhcp-10-1-10-130.dyn.netops.internal", "state": 0}
    stray = {"ip-address": "10.1.10.50", "client-id": "01:bb", "hostname": "", "state": 0}
    reclaimed = {"ip-address": "10.1.10.51", "client-id": "01:cc", "hostname": "", "state": 2}
    f.leases["10.255.0.11"] += [extra, stray, reclaimed]
    r = run(f)
    checks = {c["check"]: c for c in r["checks"] if c["group"] == "kea dc-srv-02"}
    assert checks["lease 10.1.10.130"]["status"] == GREEN and checks["lease 10.1.10.50"]["status"] == RED
    assert "lease 10.1.10.51" not in checks


def test_ha_not_hot_standby_is_red_and_a_stopped_kea_server_is_grey():
    f = Fake()
    f.ha["10.255.0.10"] = ("partner-down", False)
    f.kea_down.add("10.255.0.11")
    r = run(f)
    assert any(c["group"] == "kea dc-srv-01" and c["check"] == "HA" and c["status"] == RED for c in r["checks"])
    standby = [c for c in r["checks"] if c["group"] == "kea dc-srv-02"]
    assert standby and all(c["status"] == GREY for c in standby)


def test_a_reserved_clients_name_must_be_nautobots():
    f = Fake()
    for srv in f.leases.values():
        srv[0]["hostname"] = "something-else.netops.internal."
    r = run(f)
    assert any(c["group"] == "kea names" and c["status"] == RED for c in r["checks"])


def test_a_missing_ddns_name_on_one_secondary_is_red():
    f = Fake()
    f.wrong[("10.255.0.10", NAME.rstrip("."), "A")] = set()
    r = run(f)
    reds = by(r, RED)
    assert len(reds) == 1 and reds[0]["group"] == "ddns names on dc-srv-01"


def test_nautobot_or_vault_unreachable_is_grey():
    class NoNautobot(Fake):
        def zones(self, view):
            raise ConnectionError("nautobot down")

        def kea_intent(self):
            raise ConnectionError("nautobot down")
    assert run(NoNautobot())["status"] == GREY

    class NoVault(Fake):
        def kea_certificate(self):
            raise PermissionError("403 permission denied")
    r = run(NoVault())
    assert r["status"] == GREY and any("kea-collector" in c["detail"] for c in by(r, GREY))


def test_the_collector_sends_kea_only_reads():
    f = Fake()
    run(f)
    assert set(f.commands) <= {"status-get", "lease4-get-all"}
    with pytest.raises(kea_api.NotReadOnly):
        kea_api.call("10.255.0.10", "config-set", {}, post=lambda *a, **k: pytest.fail("sent"))
    with pytest.raises(kea_api.NotReadOnly):
        kea_api.call("10.255.0.10", "lease4-del", {}, post=lambda *a, **k: pytest.fail("sent"))


def test_kea_api_call_uses_mutual_tls_and_the_kea_ca():
    seen = {}

    class R:
        def raise_for_status(self):
            pass

        def json(self):
            return [{"result": 0}]

    def post(url, json, timeout, verify, cert):
        seen.update(url=url, json=json, verify=verify, cert=cert)
        return R()
    files = {"certificate": "/t/client.crt", "private_key": "/t/client.key", "issuing_ca": "/t/ca.pem"}
    assert kea_api.call("10.255.0.10", "status-get", files, post=post) == [{"result": 0}]
    assert seen == {"url": "https://10.255.0.10:8004/", "json": {"command": "status-get"},
                    "verify": "/t/ca.pem", "cert": ("/t/client.crt", "/t/client.key")}


def test_tls_files_are_private_and_removed():
    import os
    import stat
    cert = {"certificate": "C", "private_key": "K", "issuing_ca": "A"}
    with kea_api.tls_files(cert) as files:
        mode = stat.S_IMODE(os.stat(files["private_key"]).st_mode)
        folder = os.path.dirname(files["private_key"])
        assert mode == 0o600 and stat.S_IMODE(os.stat(folder).st_mode) == 0o700
        assert open(files["private_key"]).read() == "K\n"
    assert not os.path.exists(folder)


def test_report_lists_only_what_is_not_green():
    f = Fake()
    f.down.add("10.255.100.62")
    lines = ddi.report(run(f))
    assert lines[0].endswith("GREY") and any(l.startswith("  grey") for l in lines)
    assert not any(l.startswith("  green") for l in lines)


def test_a_lease_name_with_or_without_the_final_dot_is_the_same_name():
    """Run 2026-12-07T00:38:48Z: 96 false reds from Kea's dotless hostname."""
    for name in (NAME, NAME.rstrip(".")):
        f = Fake()
        for srv in f.leases.values():
            srv[0]["hostname"] = name
        assert run(f)["status"] == GREEN
