"""executor/kea.py render with Nautobot simulated.

What must hold: the HA pair is the relay's two addresses, in order, each a server's data
address, reached on its management address; the subnets are exactly the relayed routers'
VLAN interfaces, with the gateway, a stable ID and Nautobot's pool; every Linux address in
a subnet is a reservation by a name-based client identifier, outside the pool; DNS
servers and domain come from the data-plane view; the two configurations differ only in
the server's own name and API address. Anything inconsistent is refused.
"""

import json

import pytest

from executor import kea
from executor.dns import Zone
from executor.hosts import HostIntent

SERVERS = [HostIntent("dc-srv-01", "server", "10.0.30.10/24", "10.0.30.1", "dc-core-01 Vlan30"),
           HostIntent("dc-srv-02", "server", "10.0.31.11/24", "10.0.31.1", "dc-core-02 Vlan31"),
           HostIntent("dc-ns-01", "server", "10.0.30.12/24", "10.0.30.1", "dc-core-01 Vlan30")]
ZONES = [Zone("1.10.in-addr.arpa", 3600, "dc-ns-01.netops.internal", "hostmaster@netops.internal", 3600, 600,
              1209600, 3600, ns=["dc-srv-01.netops.internal", "dc-srv-02.netops.internal"],
              ptr={"1.10": "vlan10.br1-rtr-01.netops.internal", "1.20": "vlan20.br1-rtr-01.netops.internal"}),
         Zone("0.10.in-addr.arpa", 3600, "dc-ns-01.netops.internal", "hostmaster@netops.internal", 3600, 600,
              1209600, 3600, ns=["dc-srv-01.netops.internal", "dc-srv-02.netops.internal"]),
         Zone("netops.internal", 3600, "dc-ns-01.netops.internal", "hostmaster@netops.internal", 3600, 600,
              1209600, 3600, ns=["dc-srv-01.netops.internal", "dc-srv-02.netops.internal"],
              a={"dc-ns-01": "10.0.30.12", "dc-srv-01": "10.0.30.10", "dc-srv-02": "10.0.31.11"})]


def nautobot(relay=("10.0.30.10", "10.0.31.11"), lease=3600, pools=None, host_ip="10.1.10.10/24",
             svi="10.1.10.1/24", extra_svi=None, ddns="default"):
    pools = {"10.1.10.0/24": ["10.1.10.128/26"], "10.1.20.0/24": ["10.1.20.128/26"]} if pools is None else pools
    devices = [
        {"name": "br1-rtr-01", "role": {"name": "branch-router"}, "platform": {"name": "arista_eos"}},
        {"name": "br1-host-01", "role": {"name": "host"}, "platform": {"name": "linux"}},
        {"name": "dc-core-01", "role": {"name": "dc-core"}, "platform": {"name": "arista_eos"}},
        {"name": "dc-srv-01", "role": {"name": "server"}, "platform": {"name": "linux"},
         "primary_ip4": {"address": "10.255.0.10/16"}},
        {"name": "dc-srv-02", "role": {"name": "server"}, "platform": {"name": "linux"},
         "primary_ip4": {"address": "10.255.0.11/16"}},
    ]
    ifaces = {
        "br1-rtr-01": [{"name": "Ethernet1", "ip_addresses": [{"address": "10.1.1.1/31"}]},
                       {"name": "Vlan10", "description": "DATA gateway", "ip_addresses": [{"address": svi}]},
                       {"name": "Vlan20", "description": "PRINTERS gateway",
                        "ip_addresses": [{"address": "10.1.20.1/24"}]}] + (extra_svi or []),
        "br1-host-01": [{"name": "eth0", "ip_addresses": [{"address": "10.255.1.10/16"}]},
                        {"name": "eth1.10", "ip_addresses": [{"address": host_ip}]},
                        {"name": "eth1.20", "ip_addresses": [{"address": "10.1.20.10/24"}]}],
        "dc-srv-01": [{"name": "eth1", "ip_addresses": [{"address": "10.0.30.10/24"}]}],
        "dc-srv-02": [{"name": "eth1", "ip_addresses": [{"address": "10.0.31.11/24"}]}],
    }

    def get(path, params=None):
        params = params or {}
        if path == "/api/extras/config-contexts/":
            assert params["name"] == "lab-services"
            dhcp = {"relay": {"roles": ["branch-router"], "servers": list(relay)}}
            if lease is not None:
                dhcp["lease_seconds"] = lease
            if ddns:
                dhcp["ddns"] = ({"ttl_seconds": 1800, "pool_subdomain": "dyn", "generated_prefix": "dhcp"}
                                if ddns == "default" else ddns)
            return {"results": [{"data": {"dhcp": dhcp}}]}
        if path == "/api/dcim/devices/":
            return {"results": devices}
        if path == "/api/dcim/interfaces/":
            return {"results": ifaces.get(params["device"], [])}
        if path == "/api/ipam/prefixes/":
            assert params["type"] == "pool"
            return {"results": [{"prefix": p} for p in pools.get(params["within"], [])]}
        raise AssertionError(f"unexpected GET {path} {params}")
    return get


def render(tmp_path, **kw):
    return kea.render(nautobot(**kw), tmp_path, host_intents=SERVERS, zones=ZONES)


def test_render_builds_the_pair_and_the_scopes_from_intent(tmp_path):
    rec = render(tmp_path)
    assert rec["status"] == "green"
    assert (tmp_path / "servers.txt").read_text() == ("primary dc-srv-01 10.0.30.10 10.255.0.10\n"
                                                      "standby dc-srv-02 10.0.31.11 10.255.0.11\n")
    c = json.loads((tmp_path / "kea-dhcp4-dc-srv-01.json").read_text())["Dhcp4"]
    assert c["interfaces-config"] == {"interfaces": ["eth1/10.0.30.10"], "dhcp-socket-type": "udp"}
    sock = c["control-sockets"][0]
    assert (sock["socket-type"], sock["socket-address"], sock["socket-port"], sock["cert-required"]) == \
           ("https", "10.255.0.10", 8004, True)
    assert c["valid-lifetime"] == 3600 and c["host-reservation-identifiers"] == ["client-id"]
    assert c["store-extended-info"] is True   # option 82 kept with each lease (docs/02 5.8, step g)
    assert {o["name"]: o["data"] for o in c["option-data"]} == {"domain-name-servers": "10.0.30.10, 10.0.31.11",
                                                                "domain-name": "netops.internal"}
    assert [h["library"] for h in c["hooks-libraries"]] == ["libdhcp_lease_cmds.so", "libdhcp_ha.so"]
    ha = c["hooks-libraries"][1]["parameters"]["high-availability"][0]
    assert ha["this-server-name"] == "dc-srv-01" and ha["mode"] == "hot-standby" and ha["require-client-certs"]
    assert ha["max-unacked-clients"] == 0   # 4 branch hosts can never exceed Kea's default of 10
    assert ha["peers"] == [{"name": "dc-srv-01", "url": "https://10.0.30.10:8005/", "role": "primary"},
                           {"name": "dc-srv-02", "url": "https://10.0.31.11:8005/", "role": "standby"}]
    s = c["subnet4"]
    assert [(x["id"], x["subnet"]) for x in s] == [(1010, "10.1.10.0/24"), (1020, "10.1.20.0/24")]
    assert s[0]["pools"] == [{"pool": "10.1.10.128/26"}]
    assert s[0]["option-data"] == [{"name": "routers", "data": "10.1.10.1"}]
    assert s[0]["reservations"][0]["ip-address"] == "10.1.10.10"
    assert bytes.fromhex(s[0]["reservations"][0]["client-id"].replace(":", "")) == b"\x00br1-host-01/eth1.10"


def test_the_two_servers_differ_only_in_their_own_name_and_api_address(tmp_path):
    render(tmp_path)
    one = json.loads((tmp_path / "kea-dhcp4-dc-srv-01.json").read_text())["Dhcp4"]
    two = json.loads((tmp_path / "kea-dhcp4-dc-srv-02.json").read_text())["Dhcp4"]
    assert two["control-sockets"][0]["socket-address"] == "10.255.0.11"
    assert two["interfaces-config"]["interfaces"] == ["eth1/10.0.31.11"]
    ha2 = two["hooks-libraries"][1]["parameters"]["high-availability"][0]
    assert ha2["this-server-name"] == "dc-srv-02"
    for c in (one, two):
        c.pop("control-sockets"), c.pop("interfaces-config")
        c["hooks-libraries"][1]["parameters"]["high-availability"][0].pop("this-server-name")
    assert one == two


def test_no_secret_value_is_written(tmp_path):
    render(tmp_path)
    text = (tmp_path / "kea-dhcp4-dc-srv-01.json").read_text()
    assert "BEGIN" not in text and "password" not in text
    assert '"key-file": "/var/lib/kea-tls/kea.key"' in text   # a path only


@pytest.mark.parametrize("kw, words", [
    ({"relay": ("10.0.30.10", "10.0.99.9")}, "not the eth1 address of any server"),
    ({"lease": None}, "lease_seconds is missing"),
    ({"ddns": None}, "dhcp.ddns needs"),
    ({"pools": {"10.1.20.0/24": ["10.1.20.128/26"]}}, "has no prefix of type pool"),
    ({"pools": {"10.1.10.0/24": ["10.1.10.0/26"], "10.1.20.0/24": ["10.1.20.128/26"]}}, "holds the gateway"),
    ({"host_ip": "10.1.10.130/24"}, "inside a pool"),
    ({"host_ip": "10.1.10.1/24"}, "holds the gateway address"),
    ({"svi": "10.1.11.1/24"}, "not 10.<site>.<vid>.x/24"),
    ({"extra_svi": [{"name": "Vlan30", "ip_addresses": [{"address": "10.1.30.1/23"}]}]}, "not 10.<site>.<vid>.x/24"),
])
def test_inconsistent_intent_is_refused(tmp_path, kw, words):
    with pytest.raises(kea.KeaIntentError, match=words.replace(".", r"\.")):
        render(tmp_path, **kw)


def test_one_server_twice_is_not_a_pair(tmp_path):
    two = [SERVERS[0], HostIntent("dc-srv-01", "server", "10.0.30.11/24", "10.0.30.1", "x")]
    with pytest.raises(kea.KeaIntentError, match="needs two servers"):
        kea.render(nautobot(relay=("10.0.30.10", "10.0.30.11")), tmp_path, host_intents=two, zones=ZONES)


def test_client_id_is_type_0_and_the_name():
    assert kea.client_id("br1-host-01", "eth1.10").startswith("00:62:72:31")


def test_ddns_names_every_client_from_intent(tmp_path):
    """The server names the client, never the client itself; a reserved client's name is
    <interface>.<device> from Nautobot, ending in a dot so Kea never adds the pool
    subdomain; pool clients get <prefix>-<address>.dyn.<zone>; TTL from intent."""
    render(tmp_path)
    c = json.loads((tmp_path / "kea-dhcp4-dc-srv-01.json").read_text())["Dhcp4"]
    assert c["dhcp-ddns"] == {"enable-updates": True, "server-ip": "127.0.0.1", "server-port": 53001,
                              "ncr-protocol": "UDP", "ncr-format": "JSON"}
    assert c["ddns-replace-client-name"] == "always" and c["ddns-override-client-update"]
    assert c["ddns-qualifying-suffix"] == "dyn.netops.internal." and c["ddns-generated-prefix"] == "dhcp"
    assert c["ddns-conflict-resolution-mode"] == "check-with-dhcid" and c["ddns-ttl"] == 1800
    assert c["ddns-update-on-renew"] is False
    names = {r["ip-address"]: r["hostname"] for s in c["subnet4"] for r in s["reservations"]}
    assert names == {"10.1.10.10": "eth1-10.br1-host-01.netops.internal.",
                     "10.1.20.10": "eth1-20.br1-host-01.netops.internal."}


def test_each_server_has_its_own_d2_and_key(tmp_path):
    render(tmp_path)
    for name in ("dc-srv-01", "dc-srv-02"):
        d = json.loads((tmp_path / f"kea-dhcp-ddns-{name}.json").read_text())["DhcpDdns"]
        key = f"data-ddns-{name}"
        assert (d["ip-address"], d["port"]) == ("127.0.0.1", 53001)
        assert d["tsig-keys"] == [{"name": key, "algorithm": "HMAC-SHA256", "secret-file": "/run/kea-ddns/tsig.secret"}]
        assert d["forward-ddns"]["ddns-domains"] == [
            {"name": "netops.internal.", "key-name": key, "dns-servers": [{"ip-address": "10.0.30.12"}]}]
        assert [x["name"] for x in d["reverse-ddns"]["ddns-domains"]] == ["1.10.in-addr.arpa."]
        assert '"secret":' not in json.dumps(d)   # a path only; the value stays in Vault and tmpfs


def test_ownership_keeps_nautobots_names_for_nautobot(tmp_path):
    own = kea.ddns_ownership(nautobot(), zones=ZONES, host_intents=SERVERS)
    assert own["keys"] == ["data-ddns-dc-srv-01", "data-ddns-dc-srv-02"]
    assert own["zones"]["netops.internal"] == {"subdomains": ["br1-host-01.netops.internal", "dyn.netops.internal"],
                                               "types": "A DHCID", "keep": []}
    assert own["zones"]["1.10.in-addr.arpa"] == {
        "subdomains": ["10.1.10.in-addr.arpa", "20.1.10.in-addr.arpa"], "types": "PTR DHCID",
        "keep": ["1.10.1.10.in-addr.arpa", "1.20.1.10.in-addr.arpa"]}   # the gateways' PTRs stay Nautobot's


def test_a_nautobot_name_under_a_host_subdomain_is_two_owners(tmp_path):
    zones = [ZONES[0], ZONES[1], Zone(**{**ZONES[2].__dict__, "a": {**ZONES[2].a, "x.br1-host-01": "10.1.10.10"}})]
    with pytest.raises(kea.KeaIntentError, match="one owner per name"):
        kea.render(nautobot(), tmp_path, host_intents=SERVERS, zones=zones)


def test_a_relayed_subnet_without_a_reverse_zone_is_refused(tmp_path):
    with pytest.raises(kea.KeaIntentError, match="no reverse zone"):
        kea.render(nautobot(), tmp_path, host_intents=SERVERS, zones=ZONES[1:])


def test_an_interface_name_that_is_no_dns_label_is_refused():
    with pytest.raises(kea.KeaIntentError, match="not a DNS label"):
        kea.host_name("br1-host-01", "eth1_10")
