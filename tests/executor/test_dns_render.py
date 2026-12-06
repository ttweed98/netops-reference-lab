"""executor/dns.py render with Nautobot simulated.

What must hold: the servers come from intent (primary = SOA MNAME, secondaries = the
NS set), never typed; the hidden primary is never a listed name server; zones of one
view share one set of servers; the first-start zone file carries the SOA, the NS set
and the in-zone name servers' addresses, and nothing else.
"""

import pytest

from executor import dns

Z_FWD, Z_REV = "mgmt.netops.internal", "255.10.in-addr.arpa"


def nautobot(mname="ns-mgmt-pri.mgmt.netops.internal", ns=("ns-mgmt-01", "ns-mgmt-02"), rev_ns=None, drop_a=()):
    zones = [
        {"id": "zf", "name": Z_FWD, "ttl": 3600, "soa_mname": mname, "soa_rname": "hostmaster@mgmt.netops.internal",
         "soa_refresh": 3600, "soa_retry": 600, "soa_expire": 1209600, "soa_minimum": 3600},
        {"id": "zr", "name": Z_REV, "ttl": 3600, "soa_mname": mname, "soa_rname": "hostmaster@mgmt.netops.internal",
         "soa_refresh": 3600, "soa_retry": 600, "soa_expire": 1209600, "soa_minimum": 3600},
    ]
    a = {"ns-mgmt-pri": "10.255.100.60/16", "ns-mgmt-01": "10.255.100.61/16", "ns-mgmt-02": "10.255.100.62/16",
         "dc-core-01": "10.255.0.1/16"}

    def get(path, params=None):
        params = params or {}
        if path.endswith("/dns-views/"):
            return {"results": [{"id": "v1", "name": "mgmt"}] if params["name"] == "mgmt" else []}
        if path.endswith("/dns-zones/"):
            return {"results": zones}
        if path.endswith("/ns-records/"):
            names = ns if params["zone"] == "zf" or rev_ns is None else rev_ns
            return {"results": [{"name": "@", "server": f"{n}.{Z_FWD}"} for n in names]}
        if path.endswith("/a-records/"):
            if params["zone"] != "zf":
                return {"results": []}
            return {"results": [{"name": n, "ip_address": {"address": ip}} for n, ip in a.items() if n not in drop_a]}
        if path.endswith("/ptr-records/"):
            return {"results": [{"name": "1.0", "ptrdname": f"dc-core-01.{Z_FWD}"}] if params["zone"] == "zr" else []}
        raise AssertionError(path)
    return get


def test_render_writes_servers_from_intent_and_minimal_zone_files(tmp_path):
    rec = dns.render("mgmt", nautobot(), tmp_path)
    out = tmp_path / "mgmt"
    assert (out / "zones.txt").read_text() == f"{Z_REV}\n{Z_FWD}\n"
    assert (out / "servers.txt").read_text() == "primary 10.255.100.60\nsecondary 10.255.100.61\nsecondary 10.255.100.62\n"
    fwd = (out / f"db.{Z_FWD}").read_text()
    assert "@ IN SOA ns-mgmt-pri.mgmt.netops.internal. hostmaster.mgmt.netops.internal. ( 1 3600 600 1209600 3600 )" in fwd
    assert "@ IN NS ns-mgmt-01.mgmt.netops.internal." in fwd and "ns-mgmt-02 IN A 10.255.100.62" in fwd
    assert "dc-core-01" not in fwd and "ns-mgmt-pri IN A" not in fwd   # only what BIND needs to load the zone
    rev = (out / f"db.{Z_REV}").read_text()
    assert "IN A" not in rev and "PTR" not in rev and "@ IN NS ns-mgmt-02.mgmt.netops.internal." in rev
    assert rec["status"] == "green"


@pytest.mark.parametrize("kw, words", [
    ({"ns": ("ns-mgmt-pri", "ns-mgmt-01")}, "must not be in the NS set"),
    ({"rev_ns": ("ns-mgmt-01",)}, "share one primary and one NS set"),
    ({"drop_a": ("ns-mgmt-01",)}, "no A record"),
    ({"ns": ()}, "no NS records"),
])
def test_intent_that_cannot_make_a_working_server_set_is_refused(tmp_path, kw, words):
    with pytest.raises(dns.DNSIntentError, match=words):
        dns.render("mgmt", nautobot(**kw), tmp_path)


def test_unknown_view_is_refused(tmp_path):
    with pytest.raises(dns.DNSIntentError, match="not in Nautobot"):
        dns.render("data2", nautobot(), tmp_path)


def test_mailbox_follows_rfc_1035():
    assert dns.mailbox("hostmaster@mgmt.netops.internal") == "hostmaster.mgmt.netops.internal."
    assert dns.mailbox("dns.admin@lab.internal") == "dns\\.admin.lab.internal."


def test_control_address_is_the_devices_management_address_when_the_server_is_a_device():
    srv = {"primary": ("dc-ns-01.netops.internal", "10.0.30.12"),
           "secondaries": [("dc-srv-01.netops.internal", "10.0.30.10"), ("ns-mgmt-01.mgmt.netops.internal", "10.255.100.61")]}
    devices = {"dc-ns-01": "10.255.0.12/16", "dc-srv-01": "10.255.0.10/16"}

    def get(path, params):
        assert path == "/api/dcim/devices/"
        name = params["name"]
        return {"results": [{"name": name, "primary_ip4": {"address": devices[name]}}] if name in devices else []}
    assert dns.control_addresses(srv, get) == {
        "primary": ("dc-ns-01.netops.internal", "10.255.0.12"),
        "secondaries": [("dc-srv-01.netops.internal", "10.255.0.10"), ("ns-mgmt-01.mgmt.netops.internal", "10.255.100.61")]}


# ---------------------------------------------------------------- DDNS (docs/02 §5.12)

OWNED = {"keys": ["data-ddns-dc-srv-01", "data-ddns-dc-srv-02"],
         "zones": {Z_REV: {"subdomains": ["10.1.10.in-addr.arpa"], "types": "PTR DHCID",
                           "keep": ["1.10.1.10.in-addr.arpa"]}}}


def test_policy_order_keeps_each_name_with_one_owner():
    """BIND takes the first matching rule: Nautobot's name inside a DDNS domain stays the
    executor's, everything else in it is the D2 keys' and only theirs."""
    lines = dns.policy_lines(OWNED["zones"][Z_REV], OWNED["keys"], "data-executor")
    assert lines == [
        "grant data-executor name 1.10.1.10.in-addr.arpa. ANY;",
        "deny data-executor subdomain 10.1.10.in-addr.arpa. ANY;",
        "deny data-ddns-dc-srv-01 name 1.10.1.10.in-addr.arpa. ANY;",
        "deny data-ddns-dc-srv-02 name 1.10.1.10.in-addr.arpa. ANY;",
        "grant data-ddns-dc-srv-01 subdomain 10.1.10.in-addr.arpa. PTR DHCID;",
        "grant data-ddns-dc-srv-02 subdomain 10.1.10.in-addr.arpa. PTR DHCID;",
    ]


def test_ddns_owned_names():
    e = OWNED["zones"][Z_REV]
    assert dns.ddns_owned("10.10.1.10.in-addr.arpa", e)          # a host's PTR
    assert dns.ddns_owned("10.1.10.in-addr.arpa", e)             # the domain itself
    assert not dns.ddns_owned("1.10.1.10.in-addr.arpa", e)       # the gateway's: Nautobot's
    assert not dns.ddns_owned("1.20.1.10.in-addr.arpa", e)       # outside
    assert not dns.ddns_owned("10.10.1.10.in-addr.arpa", None)   # no DDNS in this zone


def test_render_writes_keys_and_policy_only_when_ddns_owns_names(tmp_path, monkeypatch):
    out = tmp_path / "mgmt"
    out.mkdir()
    (out / "policy.stale.zone").write_text("old\n")
    monkeypatch.setattr(dns, "ddns_ownership", lambda view, get, z=None: OWNED)
    rec = dns.render("mgmt", nautobot(), tmp_path)
    assert (out / "ddns-keys.txt").read_text() == "data-ddns-dc-srv-01\ndata-ddns-dc-srv-02\n"
    pol = (out / f"policy.{Z_REV}").read_text()
    assert pol.splitlines()[0] == "grant mgmt-executor name 1.10.1.10.in-addr.arpa. ANY;"
    assert not (out / f"policy.{Z_FWD}").exists() and not (out / "policy.stale.zone").exists()
    assert any(c["check"] == "DDNS update-policy" for c in rec["checks"])


def test_a_view_without_dhcp_has_no_ddns(tmp_path):
    dns.render("mgmt", nautobot(), tmp_path)
    assert not list((tmp_path / "mgmt").glob("policy.*")) and not (tmp_path / "mgmt" / "ddns-keys.txt").exists()
