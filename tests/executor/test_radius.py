"""executor radius render (docs/02 §5.16, R3 and R4): the RADIUS clients and the 802.1X hosts
from Nautobot, with Nautobot simulated. The rendered text was also loaded by FreeRADIUS 3.2.11's
own config check on the build bench (2026-12-06)."""

import pytest

from executor import radius
from executor.inventory import Router

ROUTERS = [Router("br1-rtr-01", "10.255.1.1", "Active"), Router("dc-core-01", "10.255.0.1", "Active"),
           Router("br2-rtr-01", "10.255.2.1", "Staged")]
NODES = [("br1-host-01", "host"), ("br2-host-01", "host"), ("dc-srv-01", "server"), ("dc-ns-01", "server")]


def test_render_writes_every_router_as_a_tls_client_and_every_host_as_an_identity(tmp_path):
    rec = radius.render(lambda: ROUTERS, lambda: NODES, out=tmp_path)
    clients = (tmp_path / "clients.conf").read_text()
    hosts = (tmp_path / "hosts.conf").read_text()
    assert rec["status"] == "green"
    for r in ROUTERS:
        assert f"client {r.name} {{" in clients and f"ipaddr = {r.ip}" in clients and f"shortname = {r.name}" in clients
    assert clients.count("proto = tls") == 3 and clients.count("secret = radsec") == 3
    assert 'case "br1-host-01.netops.internal"' in hosts and 'case "br2-host-01.netops.internal"' in hosts
    assert "dc-srv-01" not in hosts and "dc-ns-01" not in hosts          # servers are not 802.1X hosts
    assert hosts.rstrip().endswith("}") and "reject" in hosts             # anyone else is refused


def test_clients_are_sorted_so_a_rerun_writes_the_same_file(tmp_path):
    radius.render(lambda: ROUTERS, lambda: NODES, out=tmp_path)
    first = (tmp_path / "clients.conf").read_text()
    radius.render(lambda: list(reversed(ROUTERS)), lambda: list(reversed(NODES)), out=tmp_path)
    assert (tmp_path / "clients.conf").read_text() == first


@pytest.mark.parametrize("bad", ['br1"rtr', "BR1-RTR-01", "br1 rtr", "br1-rtr-01}", ""])
def test_a_router_name_that_is_not_a_plain_label_is_refused(tmp_path, bad):
    with pytest.raises(radius.RadiusIntentError):
        radius.render(lambda: [Router(bad, "10.255.1.1", "Active")], lambda: NODES, out=tmp_path)
    assert not (tmp_path / "clients.conf").exists()


def test_a_host_name_that_could_break_the_policy_is_refused(tmp_path):
    with pytest.raises(radius.RadiusIntentError):
        radius.render(lambda: ROUTERS, lambda: [('br1-host-01" { ok }', "host")], out=tmp_path)


def test_a_bad_or_shared_management_address_is_refused(tmp_path):
    with pytest.raises(ValueError):
        radius.render(lambda: [Router("br1-rtr-01", "10.255.1.x", "Active")], lambda: NODES, out=tmp_path)
    with pytest.raises(radius.RadiusIntentError):
        radius.render(lambda: [Router("br1-rtr-01", "10.255.1.1", "Active"), Router("br2-rtr-01", "10.255.1.1", "Active")],
                      lambda: NODES, out=tmp_path)


def test_no_routers_or_no_hosts_is_refused_rather_than_an_empty_file(tmp_path):
    with pytest.raises(radius.RadiusIntentError):
        radius.render(lambda: [], lambda: NODES, out=tmp_path)
    with pytest.raises(radius.RadiusIntentError):
        radius.render(lambda: ROUTERS, lambda: [("dc-srv-01", "server")], out=tmp_path)
