"""Routers come from Nautobot device records; no credentials in the inventory."""

import pytest

from executor.inventory import Router, nornir_for, routers_from_devices


def device(name, driver="arista_eos", ip="10.255.1.1/32", status="Staged"):
    return {"name": name, "platform": {"network_driver": driver} if driver else None,
            "primary_ip4": {"address": ip} if ip else None, "status": {"name": status}}


def test_only_arista_eos_devices_are_routers():
    found = routers_from_devices([
        device("br1-rtr-01"), device("br1-host-01", driver="linux"), device("dc-srv-01", driver=None),
        device("dc-core-01", ip="10.255.0.1/32", status="Active"),
    ])
    assert found == [Router("br1-rtr-01", "10.255.1.1", "Staged"), Router("dc-core-01", "10.255.0.1", "Active")]


def test_router_without_management_ip_is_an_error():
    with pytest.raises(ValueError, match="br1-rtr-01"):
        routers_from_devices([device("br1-rtr-01", ip=None)])


def test_nornir_hosts_carry_status_and_no_credentials():
    nr = nornir_for([Router("br1-rtr-01", "10.255.1.1", "Staged")])
    host = nr.inventory.hosts["br1-rtr-01"]
    assert host.hostname == "10.255.1.1"
    assert host.data == {"status": "Staged"}
    assert host.username is None and host.password is None
