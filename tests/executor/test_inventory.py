"""Routers come from Nautobot device records; no credentials in the inventory."""

import pytest

from executor.inventory import Router, nornir_for, routers_from_devices


CONTEXT = {  # the parts of lab-services the executor reads
    "management": {"tls": {"certificate": "mgmt.crt", "key": "mgmt.key", "chain": "lab-int.crt"}},
    "logging": {"transport": {"trust_certificate": "lab-root.crt"}},
    "dns": {"domain": "mgmt.netops.internal"},
}
TLS = {"certificate": "mgmt.crt", "key": "mgmt.key", "chain": "lab-int.crt",
       "trust": "lab-root.crt", "domain": "mgmt.netops.internal"}


def device(name, driver="arista_eos", ip="10.255.1.1/32", status="Staged", context=CONTEXT):
    return {"name": name, "platform": {"network_driver": driver} if driver else None,
            "primary_ip4": {"address": ip} if ip else None, "status": {"name": status},
            "config_context": context}


def test_only_arista_eos_devices_are_routers():
    found = routers_from_devices([
        device("br1-rtr-01"), device("br1-host-01", driver="linux"), device("dc-srv-01", driver=None),
        device("dc-core-01", ip="10.255.0.1/32", status="Active"),
    ])
    assert found == [Router("br1-rtr-01", "10.255.1.1", "Staged"), Router("dc-core-01", "10.255.0.1", "Active")]
    assert found[0].tls == TLS


def test_router_without_management_ip_is_an_error():
    with pytest.raises(ValueError, match="br1-rtr-01"):
        routers_from_devices([device("br1-rtr-01", ip=None)])


def test_router_whose_context_lacks_the_certificate_settings_is_an_error():
    with pytest.raises(ValueError, match="br1-rtr-01.*certificate setting"):
        routers_from_devices([device("br1-rtr-01", context={"management": {}})])


def test_nornir_hosts_carry_status_tls_and_no_credentials():
    nr = nornir_for([Router("br1-rtr-01", "10.255.1.1", "Staged", TLS)])
    host = nr.inventory.hosts["br1-rtr-01"]
    assert host.hostname == "10.255.1.1"
    assert host.data == {"status": "Staged", "tls": TLS}
    assert host.username is None and host.password is None
