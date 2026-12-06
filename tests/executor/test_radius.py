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


# --- h7: reads of the running servers -----------------------------------------------------

import datetime as _dt
import subprocess as _sp

from cryptography import x509 as _x509
from cryptography.hazmat.primitives import hashes as _hashes, serialization as _ser
from cryptography.hazmat.primitives.asymmetric import rsa as _rsa
from cryptography.x509.oid import NameOID as _OID


def _cert(cn, serial):
    k = _rsa.generate_private_key(public_exponent=65537, key_size=2048)
    n = _x509.Name([_x509.NameAttribute(_OID.COMMON_NAME, cn)])
    now = _dt.datetime.now(_dt.timezone.utc)
    c = (_x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(serial)
         .not_valid_before(now).not_valid_after(now + _dt.timedelta(days=30)).sign(k, _hashes.SHA256()))
    return c.public_bytes(_ser.Encoding.PEM).decode()


class _Exec:
    """docker exec -i <c> sh -c <script> for the probe: records what was written, plays eapol_test."""

    def __init__(self, result="SUCCESS", served=""):
        self.result, self.served, self.files, self.scripts = result, served, {}, []

    def __call__(self, argv, capture_output=True, text=True, input=None, timeout=None):
        assert argv[:3] == ["docker", "exec", "-i"] and argv[4:6] == ["sh", "-c"]
        script = argv[6]
        self.scripts.append(script)
        if script.startswith("umask 077; cat > "):
            self.files[script.split("/")[-1]] = input
            return _sp.CompletedProcess(argv, 0, "", "")
        if script.startswith("eapol_test"):
            return _sp.CompletedProcess(argv, 0, f"{self.result}\n@served\n{self.served}", "")
        return _sp.CompletedProcess(argv, 0, "", "")


def _sign(csr, cn, ttl=None):
    assert ttl == "1h" and cn == "br1-host-01.netops.internal"
    return _cert(cn, 7).rstrip("\n"), "ca"


def test_probe_logs_in_and_reports_the_served_certificate_by_its_name():
    served = _cert("radius-int", 0xABC) + _cert("radius-02.mgmt.netops.internal", 0x2A1C)   # chain, leaf second
    ex = _Exec(served=served)
    out = radius.eap_probe("radius-02", "br1-host-01.netops.internal", run=ex, sign=_sign)
    assert out["ok"] and out["served_serial"] == "2A1C"
    assert 'domain_match="radius-02.mgmt.netops.internal"' in ex.files["probe.conf"]
    assert ex.files["probe.crt"].endswith("-----END CERTIFICATE-----\n")
    assert ex.scripts[-1] == "rm -rf /tmp/renew-probe"                                       # always cleaned up
    assert "BEGIN PRIVATE KEY" in ex.files["probe.key"]      # throwaway key, written only into the container


def test_probe_failure_and_vault_failure_are_not_ok():
    out = radius.eap_probe("radius-01", "br1-host-01.netops.internal", run=_Exec(result="FAILURE"), sign=_sign)
    assert not out["ok"] and "FAILURE" in out["detail"]

    def no_vault(*a, **kw):
        raise ConnectionError("sealed")
    out = radius.eap_probe("radius-01", "br1-host-01.netops.internal", run=_Exec(), sign=no_vault)
    assert not out["ok"] and "sealed" in out["detail"]


def test_logins_since_finds_the_servers_that_logged_the_identity():
    seen = []

    def run(argv, capture_output=True, text=True):
        seen.append(argv)
        log = ("(5) Login OK: [br1-host-01.netops.internal] (from client br1-rtr-01 port 0)\n"
               if argv[-1] == "netops-services-radius-02-1" else "(3) Login OK: [br2-host-01.netops.internal]\n")
        return _sp.CompletedProcess(argv, 0, log, "")
    since = _dt.datetime(2026, 12, 6, 23, 0, 0, tzinfo=_dt.timezone.utc)
    assert radius.logins_since("br1-host-01.netops.internal", since, run=run) == ["radius-02"]
    assert seen[0][:4] == ["docker", "logs", "--since", "2026-12-06T23:00:00Z"]
