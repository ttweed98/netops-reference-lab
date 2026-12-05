"""Certificate install (design doc §4.13) against a simulated router and a throwaway CA.

The simulated router answers in the JSON shapes EOS 4.34 returned on br1
(2026-12-04): certificates[name] with serialNumber, subject, issuer,
notBefore/notAfter (Unix time), publicKey.modulus and the SAN as one string;
publicKeys[name] with the modulus. Keys and CSRs are made with real crypto, so
the task's checks run against real certificates.
"""

import datetime as dt
import ipaddress
import re

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from executor import certificate as certmod
from executor import eapi
from executor.accounts import EXECUTOR, LOCAL, Account
from executor.inventory import Router, nornir_for

TLS = {"certificate": "mgmt.crt", "key": "mgmt.key", "chain": "lab-int.crt",
       "trust": "lab-root.crt", "domain": "mgmt.netops.internal"}
ACCOUNTS = {LOCAL: Account("breakglass", "x"), EXECUTOR: Account("svc-executor", "y")}
NOW = dt.datetime(2026, 12, 4, 16, 0, tzinfo=dt.timezone.utc)
CN, IP = "br1-rtr-01.mgmt.netops.internal", "10.255.1.1"


def pem(obj):
    return obj.public_bytes(serialization.Encoding.PEM).decode()


def name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def make_ca(cn, key, issuer_cert=None, issuer_key=None):
    b = (x509.CertificateBuilder().subject_name(name(cn))
         .issuer_name(issuer_cert.subject if issuer_cert else name(cn))
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(NOW - dt.timedelta(days=1)).not_valid_after(NOW + dt.timedelta(days=3650))
         .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True))
    return b.sign(issuer_key or key, hashes.SHA256())


class CA:
    """Lab root -> intermediate, like Vault pki_int under the offline root."""

    def __init__(self, inter_cn=certmod.ISSUER_CN):
        self.root_key = ec.generate_private_key(ec.SECP256R1())
        self.root = make_ca("NetOps Reference Lab CA", self.root_key)
        self.int_key = ec.generate_private_key(ec.SECP256R1())
        self.inter = make_ca(inter_cn, self.int_key, self.root, self.root_key)
        self.signed = 0

    def sign(self, csr_pem, cn, ip, days=30, key_override=None):
        self.signed += 1
        csr = x509.load_pem_x509_csr(csr_pem.encode())
        leaf = (x509.CertificateBuilder().subject_name(name(cn)).issuer_name(self.inter.subject)
                .public_key(key_override or csr.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(NOW - dt.timedelta(minutes=5)).not_valid_after(NOW + dt.timedelta(days=days))
                .add_extension(x509.SubjectAlternativeName(
                    [x509.DNSName(cn), x509.IPAddress(ipaddress.ip_address(ip))]), critical=False)
                .sign(self.int_key, hashes.SHA256()))
        return pem(leaf), pem(self.inter)


def eos_cert(cert: x509.Certificate) -> dict:
    """A certificate as EOS shows it in JSON."""
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        value = ", ".join([f"DNS:{d}" for d in san.get_values_for_type(x509.DNSName)]
                          + [f"IP Address:{i}" for i in san.get_values_for_type(x509.IPAddress)])
    except x509.ExtensionNotFound:
        value = ""
    pub = cert.public_key()
    return {"serialNumber": cert.serial_number,
            "subject": {"commonName": cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value},
            "issuer": {"commonName": cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value},
            "notBefore": int(cert.not_valid_before_utc.timestamp()),
            "notAfter": int(cert.not_valid_after_utc.timestamp()),
            "publicKey": {"modulus": pub.public_numbers().n} if isinstance(pub, rsa.RSAPublicKey) else {},
            "extension": {"subjectAltName": {"value": value}}}


class FakeRouter:
    """Answers the eAPI commands the task sends, keeping the certificate and key stores."""

    def __init__(self, csr_cn=None):
        self.certs = {"node.crt": None}   # containerlab's own file is always there
        self.keys = {"node.key": None}
        self.commands = []
        self.csr_cn = csr_cn               # make the router put a wrong name in its CSR
        self.overwrite = False             # renewal: EOS overwrites with "copy terminal:" (proven)
        self.down_after_copy = False       # eAPI stops answering after mgmt.crt is replaced

    def run(self, ip, account, commands, status, fmt="json"):
        if self.down_after_copy and any(c.startswith("copy terminal: certificate:mgmt.crt") for c in self.commands):
            raise eapi.EapiUnreachable("ConnectionRefused")
        out = []
        for c in commands:
            cmd = c["cmd"] if isinstance(c, dict) else c
            self.commands.append(cmd)
            if cmd.startswith("dir "):
                store = self.certs if "certificate" in cmd else self.keys
                out.append({"output": "Directory of x:/\n\n" + "".join(
                    f"       -rw-        1234           Dec  4 09:18  {n}\n" for n in store)})
            elif cmd.startswith("show management security ssl certificate "):
                n = cmd.split()[-1]
                out.append({"certificates": {n: eos_cert(x509.load_pem_x509_certificate(self.certs[n].encode()))}})
            elif cmd.startswith("show management security ssl key "):
                n = cmd.split()[-1]
                out.append({"publicKeys": {n: {"modulus": self.keys[n].public_key().public_numbers().n}}})
            elif cmd.startswith("security pki key generate rsa 2048 "):
                self.keys[cmd.split()[-1]] = rsa.generate_private_key(65537, 2048)
                out.append({"output": ""})
            elif cmd.startswith("security pki certificate generate signing-request"):
                m = re.search(r"key (\S+) parameters common-name (\S+) subject-alternative-name ip (\S+) dns (\S+)", cmd)
                k, cn, ip_, dns = m.groups()
                csr = (x509.CertificateSigningRequestBuilder().subject_name(name(self.csr_cn or cn))
                       .add_extension(x509.SubjectAlternativeName(
                           [x509.DNSName(dns), x509.IPAddress(ipaddress.ip_address(ip_))]), critical=False)
                       .sign(self.keys[k], hashes.SHA256()))
                out.append({"output": pem(csr)})
            elif cmd.startswith("copy terminal: certificate:"):
                n = cmd.split(":")[-1]
                assert self.overwrite or n not in self.certs, f"overwrote {n}"
                self.certs[n] = c["input"]
                out.append({"output": "Copy completed successfully."})
            elif cmd == "show version":
                out.append({"version": "4.34.0F"})
            else:
                raise AssertionError(f"unexpected command {cmd}")
        return out

    def changes(self):
        return [c for c in self.commands if not c.startswith(("dir ", "show "))]


def run(monkeypatch, router, ca, check_only=False, sign=None, status="Staged"):
    monkeypatch.setattr(eapi, "run", router.run)
    nr = nornir_for([Router("br1-rtr-01", IP, status, TLS)])
    res = nr.run(task=certmod.install_certificate, accounts=ACCOUNTS, sign=sign or ca.sign,
                 trust_pem=pem(ca.root), check_only=check_only, now=NOW.timestamp())["br1-rtr-01"]
    assert res.exception is None, res.exception
    return res[0].result


def states(ev):
    return {c["check"]: c["status"] for c in ev["checks"]}


def test_fresh_router_gets_key_certificate_chain_and_root(monkeypatch):
    router, ca = FakeRouter(), CA()
    ev = run(monkeypatch, router, ca)
    assert ev["status"] == "green", ev["checks"]
    assert states(ev) == {"installed": "green", "csr": "green", "signed": "green", "verified": "green"}
    assert set(router.certs) == {"node.crt", "mgmt.crt", "lab-int.crt", "lab-root.crt"}
    assert "mgmt.key" in router.keys
    assert ev["certificate"]["serial"] and len(ev["certificate"]["sha256"].split(":")) == 32
    assert ev["account"] == "breakglass"   # Staged router, before any commit (§4.8)


def test_second_run_changes_nothing(monkeypatch):
    router, ca = FakeRouter(), CA()
    run(monkeypatch, router, ca)
    before, signed = len(router.changes()), ca.signed
    ev = run(monkeypatch, router, ca)
    assert ev["status"] == "green" and "valid" in ev["checks"][0]["detail"]
    assert len(router.changes()) == before and ca.signed == signed


def test_check_only_changes_nothing_and_reports_what_is_missing(monkeypatch):
    router, ca = FakeRouter(), CA()
    ev = run(monkeypatch, router, ca, check_only=True)
    assert ev["status"] == "red" and "install needed" in ev["checks"][0]["detail"]
    assert router.changes() == [] and ca.signed == 0


def test_existing_key_is_kept(monkeypatch):
    router, ca = FakeRouter(), CA()
    router.keys["mgmt.key"] = rsa.generate_private_key(65537, 2048)
    kept = router.keys["mgmt.key"]
    ev = run(monkeypatch, router, ca)
    assert ev["status"] == "green" and router.keys["mgmt.key"] is kept
    assert not any("key generate" in c for c in router.commands)


def test_wrong_name_in_csr_stops_before_signing(monkeypatch):
    router, ca = FakeRouter(csr_cn="evil.mgmt.netops.internal"), CA()
    ev = run(monkeypatch, router, ca)
    assert states(ev)["csr"] == "red" and ca.signed == 0
    assert "mgmt.crt" not in router.certs


def test_certificate_from_another_ca_is_not_installed(monkeypatch):
    router, ca, other = FakeRouter(), CA(), CA()
    ev = run(monkeypatch, router, ca, sign=other.sign)  # trust is ca.root, signer is a different CA
    assert states(ev)["signed"] == "red"
    assert set(router.certs) == {"node.crt"}


def test_certificate_for_another_key_is_not_installed(monkeypatch):
    router, ca = FakeRouter(), CA()
    stranger = rsa.generate_private_key(65537, 2048).public_key()
    ev = run(monkeypatch, router, ca, sign=lambda c, n, i: ca.sign(c, n, i, key_override=stranger))
    assert states(ev)["signed"] == "red" and "different key" in ev["checks"][-1]["detail"]
    assert set(router.certs) == {"node.crt"}


def test_expiring_certificate_is_a_renewal_and_changes_nothing(monkeypatch):
    router, ca = FakeRouter(), CA()
    run(monkeypatch, router, ca)
    router.certs.pop("mgmt.crt")
    csr = (x509.CertificateSigningRequestBuilder().subject_name(name(CN))
           .sign(router.keys["mgmt.key"], hashes.SHA256()))
    router.certs["mgmt.crt"] = ca.sign(pem(csr), CN, IP, days=5)[0]   # 5 days left
    before, signed = len(router.changes()), ca.signed
    ev = run(monkeypatch, router, ca)
    assert ev["status"] == "red" and "renewal" in ev["checks"][-1]["detail"]
    assert len(router.changes()) == before and ca.signed == signed


def test_valid_certificate_with_missing_chain_is_a_partial_install(monkeypatch):
    router, ca = FakeRouter(), CA()
    run(monkeypatch, router, ca)
    router.certs.pop("lab-int.crt")
    ev = run(monkeypatch, router, ca)
    assert ev["status"] == "red" and "partial install" in ev["checks"][-1]["detail"]


def test_foreign_file_in_the_trust_name_is_not_overwritten(monkeypatch):
    router, ca, other = FakeRouter(), CA(), CA()
    router.certs["lab-root.crt"] = pem(other.root)
    ev = run(monkeypatch, router, ca)
    assert ev["status"] == "red" and ca.signed == 0 and "mgmt.key" not in router.keys


def test_unreachable_router_is_grey(monkeypatch):
    def down(*a, **k):
        raise eapi.EapiUnreachable("ConnectTimeout")
    monkeypatch.setattr(eapi, "run", down)
    nr = nornir_for([Router("br1-rtr-01", IP, "Staged", TLS)])
    ca = CA()
    ev = nr.run(task=certmod.install_certificate, accounts=ACCOUNTS, sign=ca.sign,
                trust_pem=pem(ca.root), now=NOW.timestamp())["br1-rtr-01"][0].result
    assert ev["status"] == "grey"


@pytest.mark.parametrize("value, dns, ips", [
    ("DNS:br1-rtr-01, DNS:a.b, IP Address:10.255.1.1", {"br1-rtr-01", "a.b"}, {"10.255.1.1"}),
    ("", set(), set()),
])
def test_parse_san_reads_eos_text(value, dns, ips):
    assert certmod.parse_san(value) == (dns, ips)


def test_containerlab_node_certificate_fails_the_check():
    # The JSON br1 returned for containerlab's own node.crt (2026-12-04), abridged
    node = {"serialNumber": 1658, "subject": {"commonName": "br1-rtr-01.netops-ref.io"},
            "issuer": {"commonName": "netops-ref lab CA"}, "notBefore": 1796375923, "notAfter": 1827911923,
            "publicKey": {"modulus": 7},
            "extension": {"subjectAltName": {"value": "DNS:br1-rtr-01, DNS:br1-rtr-01.netops-ref.io, IP Address:10.255.1.1"}}}
    problems = certmod.assess(node, {"modulus": 7}, CN, IP, NOW.timestamp())
    assert any("common name" in p for p in problems) and any("issuer" in p for p in problems)


# ---------- renewal (design doc §4.13; behaviour proven on dc-core-02, cert_renew_check.py) ----------

class Served:
    """What eAPI presents in the TLS handshake. Normally the installed mgmt.crt; stuck=True
    keeps presenting the certificate seen first (EOS not picking up the new file)."""

    def __init__(self, router, stuck=False):
        self.router, self.stuck, self.first = router, stuck, None

    def __call__(self, ip):
        pem_ = self.router.certs.get("mgmt.crt")
        if self.stuck:
            self.first = self.first or pem_
            pem_ = self.first
        return x509.load_pem_x509_certificate(pem_.encode()) if pem_ else None


def installed(monkeypatch, ca):
    """A router after its first push: key, certificate (30 days from NOW), chain and root."""
    router = FakeRouter()
    run(monkeypatch, router, ca)
    router.overwrite = True
    router.commands.clear()   # from here on, only what the renewal sends
    return router


def renew(monkeypatch, router, ca, days_later=21, early=False, plan=False, status="Active", sign=None,
          served=None, cli=None):
    monkeypatch.setattr(eapi, "run", router.run)
    monkeypatch.setattr(certmod, "served_certificate", served or Served(router))
    monkeypatch.setattr(certmod, "install_by_cli", cli or (lambda *a: pytest.fail("Cli back-out not expected")))
    monkeypatch.setattr(certmod, "RENEW_WAIT_S", 0.3)
    monkeypatch.setattr(certmod, "POLL_S", 0.05)
    nr = nornir_for([Router("br1-rtr-01", IP, status, TLS)])
    # Vault signs from the real "now": the test's clock is days_later past the CA's NOW
    sign = sign or (lambda c, n, i: ca.sign(c, n, i, days=days_later + 30))
    res = nr.run(task=certmod.renew_certificate, accounts=ACCOUNTS, sign=sign, trust_pem=pem(ca.root),
                 early=early, plan=plan, now=(NOW + dt.timedelta(days=days_later)).timestamp())["br1-rtr-01"]
    assert res.exception is None, res.exception
    return res[0].result


def serial(router, f="mgmt.crt"):
    return x509.load_pem_x509_certificate(router.certs[f].encode()).serial_number


def test_renewal_not_due_changes_nothing(monkeypatch):
    ca = CA()
    router = installed(monkeypatch, ca)
    before, signed = len(router.changes()), ca.signed
    ev = renew(monkeypatch, router, ca, days_later=5)          # 25 days left
    assert ev["status"] == "green" and ev["due"] is False and "not due" in ev["checks"][0]["detail"]
    assert len(router.changes()) == before and ca.signed == signed


def test_due_renewal_replaces_only_the_certificate_and_keeps_the_key(monkeypatch):
    ca = CA()
    router = installed(monkeypatch, ca)
    key, chain, root, old = router.keys["mgmt.key"], router.certs["lab-int.crt"], router.certs["lab-root.crt"], serial(router)
    ev = renew(monkeypatch, router, ca)                        # 9 days left
    assert ev["status"] == "green", ev["checks"]
    assert ev["due"] and ev["account"] == "svc-executor"
    assert serial(router) != old and ev["certificate"]["serial"] == format(serial(router), "x")
    assert ev["previous"]["serial"] == format(old, "x")
    assert router.keys["mgmt.key"] is key and router.certs["lab-int.crt"] == chain and router.certs["lab-root.crt"] == root
    assert not any("key generate" in c for c in router.commands)
    assert [c for c in router.changes() if c.startswith("copy")][-1] == "copy terminal: certificate:mgmt.crt"


def test_early_renewal_on_request(monkeypatch):
    ca = CA()
    router = installed(monkeypatch, ca)
    old = serial(router)
    ev = renew(monkeypatch, router, ca, days_later=1, early=True)
    assert ev["status"] == "green" and serial(router) != old and "early" in ev["checks"][0]["detail"]


def test_plan_says_due_and_changes_nothing(monkeypatch):
    ca = CA()
    router = installed(monkeypatch, ca)
    before, signed = len(router.changes()), ca.signed
    ev = renew(monkeypatch, router, ca, plan=True)
    assert ev["status"] == "green" and ev["due"] is True and ev["current"]["days_left"] == 9.0
    assert len(router.changes()) == before and ca.signed == signed


def test_staged_router_is_not_renewed(monkeypatch):
    ca = CA()
    router = installed(monkeypatch, ca)
    ev = renew(monkeypatch, router, ca, status="Staged")
    assert ev["status"] == "red" and "Active" in ev["checks"][0]["detail"] and ca.signed == 1


def test_certificate_wrong_in_another_way_is_not_renewed(monkeypatch):
    ca = CA()
    router = installed(monkeypatch, ca)
    router.certs["mgmt.crt"] = ca.sign(make_csr(router, CN), CN, "10.255.9.9")[0]   # wrong IP SAN
    signed = ca.signed
    ev = renew(monkeypatch, router, ca)
    assert ev["status"] == "red" and "not renewable" in ev["checks"][-1]["detail"] and ca.signed == signed


def test_missing_trust_file_is_not_renewed(monkeypatch):
    ca = CA()
    router = installed(monkeypatch, ca)
    router.certs.pop("lab-root.crt")
    ev = renew(monkeypatch, router, ca)
    assert ev["status"] == "red" and "lab-root.crt missing" in ev["checks"][-1]["detail"]


def test_certificate_from_another_ca_is_not_installed_on_renewal(monkeypatch):
    ca, other = CA(), CA()
    router = installed(monkeypatch, ca)
    old = serial(router)
    ev = renew(monkeypatch, router, ca, sign=other.sign)
    assert ev["status"] == "red" and {c["check"]: c["status"] for c in ev["checks"]}["signed"] == "red"
    assert serial(router) == old


def test_new_certificate_not_served_puts_the_previous_one_back_over_eapi(monkeypatch):
    ca = CA()
    router = installed(monkeypatch, ca)
    old = router.certs["mgmt.crt"]
    ev = renew(monkeypatch, router, ca, served=Served(router, stuck=True))
    assert ev["status"] == "red" and ev["restored"] is True
    assert router.certs["mgmt.crt"].strip() == old.strip()
    assert states(ev)["verified"] == "red" and "eAPI" in [c for c in ev["checks"] if c["check"] == "restored"][0]["detail"]


def test_eapi_gone_after_the_replace_backs_out_through_cli(monkeypatch):
    ca = CA()
    router = installed(monkeypatch, ca)
    old = router.certs["mgmt.crt"]
    router.down_after_copy = True
    calls = []

    def cli(device, crt, pem_):
        calls.append((device, crt))
        router.down_after_copy = False
        router.certs[crt] = pem_
        return "Copy completed successfully."
    ev = renew(monkeypatch, router, ca, cli=cli)
    assert calls == [("br1-rtr-01", "mgmt.crt")]
    assert ev["restored"] is True and router.certs["mgmt.crt"].strip() == old.strip()


def test_failed_back_out_is_reported_red_never_green(monkeypatch):
    ca = CA()
    router = installed(monkeypatch, ca)
    router.down_after_copy = True
    ev = renew(monkeypatch, router, ca, cli=lambda *a: "docker cp failed: no such container")
    assert ev["status"] == "red" and ev["restored"] is False
    assert "NOT proven back" in [c for c in ev["checks"] if c["check"] == "restored"][0]["detail"]


def test_push_names_the_renew_command_for_a_due_certificate(monkeypatch):
    ca = CA()
    router = installed(monkeypatch, ca)
    router.overwrite = False
    monkeypatch.setattr(eapi, "run", router.run)
    nr = nornir_for([Router("br1-rtr-01", IP, "Active", TLS)])
    ev = nr.run(task=certmod.install_certificate, accounts=ACCOUNTS, sign=ca.sign, trust_pem=pem(ca.root),
                now=(NOW + dt.timedelta(days=21)).timestamp())["br1-rtr-01"][0].result
    assert ev["status"] == "red" and "orchestrator renew br1-rtr-01" in ev["checks"][-1]["detail"]


def make_csr(router, cn):
    return pem(x509.CertificateSigningRequestBuilder().subject_name(name(cn))
               .sign(router.keys["mgmt.key"], hashes.SHA256()))
