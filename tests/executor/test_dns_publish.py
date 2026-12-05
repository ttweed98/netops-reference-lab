"""executor/dns.py publishing, with the name servers simulated by real dnspython objects.

What must hold: intent becomes exact (owner, type, value) records; the live zone is
read with the SOA kept apart and unmanaged types reported, not touched; the diff adds
and deletes only managed records; every update is signed with the executor's key; a
server that does not answer is unknown (None), never an empty answer.
"""

import base64

import dns.message
import dns.rcode
import dns.tsig
import dns.zone
import pytest

from executor import dns as d

ZONE = d.Zone(name="mgmt.netops.internal", ttl=3600, mname="ns-mgmt-pri.mgmt.netops.internal",
              rname="hostmaster@mgmt.netops.internal", refresh=3600, retry=600, expire=1209600, minimum=3600,
              ns=["ns-mgmt-01.mgmt.netops.internal", "ns-mgmt-02.mgmt.netops.internal"],
              a={"ns-mgmt-01": "10.255.100.61", "ns-mgmt-02": "10.255.100.62", "dc-core-01": "10.255.0.1"})
REV = d.Zone(name="255.10.in-addr.arpa", ttl=3600, mname=ZONE.mname, rname=ZONE.rname, refresh=3600, retry=600,
             expire=1209600, minimum=3600, ns=ZONE.ns, ptr={"1.0": "dc-core-01.mgmt.netops.internal"})
KEY = dns.tsig.Key("mgmt-executor", base64.b64encode(b"k" * 32).decode(), algorithm=dns.tsig.HMAC_SHA256)
LIVE_TEXT = """$ORIGIN mgmt.netops.internal.
@ 3600 IN SOA ns-mgmt-pri.mgmt.netops.internal. hostmaster.mgmt.netops.internal. 7 3600 600 1209600 3600
@ 3600 IN NS ns-mgmt-01.mgmt.netops.internal.
@ 3600 IN NS ns-mgmt-02.mgmt.netops.internal.
ns-mgmt-01 3600 IN A 10.255.100.61
ns-mgmt-02 3600 IN A 10.255.100.62
old-host 3600 IN A 10.255.0.99
@ 3600 IN TXT "hand-made"
"""


def live_zone():
    return dns.zone.from_text(LIVE_TEXT, origin="mgmt.netops.internal.", relativize=False)


def test_intent_is_exact_records():
    assert d.intended(ZONE) == {
        ("mgmt.netops.internal", "NS", "ns-mgmt-01.mgmt.netops.internal."),
        ("mgmt.netops.internal", "NS", "ns-mgmt-02.mgmt.netops.internal."),
        ("ns-mgmt-01.mgmt.netops.internal", "A", "10.255.100.61"),
        ("ns-mgmt-02.mgmt.netops.internal", "A", "10.255.100.62"),
        ("dc-core-01.mgmt.netops.internal", "A", "10.255.0.1")}
    assert d.intended(REV) >= {("1.0.255.10.in-addr.arpa", "PTR", "dc-core-01.mgmt.netops.internal.")}


def test_live_read_keeps_soa_apart_and_reports_unmanaged_types():
    live = d.read_live("mgmt.netops.internal", "10.255.100.60", KEY, xfr=live_zone)
    assert live["serial"] == 7
    assert ("old-host.mgmt.netops.internal", "A", "10.255.0.99") in live["records"]
    assert not any(r[1] == "SOA" for r in live["records"])
    assert live["other"] == ['mgmt.netops.internal TXT "hand-made"']


def test_diff_adds_what_is_missing_and_deletes_only_managed_extras():
    live = d.read_live("mgmt.netops.internal", "10.255.100.60", KEY, xfr=live_zone)
    p = d.diff(d.intended(ZONE), live["records"])
    assert p["add"] == [("dc-core-01.mgmt.netops.internal", "A", "10.255.0.1")]
    assert p["delete"] == [("old-host.mgmt.netops.internal", "A", "10.255.0.99")]   # the TXT is not touched
    assert d.diff(d.intended(ZONE), d.intended(ZONE)) == {"add": [], "delete": []}


def test_update_is_signed_with_the_executor_key_and_reports_the_response_code():
    seen = []

    def send(msg):
        wire = msg.to_wire()
        seen.append(dns.message.from_wire(wire, keyring=KEY))   # raises if the signature is wrong
        return dns.message.make_response(seen[-1])

    ok, rcode = d.send_update("mgmt.netops.internal", "10.255.100.60", KEY, 3600,
                              [("dc-core-01.mgmt.netops.internal", "A", "10.255.0.1")],
                              [("old-host.mgmt.netops.internal", "A", "10.255.0.99")], send=send)
    assert ok and rcode == "NOERROR"
    m = seen[0]
    assert m.had_tsig and m.keyname.to_text() == "mgmt-executor."
    assert [r.to_text() for r in m.update] == [
        "old-host.mgmt.netops.internal. 0 NONE A 10.255.0.99",
        "dc-core-01.mgmt.netops.internal. 3600 IN A 10.255.0.1"]

    def refuse(msg):
        r = dns.message.make_response(dns.message.from_wire(msg.to_wire(), keyring=KEY))
        r.set_rcode(dns.rcode.REFUSED)
        return r
    assert d.send_update("mgmt.netops.internal", "10.255.100.60", KEY, 3600, [], [], send=refuse) == (False, "REFUSED")


def test_answers_are_exact_and_silence_is_unknown():
    def ask(q):
        r = dns.message.make_response(q)
        r.answer.append(dns.rrset.from_text("dc-core-01.mgmt.netops.internal.", 3600, "IN", "A", "10.255.0.1"))
        return r
    assert d.answers("10.255.100.61", "dc-core-01.mgmt.netops.internal", "A", ask) == {"10.255.0.1"}

    def nx(q):
        r = dns.message.make_response(q)
        r.set_rcode(dns.rcode.NXDOMAIN)
        return r
    assert d.answers("10.255.100.61", "gone.mgmt.netops.internal", "A", nx) == set()

    def timeout(q):
        raise dns.exception.Timeout
    assert d.answers("10.255.100.61", "dc-core-01.mgmt.netops.internal", "A", timeout) is None

    def refused(q):
        r = dns.message.make_response(q)
        r.set_rcode(dns.rcode.REFUSED)
        return r
    assert d.answers("10.255.100.61", "dc-core-01.mgmt.netops.internal", "A", refused) is None


def test_serial_from_the_soa_answer():
    def ask(q):
        r = dns.message.make_response(q)
        r.answer.append(dns.rrset.from_text("mgmt.netops.internal.", 3600, "IN", "SOA",
                                            "ns-mgmt-pri.mgmt.netops.internal. hostmaster.mgmt.netops.internal. "
                                            "9 3600 600 1209600 3600"))
        return r
    assert d.serial_at("10.255.100.61", "mgmt.netops.internal", ask) == 9


def test_key_with_another_algorithm_is_refused():
    with pytest.raises(d.DNSIntentError, match="hmac-sha256"):
        d.tsig_key("mgmt", read=lambda path: {"name": "mgmt-executor", "algorithm": "hmac-md5", "secret": "eA=="})
    k = d.tsig_key("mgmt", read=lambda path: {"name": "mgmt-executor", "algorithm": "hmac-sha256",
                                               "secret": base64.b64encode(b"x" * 32).decode()})
    assert k.name.to_text() == "mgmt-executor." and k.algorithm.to_text() == "hmac-sha256."
