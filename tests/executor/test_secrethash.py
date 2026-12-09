"""Per-secret hashes and key-line verdicts (docs/07 M11, I1-I5, I7).

The intended config is br1's real golden file (secret references); the postprocessed
config is the same text with made-up values put in, as Golden Config's render_secrets does.
The diffs are shaped like the redacted diffs the executor keeps.
"""

import json
import re
from pathlib import Path

import pytest

from executor import secrethash as sh

ROOT = Path(__file__).resolve().parents[2]
INTENDED = (ROOT / "tests" / "expected" / "br1-rtr-01.cfg").read_text()
VALUES = {"lab-tacacs/key": "t" * 30, "lab-ntp/key": "n" * 20,
          "lab-bgp-as65001/password": "b" * 32,
          "lab-local-account/secret": "$6$s$" + "h" * 20}

REENCODED = ("-tacacs-server key 7 <redacted>\n+tacacs-server key 7 <redacted>\n"
             "-ntp authentication-key 2 sha1 7 <redacted>\n+ntp authentication-key 2 sha1 7 <redacted>\n")


def postprocess(text: str, values: dict) -> str:
    return sh.REF.sub(lambda m: values[f"{m['group']}/{m['field']}"], text)


def hashes(values=VALUES):
    return {k: sh.digest(v) for k, v in values.items()}


def test_values_come_from_lining_up_the_reference_lines():
    assert sh.values(INTENDED, postprocess(INTENDED, VALUES)) == VALUES


def test_hashes_never_hold_a_value():
    out = sh.hashes(INTENDED, postprocess(INTENDED, VALUES))
    assert sorted(out) == sorted(VALUES)
    assert all(re.fullmatch(r"[0-9a-f]{64}", h) for h in out.values())
    assert not set(VALUES.values()) & set(json.dumps(out).split('"'))


@pytest.mark.parametrize("post, why", [
    (lambda t: t + "extra line\n", "lines"),
    (lambda t: t.replace("hostname br1-rtr-01", "hostname other"), "no secret reference"),
    (lambda t: t.replace("tacacs-server key 0 " + "t" * 30, "tacacs-server key 7 X"), "does not fit"),
    (lambda t: t.replace("password 0 " + "b" * 32, "password 0 " + "d" * 32, 1), "two different values"),
])
def test_configs_that_dont_line_up_give_no_hashes(post, why):
    with pytest.raises(sh.SecretMatchError, match=why):
        sh.values(INTENDED, post(postprocess(INTENDED, VALUES)))


def test_an_unresolved_reference_is_refused():
    with pytest.raises(sh.SecretMatchError):
        sh.values(INTENDED, INTENDED)


def test_every_secret_line_of_the_intended_config_is_known_by_section_and_masked_text():
    known = sh.secret_lines(INTENDED)
    assert known[("", "tacacs-server key <secret>")] == "lab-tacacs/key"
    assert known[("", "ntp authentication-key 2 sha1 <secret>")] == "lab-ntp/key"
    assert known[("router bgp 65001", "neighbor 10.1.1.0 password <secret>")] == "lab-bgp-as65001/password"
    assert ("", "username breakglass privilege 15 role network-admin secret sha512 <secret>") in known


def test_re_encoded_keys_with_the_same_secret():
    entries = sh.classify(REENCODED, INTENDED, hashes(), hashes(), "R1")
    assert [(e["secret"], e["marks"], e["verdict"], e["since"]) for e in entries] == [
        ("lab-tacacs/key", "-+", sh.SAME, "R1"), ("lab-ntp/key", "-+", sh.SAME, "R1")]
    assert sh.only_reencoded(REENCODED, INTENDED, entries)


def test_a_rotated_key_is_a_changed_secret_and_must_be_pushed():
    now = hashes({**VALUES, "lab-ntp/key": "m" * 20})
    entries = sh.classify(REENCODED, INTENDED, now, hashes(), "R1")
    assert {e["secret"]: e["verdict"] for e in entries} == {"lab-tacacs/key": sh.SAME, "lab-ntp/key": sh.CHANGED}
    assert not sh.only_reencoded(REENCODED, INTENDED, entries)


@pytest.mark.parametrize("before", [None, {}, {"lab-ntp/key": "x"}])
def test_no_earlier_hash(before):
    entries = sh.classify(REENCODED, INTENDED, hashes(), before)
    assert sh.NO_EARLIER in {e["verdict"] for e in entries}
    assert "since" not in entries[0] or entries[0]["verdict"] != sh.NO_EARLIER
    assert not sh.only_reencoded(REENCODED, INTENDED, entries)


def test_any_other_changed_line_means_it_is_not_only_keys():
    diff = REENCODED + " interface Management0\n+   no lldp transmit\n+   no lldp receive\n"
    entries = sh.classify(diff, INTENDED, hashes(), hashes(), "R1")
    assert all(e["verdict"] == sh.SAME for e in entries) and len(entries) == 2
    assert not sh.only_reencoded(diff, INTENDED, entries)


def test_bgp_key_lines_are_read_under_their_section_in_both_diff_forms():
    for ctx in (" ", ""):
        diff = (f"{ctx}router bgp 65001\n{ctx}   neighbor 10.1.1.0 remote-as 65000\n"
                "-   neighbor 10.1.1.0 password 7 <redacted>\n+   neighbor 10.1.1.0 password 7 <redacted>\n")
        now = hashes({**VALUES, "lab-bgp-as65001/password": "c" * 32})
        [e] = sh.classify(diff, INTENDED, now, hashes(), "R1")
        assert (e["section"], e["secret"], e["verdict"]) == ("router bgp 65001", "lab-bgp-as65001/password", sh.CHANGED)


def test_a_key_line_with_no_partner_is_added_or_removed():
    entries = sh.classify("+tacacs-server key 7 <redacted>\n-ntp authentication-key 2 sha1 7 <redacted>\n",
                          INTENDED, hashes(), hashes(), "R1")
    assert {e["secret"]: e["verdict"] for e in entries} == {"lab-tacacs/key": sh.ADDED, "lab-ntp/key": sh.REMOVED}


def test_an_empty_diff_is_not_only_keys():
    assert not sh.only_reencoded("", INTENDED, [])


def test_describe_shows_verdicts_never_hashes():
    lines = sh.describe(sh.classify(REENCODED, INTENDED, hashes(), hashes(), "R1"))
    assert lines[0] == "tacacs-server key <secret> [lab-tacacs/key]: re-encoded, same secret as in R1"
    assert not any(h in " ".join(lines) for h in hashes().values())


def record(repo, run_id, device, mode="push", outcome="confirmed", **extra):
    y, m = run_id[1:5], run_id[5:7]
    p = repo / "runs" / y / m / f"{run_id}.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps({"run_id": run_id, "device": device, "mode": mode, "outcome": outcome, **extra}))


def test_last_confirmed_is_the_newest_confirmed_push_of_that_router(tmp_path):
    record(tmp_path, "R20261207T221156Z-br1-rtr-01-56f9", "br1-rtr-01", secrets={"a": "1"})
    record(tmp_path, "R20261208T100000Z-br1-rtr-01-aaaa", "br1-rtr-01", secrets={"a": "2"})
    record(tmp_path, "R20261209T100000Z-br1-rtr-01-bbbb", "br1-rtr-01", outcome="no change")
    record(tmp_path, "R20261209T110000Z-br1-rtr-01-cccc", "br1-rtr-01", mode="rehearse", outcome="rehearsed")
    record(tmp_path, "R20261209T120000Z-br1-rtr-01-dddd", "br1-rtr-01", mode="renew", outcome="renewed")
    record(tmp_path, "R20261209T130000Z-br1-rtr-01-eeee", "br1-rtr-01", outcome="rolled back")
    record(tmp_path, "R20261209T140000Z-br1-rtr-01-x-ffff", "br1-rtr-01-x")     # another router's name
    assert sh.last_confirmed("br1-rtr-01", tmp_path)["run_id"] == "R20261208T100000Z-br1-rtr-01-aaaa"


def test_last_confirmed_without_a_clone_or_a_record(tmp_path):
    assert sh.last_confirmed("br1-rtr-01", tmp_path) is None
    record(tmp_path, "R20261208T100000Z-br2-rtr-01-aaaa", "br2-rtr-01")
    assert sh.last_confirmed("br1-rtr-01", tmp_path) is None
