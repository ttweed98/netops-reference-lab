"""executor/supplicants.py and orchestrator/supplicants.py, with the sidecars simulated.

The sidecar is played by a fake `docker` (inspect and exec) over files in memory, with a real
RSA key; Vault's 802.1X CA is a real CA made here. So every certificate check runs on real
certificates: the name, the issuer's signature, the days left, the key match.

What must hold: the key never leaves the sidecar (only its public half is read); nothing is
installed without a typed run ID; a CSR naming any other host is refused; a certificate from
another CA, about to expire, or for another key is replaced; after the apply each sidecar holds
a good certificate, wpa_supplicant runs, and the data plane is no worse; otherwise exactly the
previous certificate (or none) is put back and proved.
"""

import datetime as dt
import re
import subprocess

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from executor import supplicants as real
from executor.precheck import GREEN, RED
from orchestrator import supplicants as orch

NOW = dt.datetime.now(dt.timezone.utc)


def _key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def make_ca(cn):
    k = _key()
    c = (x509.CertificateBuilder().subject_name(_name(cn)).issuer_name(_name(cn)).public_key(k.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(NOW - dt.timedelta(days=1))
         .not_valid_after(NOW + dt.timedelta(days=365))
         .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True).sign(k, hashes.SHA256()))
    return k, c


CA_KEY, CA = make_ca("dot1x-ca")
OTHER_KEY, OTHER = make_ca("dot1x-ca")          # same name, another key: only the signature tells
CA_PEM = CA.public_bytes(serialization.Encoding.PEM).decode()


def issue(cn, public_key, days=30, ca=(CA_KEY, CA)):
    k, c = ca
    cert = (x509.CertificateBuilder().subject_name(_name(cn)).issuer_name(c.subject).public_key(public_key)
            .serial_number(x509.random_serial_number()).not_valid_before(NOW - dt.timedelta(minutes=5))
            .not_valid_after(NOW + dt.timedelta(days=days)).sign(k, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM).decode()


class Sidecar:
    def __init__(self, name, running=True, key=True, cert=None):
        self.name, self.running = name, running
        self.key = _key() if key else None
        self.crt = self.prev = None
        self.reconfigured = 0
        if cert == "good":
            self.crt = issue(f"{name}.netops.internal", self.key.public_key())
        elif cert:
            self.crt = cert(self)


class Docker:
    """`docker inspect` and `docker exec -i <c> sh -c <script>` over Sidecars in memory."""

    def __init__(self, *cars, csr_cn=None, write_fail=False, undo_fail=False):
        self.cars = {f"netops-services-supplicant-{c.name}-1": c for c in cars}
        self.csr_cn, self.write_fail, self.undo_fail, self.scripts = csr_cn, write_fail, undo_fail, []
        self.wpa_cli = None

    def __call__(self, cmd, capture_output=True, text=True, input=None, timeout=None):
        def done(rc=0, out="", err=""):
            return subprocess.CompletedProcess(cmd, rc, out, err)
        if cmd[1] == "inspect":
            c = self.cars.get(cmd[-1])
            return done(0, "true\n" if c and c.running else "false\n") if c else done(1, "", "no such object")
        assert cmd[:3] == ["docker", "exec", "-i"] and cmd[4:6] == ["sh", "-c"], cmd
        c, script = self.cars[cmd[3]], cmd[6]
        self.scripts.append(script)
        assert "host.key" not in script or "pubout" in script or "req -new -key" in script, \
            f"the private key must never be read out: {script}"
        wpa = c.crt is not None              # the entrypoint starts wpa_supplicant once a certificate is there
        if script.startswith('echo "@key"'):
            # exactly what the shell prints: each `echo` adds a newline, `cat` adds nothing, so a
            # certificate stored without a final newline (as Vault returns it) is reproduced
            def mark(m):    # `echo; echo "@x"` prints "\n@x\n"; `echo "@x"` prints "@x\n"
                return ("\n" if f'echo; echo "{m}"' in script else "") + m + "\n"
            out = mark("@key")
            if c.key:
                out += c.key.public_key().public_bytes(
                    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
            out += mark("@cert") + (c.crt or "") + mark("@pid") + ("1\n" if wpa else "") + mark("@wpa")
            if wpa:
                out += self.wpa_cli if self.wpa_cli is not None else (
                    "bssid=01:80:c2:00:00:03\nSupplicant PAE state=CONNECTING\nsuppPortStatus=Unauthorized\nEAP state=IDLE\n")
            return done(0, out)
        if script.startswith("openssl req -new"):
            cn = self.csr_cn or re.search(r"/CN=(\S+)", script).group(1)
            csr = x509.CertificateSigningRequestBuilder().subject_name(_name(cn)).sign(c.key, hashes.SHA256())
            return done(0, csr.public_bytes(serialization.Encoding.PEM).decode())
        if "echo yes || echo no" in script:
            return done(0, "yes\n" if c.crt else "no\n")
        if "host.crt.new" in script:
            if self.write_fail:
                return done(1, "", "sh: can't create: Read-only file system")
            if c.crt:
                c.prev = c.crt
            c.crt = input
            return done()
        if script.startswith("mv ") and "host.crt.prev" in script:
            if self.undo_fail:
                return done(1, "", "mv: can't rename")
            c.crt, c.prev = c.prev, None
            return done()
        if script.startswith("rm -f "):
            if self.undo_fail:
                return done(1, "", "rm: permission denied")
            c.crt = None
            return done()
        if "reconfigure" in script:
            c.reconfigured += wpa
            return done()
        raise AssertionError(f"unexpected script: {script}")


def signer(days=30):
    calls = []

    def sign(csr_pem, cn):
        csr = x509.load_pem_x509_csr(csr_pem.encode())
        calls.append(cn)
        return issue(cn, csr.public_key(), days=days).rstrip("\n"), CA_PEM    # as Vault returns it
    sign.calls = calls
    return sign


class Ex:
    """executor.supplicants bound to the fake docker; Nautobot and the data plane in memory."""
    plan = staticmethod(real.plan)

    def __init__(self, docker, hosts=("br1-host-01", "br2-host-01"), dataplane=None, worse_after_apply=()):
        self.docker, self.hosts = docker, list(hosts)
        self.dataplane, self.worse, self.applied = dataplane or {}, set(worse_after_apply), set()

    def intents(self, names):
        return real.intents(names, nodes_fn=lambda: [(h, "host") for h in self.hosts] + [("dc-srv-01", "server")])

    def read_state(self, s):
        return real.read_state(s, run=self.docker)

    def conformance(self, s, st, ca):
        return real.conformance(s, st, ca)

    def apply(self, s, actions, sign):
        self.applied.add(s.name)
        return real.apply(s, actions, sign, run=self.docker)

    def undo(self, s, applied):
        self.applied.discard(s.name)
        return real.undo(s, applied, run=self.docker)

    def dataplane_problems(self, name):
        extra = [f"{name} vlan 10 lease: red"] if name in self.worse and name in self.applied else []
        return list(self.dataplane.get(name, [])) + extra


class Store:
    def __init__(self, problem=None):
        self.problem, self.saved = problem, []

    def ready(self):
        return self.problem

    def save(self, rec):
        self.saved.append(rec)
        return {"file": "runs/x.json", "pushed": True}


RUN_ID = [None]


@pytest.fixture(autouse=True)
def typed_run_id(monkeypatch):
    real_init = orch.RunRecord.__init__

    def init(self, *a, **kw):
        real_init(self, *a, **kw)
        RUN_ID[0] = self.run_id if RUN_ID[0] != "cancel" else "cancel"
    monkeypatch.setattr(orch.RunRecord, "__init__", init)
    RUN_ID[0] = None
    yield


def run(ex, tmp, names=None, sign=None, ca=lambda: CA_PEM, store=None):
    store, out = store or Store(), []
    rec = orch.run_supplicants(names or [], store, ex=ex, ca=ca, sign=sign or signer(), read=lambda p: RUN_ID[0],
                               write=out.append, lock_root=tmp, sleep=lambda s: None,
                               clock=iter(range(0, 10_000, 10)).__next__, window_s=30)
    return rec, out, store


def steps(rec, n):
    return [s for s in rec.data["steps"] if s["step"] == n]


# --- executor: the certificate checks -------------------------------------------------------

def test_intents_are_the_branch_hosts_only():
    ex = Ex(Docker())
    assert [s.name for s in ex.intents(None)] == ["br1-host-01", "br2-host-01"]
    with pytest.raises(real.IntentError, match="dc-srv-01"):
        ex.intents(["dc-srv-01"])
    assert real.Supplicant("br3-host-01").container == "netops-services-supplicant-br3-host-01-1"


def test_good_certificate_passes_every_check():
    car = Sidecar("br1-host-01", cert="good")
    st = real.read_state(real.Supplicant("br1-host-01"), run=Docker(car))
    checks = real.cert_checks(real.Supplicant("br1-host-01"), st, CA_PEM)
    assert [c["status"] for c in checks] == [GREEN] * 4, checks
    assert real.plan(real.Supplicant("br1-host-01"), st, CA_PEM) == ([], [])


@pytest.mark.parametrize("bad, check", [
    (lambda c: issue("br2-host-01.netops.internal", c.key.public_key()), "certificate names the host"),
    (lambda c: issue("br1-host-01.netops.internal", c.key.public_key(), ca=(OTHER_KEY, OTHER)), "issued by the 802.1X CA"),
    (lambda c: issue("br1-host-01.netops.internal", c.key.public_key(), days=5), "days left"),
    (lambda c: issue("br1-host-01.netops.internal", _key().public_key()), "certificate matches the host's key"),
])
def test_each_bad_certificate_is_planned_for_replacement(bad, check):
    s = real.Supplicant("br1-host-01")
    st = real.read_state(s, run=Docker(Sidecar("br1-host-01", cert=bad)))
    red = [c["check"] for c in real.cert_checks(s, st, CA_PEM) if c["status"] == RED]
    assert red == [check]
    actions, problems = real.plan(s, st, CA_PEM)
    assert problems == [] and len(actions) == 1 and check in actions[0]["what"]


def test_a_stopped_sidecar_or_one_without_a_key_is_a_problem_not_a_plan():
    s = real.Supplicant("br1-host-01")
    st = real.read_state(s, run=Docker(Sidecar("br1-host-01", running=False)))
    assert real.plan(s, st, CA_PEM) == ([], ["netops-services-supplicant-br1-host-01-1 is not running"])
    st = real.read_state(s, run=Docker(Sidecar("br1-host-01", key=False)))
    assert "no key yet" in real.plan(s, st, CA_PEM)[1][0]


def test_check_8021x_state_is_shown_but_not_blocking_before_h6():
    s = real.Supplicant("br1-host-01")
    rec = real.check(s, CA_PEM, run=Docker(Sidecar("br1-host-01", cert="good")))
    assert rec["status"] == GREEN
    pae = [c for c in rec["checks"] if c["check"] == "802.1X state"][0]
    assert pae["blocking"] is False and "CONNECTING" in pae["detail"]
    assert real.check(s, CA_PEM, run=Docker(Sidecar("br1-host-01")))["status"] == RED


def test_apply_refuses_a_csr_naming_another_host():
    car = Sidecar("br1-host-01")
    s = real.Supplicant("br1-host-01")
    res = real.apply(s, [{"what": "install"}], signer(), run=Docker(car, csr_cn="br2-host-01.netops.internal"))
    assert not res["ok"] and "not br1-host-01.netops.internal" in res["error"] and car.crt is None


# --- orchestrator: the run -------------------------------------------------------------------

def test_new_hosts_get_certificates_after_the_typed_run_id(tmp_path):
    cars = [Sidecar("br1-host-01"), Sidecar("br2-host-01")]
    sign = signer()
    rec, out, store = run(Ex(Docker(*cars)), tmp_path, sign=sign)
    assert rec.data["outcome"] == "applied", rec.data
    assert sign.calls == ["br1-host-01.netops.internal", "br2-host-01.netops.internal"]
    for c in cars:
        assert x509.load_pem_x509_certificate(c.crt.encode()).subject.rfc4514_string() == f"CN={c.name}.netops.internal"
        assert c.reconfigured == 1        # wpa_supplicant told to read it (the fake starts it at once)
    assert any("certificate as intended" in l or "install a certificate" in l for l in out)


def test_all_good_is_no_change_without_asking(tmp_path):
    cars = [Sidecar("br1-host-01", cert="good"), Sidecar("br2-host-01", cert="good")]
    RUN_ID[0] = "cancel"                  # would cancel if asked
    rec, _, _ = run(Ex(Docker(*cars)), tmp_path)
    assert rec.data["outcome"] == "no change" and steps(rec, 4)[0]["detail"] == "nothing to change"


def test_not_typing_the_run_id_changes_nothing(tmp_path):
    car = Sidecar("br1-host-01")
    RUN_ID[0] = "cancel"
    rec, _, _ = run(Ex(Docker(car), hosts=["br1-host-01"]), tmp_path)
    assert rec.data["outcome"] == "cancelled" and car.crt is None


def test_a_stopped_sidecar_refuses_the_whole_run(tmp_path):
    good, down = Sidecar("br1-host-01"), Sidecar("br2-host-01", running=False)
    rec, _, _ = run(Ex(Docker(good, down)), tmp_path)
    assert rec.data["outcome"] == "refused" and "br2-host-01" in rec.data["reason"] and good.crt is None


def test_vault_unreachable_is_refused_before_any_lock(tmp_path):
    def ca():
        raise ConnectionError("vault.mgmt.netops.internal:8200 refused")
    rec, _, _ = run(Ex(Docker(Sidecar("br1-host-01"))), tmp_path, ca=ca)
    assert rec.data["outcome"] == "refused" and "refused" in rec.data["reason"]


def test_a_failed_write_is_undone_on_the_hosts_already_done(tmp_path):
    a, b = Sidecar("br1-host-01"), Sidecar("br2-host-01")
    d = Docker(a, b)

    class FailSecond(Ex):
        def apply(self, s, actions, sign):
            d.write_fail = s.name == "br2-host-01"
            return super().apply(s, actions, sign)
    rec, _, _ = run(FailSecond(d), tmp_path)
    assert rec.data["outcome"] == "rolled back", rec.data
    assert a.crt is None and b.crt is None
    assert [s["status"] for s in steps(rec, 7)] == [GREEN]


def test_a_worse_data_plane_puts_the_previous_certificate_back(tmp_path):
    old = Sidecar("br1-host-01", cert=lambda c: issue("br1-host-01.netops.internal", c.key.public_key(), days=3))
    before = old.crt
    ex = Ex(Docker(old), hosts=["br1-host-01"], dataplane={"br1-host-01": ["br1-host-01 vlan 20 ddns: grey"]},
            worse_after_apply=["br1-host-01"])
    rec, _, _ = run(ex, tmp_path)
    assert rec.data["outcome"] == "rolled back", rec.data
    assert old.crt == before and old.prev is None
    verify = steps(rec, 6)[0]["evidence"]["checks"]
    assert any(c["check"] == "br1-host-01 data plane as before" and "vlan 10" in c["detail"] for c in verify)


def test_a_known_data_plane_problem_does_not_block(tmp_path):
    car = Sidecar("br1-host-01")
    ex = Ex(Docker(car), hosts=["br1-host-01"], dataplane={"br1-host-01": ["br1-host-01 vlan 20 ddns: grey"]})
    rec, _, _ = run(ex, tmp_path)
    assert rec.data["outcome"] == "applied" and car.crt


def test_an_undo_that_fails_says_rollback_failed(tmp_path):
    car = Sidecar("br1-host-01")
    d = Docker(car)
    ex = Ex(d, hosts=["br1-host-01"], worse_after_apply=["br1-host-01"])
    d.undo_fail = True
    rec, out, _ = run(ex, tmp_path)
    assert rec.data["outcome"] == "rollback failed" and any("ROLLBACK FAILED" in l for l in out)


def test_a_signed_certificate_too_short_to_pass_is_rolled_back(tmp_path):
    car = Sidecar("br1-host-01")
    rec, _, _ = run(Ex(Docker(car), hosts=["br1-host-01"]), tmp_path, sign=signer(days=2))
    assert rec.data["outcome"] == "rolled back" and car.crt is None


def test_a_held_lock_refuses(tmp_path):
    from orchestrator.lock import device_lock
    car = Sidecar("br1-host-01")
    with device_lock("br1-host-01", "R-other", root=tmp_path):
        rec, _, _ = run(Ex(Docker(car), hosts=["br1-host-01"]), tmp_path)
    assert rec.data["outcome"] == "refused" and car.crt is None


def test_a_certificate_without_a_final_newline_does_not_hide_wpa_supplicant():
    """Live run R20261206T201252Z-supplicants-fe7f: "@wpa" was glued to the END line."""
    car = Sidecar("br1-host-01", cert=lambda c: issue("br1-host-01.netops.internal", c.key.public_key()).rstrip("\n"))
    st = real.read_state(real.Supplicant("br1-host-01"), run=Docker(car))
    assert st["wpa_running"] and st["wpa"]["Supplicant PAE state"] == "CONNECTING"
    assert st["cert"].endswith("-----END CERTIFICATE-----")


def test_the_installed_file_ends_with_a_newline(tmp_path):
    car = Sidecar("br1-host-01")
    rec, _, _ = run(Ex(Docker(car), hosts=["br1-host-01"]), tmp_path)
    assert rec.data["outcome"] == "applied" and car.crt.endswith("-----END CERTIFICATE-----\n")


def test_running_means_the_process_even_when_wpa_cli_does_not_answer():
    car = Sidecar("br1-host-01", cert="good")
    d = Docker(car)
    d.wpa_cli = "Failed to connect to non-global ctrl_ifname: eth1  error: No such file or directory\n"
    s = real.Supplicant("br1-host-01")
    rec = real.check(s, CA_PEM, run=d)
    assert rec["status"] == GREEN
    pae = [c for c in rec["checks"] if c["check"] == "802.1X state"][0]
    assert "did not answer" in pae["detail"] and "Failed to connect" in pae["detail"]
