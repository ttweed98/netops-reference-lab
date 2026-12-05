"""Prove certificate renewal on one Active router (design doc §4.13, "Renewal keeps the key").

Renewal replaces mgmt.crt while SSL profiles LAB-MGMT (eAPI, gNMI) and LAB-SYSLOG
(syslog client) are using it. The executor may rely on that only once these answers
are known on cEOS 4.34.0F:

  A. Does "copy terminal: certificate:<file>" overwrite a file that already exists?
     (Tried on a test file no profile uses; if not, delete-then-copy in one request.)
  B. Replacing the live mgmt.crt (same key, new certificate from Vault):
     B1 does eAPI start serving the new certificate by itself, with no config change?
     B2 how long is eAPI unavailable while it restarts?
     B3 do both SSL profiles stay valid, and does syslog still reach both receivers?
  C. Back-out without eAPI: the previous certificate (taken from the TLS handshake,
     it is public) copied into flash with docker, then "copy flash: certificate:"
     through the container's own Cli. This is the recovery path if eAPI never returns.
  D. Renewal again over eAPI, so the router ends on the new certificate.

It logs in as the executor does on an Active router: svc-executor through TACACS+,
TLS verified against the lab root (executor/eapi.py).

WHAT IT CHANGES ON THE ROUTER
  - certificate:mgmt.crt is replaced (B), put back (C) and replaced again (D). The key
    mgmt.key is never touched. The router ends on a new 30-day certificate for the same
    key, signed by Vault role router-mgmt: an early renewal, nothing else.
  - certificate:rnw-test.crt (A) and flash:rnw-prev.crt (C) are test files, deleted at
    the end, also after a failure.
  - No configuration line changes. The running-config hash is read before and after
    (docker exec Cli) and must match. Nothing is written to startup-config.
If anything fails after mgmt.crt was replaced, the last step makes sure mgmt.crt holds
a certificate that passes the §4.13 check: the new one if it is served correctly,
otherwise the previous one, through the Cli path of C.

Usage (from the repo's top folder):
    uv run python tests/ceos/cert_renew_check.py [router]   (default dc-core-02)
Writes the full output to /mnt/c/Users/tonyt/Downloads/<router>-cert-renew-check.txt
"""

import importlib.util
import ssl
import subprocess
import sys
import time
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from executor import eapi, inventory, vault  # noqa: E402
from executor.accounts import EXECUTOR, read_accounts  # noqa: E402
from executor.certificate import CSR, assess, chain_problems, facts, load_cert  # noqa: E402
from orchestrator import receivers  # noqa: E402

spec = importlib.util.spec_from_file_location("bootstrap", ROOT / "topology" / "bootstrap.py")
bootstrap = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bootstrap)

DEVICE = sys.argv[1] if len(sys.argv) > 1 else "dc-core-02"
OUT = Path(f"/mnt/c/Users/tonyt/Downloads/{DEVICE}-cert-renew-check.txt")
TEST_FILE, FLASH_FILE = "rnw-test.crt", "rnw-prev.crt"
WAIT_S = 90          # longest wait for eAPI to serve an expected certificate
POLL_S = 0.5
CLEAN = "router ends on a valid lab certificate; config, key and other files unchanged"
lines, verdicts = [], {}


def log(text=""):
    lines.append(str(text))


def section(title):
    log("=" * 70)
    log(f"### {title}")
    log("=" * 70)


# ---------- what the router serves, and what it holds ----------

def served(ip) -> x509.Certificate | None:
    """The certificate eAPI presents in the TLS handshake (read without verifying; checked by the caller)."""
    try:
        return x509.load_pem_x509_certificate(ssl.get_server_certificate((ip, 443), timeout=5).encode())
    except Exception:
        return None


def wait_served(ip, acct, serial: int, label: str) -> tuple[bool, float, int]:
    """Until eAPI serves this serial AND a verified request (lab root, IP SAN) as svc-executor works.
    Returns (ok, seconds, failed attempts)."""
    t0, failures, last = time.monotonic(), 0, "no attempt"
    while time.monotonic() - t0 < WAIT_S:
        cert = served(ip)
        if cert is not None and cert.serial_number == serial:
            try:
                eapi.run(ip, acct, ["show version"], "Active")   # verifies against the lab root
                waited = round(time.monotonic() - t0, 1)
                log(f"{label}: serving serial {serial:x}, TLS verified, after {waited} s ({failures} failed attempts)")
                return True, waited, failures
            except eapi.EapiError as err:
                failures += 1
                last = str(err)
        else:
            failures += 1
            last = "not answering" if cert is None else f"still serving serial {cert.serial_number:x}"
        time.sleep(POLL_S)
    log(f"{label}: NOT serving serial {serial:x} within {WAIT_S} s; last: {last}")
    return False, WAIT_S, failures


def stores(ip, acct):
    out = {}
    for s in ("certificate", "sslkey"):
        text = eapi.run(ip, acct, [f"dir {s}:"], "Active", "text")[0].get("output", "")
        out[s] = sorted(m for m in (l.split()[-1] for l in text.splitlines() if l.strip())
                        if m.endswith((".crt", ".key", ".pem")))
    return out


def shown(ip, acct, fname):
    return eapi.run(ip, acct, [f"show management security ssl certificate {fname}"], "Active")[0]["certificates"][fname]


def profiles():
    return bootstrap.cli(DEVICE, "show management security ssl profile")


def syslog_reaches_both(ip, acct, ip_src, tag) -> bool:
    marker = f"netops-lab-renew-{tag}-{int(time.time())}"
    try:
        eapi.run(ip, acct, [f"send log level informational message {marker}"], "Active", "text")
    except eapi.EapiError as err:
        log(f"syslog {tag}: could not send: {err}")
        return False
    t0 = time.monotonic()
    while time.monotonic() - t0 < 30:
        found = receivers.check_all(ip_src, marker)
        if all(ok for ok, _ in found.values()):
            log(f"syslog {tag}: {marker} at both receivers after {time.monotonic() - t0:.1f} s")
            return True
        time.sleep(2)
    log(f"syslog {tag}: {marker} not at both receivers within 30 s: {found}")
    return False


def sign_short(csr, cn, ip):
    """A 1-hour certificate for test file A (executor AppRole, role router-mgmt)."""
    with vault.executor_client() as v:
        d = v.secrets.pki.sign_certificate(name="router-mgmt", csr=csr, common_name=cn,
                                           extra_params={"ip_sans": ip, "ttl": "1h"},
                                           mount_point="pki_int")["data"]
    return d["certificate"].strip() + "\n"


def install(ip, acct, fname, pem):
    """copy terminal: certificate:<fname>. Returns (ok, detail). A dropped connection is not
    a failure by itself: eAPI may restart right after writing a live certificate."""
    try:
        eapi.run(ip, acct, [{"cmd": f"copy terminal: certificate:{fname}", "input": pem}], "Active", "text")
        return True, "accepted"
    except eapi.EapiUnreachable as err:
        return True, f"connection dropped ({err}); read back decides"
    except eapi.EapiError as err:
        return False, str(err)


def install_by_cli(pem) -> str:
    """C: recovery path without eAPI. docker cp into flash, then Cli copies it into the store."""
    local = Path(f"/tmp/{FLASH_FILE}")
    local.write_text(pem)
    r = subprocess.run(["docker", "cp", str(local), f"clab-netops-ref-{DEVICE}:/mnt/flash/{FLASH_FILE}"],
                       capture_output=True, text=True)
    local.unlink(missing_ok=True)
    if r.returncode:
        return f"docker cp failed: {r.stderr.strip()}"
    return bootstrap.cli(DEVICE, f"copy flash:{FLASH_FILE} certificate:mgmt.crt").strip() or "(no output)"


def main():
    router = inventory.routers([DEVICE])[0]
    acct = read_accounts()[EXECUTOR]
    ip, tls = router.ip, router.tls
    cn = f"{DEVICE}.{tls['domain']}"
    root_pem = eapi.LAB_ROOT_CA.read_text()
    if router.status != "Active":
        print(f"{DEVICE} is {router.status} in Nautobot; this proof is for an Active router")
        return 2

    section(f"device {DEVICE} ({ip}), Active, account {acct.username}, certificate name {cn}")
    hash_before = bootstrap.running_hash(DEVICE)
    stores_before = stores(ip, acct)
    key_before = eapi.run(ip, acct, [f"show management security ssl key {tls['key']}"], "Active")[0]["publicKeys"][tls["key"]]
    old = served(ip)
    if old is None:
        print(f"{DEVICE}: eAPI presented no certificate; nothing changed")
        return 2
    old_pem = old.public_bytes(Encoding.PEM).decode()
    old_shown = shown(ip, acct, tls["certificate"])
    log(f"running-config hash BEFORE: {hash_before}")
    log(f"stores BEFORE: {stores_before}")
    log(f"served now: serial {old.serial_number:x}, expires {old.not_valid_after_utc}; "
        f"EOS shows {tls['certificate']} serial {old_shown.get('serialNumber'):x}")
    log(profiles())
    verdicts["0 served certificate is the installed mgmt.crt"] = old.serial_number == old_shown.get("serialNumber")
    if not verdicts["0 served certificate is the installed mgmt.crt"]:
        log("STOPPED: the served certificate is not mgmt.crt; nothing changed")
        return finish(False)

    replaced, new_pem = False, None
    try:
        # ---------- A. overwrite on a file no profile uses ----------
        section(f"A. does copy terminal: overwrite an existing file? (test file {TEST_FILE})")
        out = eapi.run(ip, acct, [f"security pki certificate generate signing-request key {tls['key']} parameters "
                                  f"common-name {cn} subject-alternative-name ip {ip} dns {cn}"], "Active", "text")
        csr = CSR.search(out[0].get("output", "")).group(0) + "\n"
        t1, t2 = sign_short(csr, cn, ip), sign_short(csr, cn, ip)
        s1, s2 = load_cert(t1).serial_number, load_cert(t2).serial_number
        log(f"first test certificate: {install(ip, acct, TEST_FILE, t1)}")
        got1 = shown(ip, acct, TEST_FILE).get("serialNumber")
        log(f"second test certificate (same name): {install(ip, acct, TEST_FILE, t2)}")
        got2 = shown(ip, acct, TEST_FILE).get("serialNumber")
        log(f"serials expected {s1:x} then {s2:x}; EOS shows {got1:x} then {got2:x}")
        verdicts["A copy terminal: overwrites an existing file"] = got1 == s1 and got2 == s2

        # ---------- B. renew the live mgmt.crt over eAPI ----------
        section("B. renewal: new 30-day certificate for the same key, copied over the live mgmt.crt")
        leaf, inter = (p.strip() + "\n" for p in vault.sign_router_csr(csr, cn, ip))
        bad = chain_problems(leaf, inter, root_pem, csr)
        log(f"Vault signed: {facts(leaf)}; checks before install: {bad or 'chain and key OK'}")
        if bad:
            raise RuntimeError(f"signed certificate fails the check: {bad}")
        new_pem, new_serial = leaf, load_cert(leaf).serial_number
        t0 = time.monotonic()
        ok, detail = install(ip, acct, tls["certificate"], new_pem)
        replaced = True
        log(f"copy over {tls['certificate']}: {detail} ({time.monotonic() - t0:.2f} s)")
        if not ok:
            raise RuntimeError(f"install refused: {detail}")
        b1, waited, fails = wait_served(ip, acct, new_serial, "B1")
        verdicts["B1 eAPI serves the new certificate with no config change"] = b1
        verdicts[f"B2 eAPI back within {WAIT_S} s (took {waited} s, {fails} failed polls)"] = b1
        st = assess(shown(ip, acct, tls["certificate"]), key_before, cn, ip, time.time())
        log(f"EOS check of the new {tls['certificate']}: {st or 'valid'}")
        prof = profiles()
        log(prof)
        valid = all(any(l.split()[:2] == [p, "valid"] for l in prof.splitlines()) for p in ("LAB-MGMT", "LAB-SYSLOG"))
        verdicts["B3 both SSL profiles valid with the new certificate"] = valid and not st
        verdicts["B3 syslog reaches both receivers after renewal"] = syslog_reaches_both(ip, acct, ip, "B")

        # ---------- C. back-out through the container's Cli (no eAPI) ----------
        section("C. back-out without eAPI: previous certificate via docker cp + Cli copy flash:")
        log(install_by_cli(old_pem))
        c_ok, waited, fails = wait_served(ip, acct, old.serial_number, "C")
        verdicts["C previous certificate restored through Cli, served again"] = c_ok
        verdicts["C syslog reaches both receivers after the back-out"] = syslog_reaches_both(ip, acct, ip, "C")

        # ---------- D. renew again, over eAPI ----------
        section("D. renewal again over eAPI, so the router ends on the new certificate")
        ok, detail = install(ip, acct, tls["certificate"], new_pem)
        log(f"copy over {tls['certificate']}: {detail}")
        d_ok, waited, fails = wait_served(ip, acct, new_serial, "D")
        verdicts["D renewed again over eAPI, served"] = ok and d_ok
    except Exception as err:
        log(f"STOPPED: {type(err).__name__}: {err}")
    return finish(True, ip=ip, acct=acct, tls=tls, cn=cn, old=old, old_pem=old_pem, new_pem=new_pem,
                  replaced=replaced, hash_before=hash_before, stores_before=stores_before, key_before=key_before)


def finish(ran, **s):
    if ran:
        section("end state: a valid lab certificate on mgmt.crt; test files deleted")
        ip, acct, tls = s["ip"], s["acct"], s["tls"]
        if s["replaced"]:
            now = served(ip)
            ok_new = s["new_pem"] and now is not None and now.serial_number == load_cert(s["new_pem"]).serial_number
            ok_old = now is not None and now.serial_number == s["old"].serial_number
            if not (ok_new or ok_old):
                log("mgmt.crt not served correctly: restoring the previous certificate through Cli")
                log(install_by_cli(s["old_pem"]))
                wait_served(ip, acct, s["old"].serial_number, "restore")
        for cmd in (f"delete certificate:{TEST_FILE}", f"delete flash:{FLASH_FILE}"):
            log(f"{cmd}: {bootstrap.cli(DEVICE, cmd).strip() or 'done'}")
        try:
            stores_after = stores(ip, acct)
            key_after = eapi.run(ip, acct, [f"show management security ssl key {tls['key']}"], "Active")[0]["publicKeys"][tls["key"]]
            final = shown(ip, acct, tls["certificate"])
            problems = assess(final, key_after, s["cn"], ip, time.time())
        except eapi.EapiError as err:
            stores_after, key_after, final, problems = None, None, {}, [f"unreadable: {err}"]
        hash_after = bootstrap.running_hash(DEVICE)
        log(f"stores AFTER:  {stores_after}")
        log(f"running-config hash AFTER: {hash_after}")
        log(f"mgmt.crt now: serial {final.get('serialNumber', 0):x}, "
            f"{(final.get('notAfter', 0) - time.time()) / 86400:.1f} days left; check: {problems or 'valid'}")
        verdicts[CLEAN] = (not problems and hash_after == s["hash_before"] and stores_after == s["stores_before"]
                           and (key_after or {}).get("modulus") == s["key_before"].get("modulus"))
    OUT.write_text("\n".join(lines) + "\n")
    print(f"Wrote {OUT} ({len(lines)} lines)")
    for k, val in verdicts.items():
        print(f"  {'yes ' if val else 'NO  '} {k}")
    return 0 if verdicts.get(CLEAN) and all(verdicts.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
