"""Router certificate install (design doc §4.13). Every step proven on br1 by tests/ceos/cert_check.py.

Done once per router before its first push: the pushed config puts eAPI and gNMI
on SSL profile LAB-MGMT and syslog on LAB-SYSLOG, which name these files.

  1  skip if done: the certificate exists, matches the key, names this router,
     comes from the lab intermediate and has more than 10 days left, and the
     chain and trust files are there
  2  key on the router (generated only if absent: renewal keeps the key)
  3  CSR on the router: CN and DNS SAN <name>.<domain>, IP SAN = management IP
  4  check the CSR against Nautobot (names, address) and against the router's key
  5  Vault signs it (executor AppRole, pki_int/sign/router-mgmt, 30 days);
     the result must chain intermediate -> lab root and carry the CSR's key
  6  install over eAPI with "copy terminal:": the certificate, the intermediate as
     its own file (EOS rejects two certificates in one file), the lab root
  7  verify on the router: read back, same checks as step 1, same serial numbers
  9  evidence: serial, SHA-256 fingerprint, expiry
(Step 8, verifying TLS after the push, belongs to the push run.)

The install task never overwrites or deletes a file. A certificate that is right in
every way but its time left is due for renewal (renew_certificate below, run by
"python -m orchestrator renew"); one that fails any other check, or a valid certificate
with its chain or trust file missing (a partial install), stops the task red with
nothing changed. Neither task changes configuration, only the router's certificate
and key stores.

Renewal (renew_certificate; proven on dc-core-02, tests/ceos/cert_renew_check.py,
2026-12-05): Active routers only. Due when the installed certificate passes every
step-1 check except time (MIN_DAYS or fewer days left), or earlier on request.
It keeps the key: a CSR from the existing mgmt.key, the same checks as an install
(steps 3-5), and the intermediate Vault returns must be the one installed. The
certificate eAPI presents in the TLS handshake (public) is kept as the back-out.
Then "copy terminal:" overwrites mgmt.crt (EOS allows it, proven), and EOS serves
the new certificate by itself, with no config change: eAPI drops for about 2 s
(1.6-2.1 s measured) and comes back on the new serial, verified against the lab
root; both SSL profiles stay valid and syslog keeps reaching both receivers. If the
new certificate is not served, verified and read back within RENEW_WAIT_S, the
previous one goes back: over eAPI, or, if eAPI does not answer, through the
container's own Cli (docker cp into flash, "copy flash: certificate:"; proven).

File names and the domain come from intent (config context, executor/inventory.py).
"""

import re
import ssl
import subprocess
import time
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives.serialization import Encoding
from nornir.core.task import Result, Task

from executor import eapi
from executor.accounts import Account, Phase, account_for
from executor.precheck import GREEN, GREY, RED, check, overall

MIN_DAYS = 10          # a push needs more than this; renewal is due at this or fewer
RENEW_WAIT_S = 30      # new certificate served after 1.6-2.1 s on dc-core-02 (2026-12-05)
POLL_S = 0.5
CONTAINER = "clab-netops-ref-{}"   # containerlab's name for the router's container (topology/lab.clab.yml)
FLASH_FILE = "rnw-prev.crt"        # temporary file for the Cli back-out, deleted after use
ISSUER_CN = "NetOps Reference Lab Intermediate CA"   # Vault pki_int (services/vault/pki/stage1.sh)
FILE = re.compile(r"\s(\S+\.(?:crt|key|pem))\s*$", re.M)
CSR = re.compile(r"-----BEGIN CERTIFICATE REQUEST-----.+?-----END CERTIFICATE REQUEST-----", re.S)


class Stop(Exception):
    """End the task with this status and reason; nothing after it runs."""

    def __init__(self, status: str, name: str, detail: str):
        super().__init__(detail)
        self.status, self.name, self.detail = status, name, detail


# ---------- reading what EOS shows (JSON shapes seen on br1, 2026-12-04) ----------

def parse_san(value: str) -> tuple[set, set]:
    """'DNS:a, DNS:b, IP Address:10.0.0.1' -> ({'a', 'b'}, {'10.0.0.1'})"""
    dns, ips = set(), set()
    for part in (p.strip() for p in value.split(",")):
        if part.startswith("DNS:"):
            dns.add(part[4:])
        elif part.startswith("IP Address:"):
            ips.add(part[len("IP Address:"):])
    return dns, ips


def assess(cert: dict | None, key: dict | None, cn: str, ip: str, now: float) -> list[str]:
    """Step 1: what is wrong with the installed certificate. Empty means valid."""
    if cert is None:
        return ["no certificate"]
    problems = []
    if key is None:
        problems.append("no key")
    elif cert.get("publicKey", {}).get("modulus") != key.get("modulus"):
        problems.append("certificate does not match the key")
    if cert.get("subject", {}).get("commonName") != cn:
        problems.append(f"common name {cert.get('subject', {}).get('commonName')!r}, expected {cn!r}")
    dns, ips = parse_san(cert.get("extension", {}).get("subjectAltName", {}).get("value", ""))
    if cn not in dns:
        problems.append(f"DNS SAN {cn} missing")
    if ip not in ips:
        problems.append(f"IP SAN {ip} missing")
    if cert.get("issuer", {}).get("commonName") != ISSUER_CN:
        problems.append(f"issuer {cert.get('issuer', {}).get('commonName')!r}, expected {ISSUER_CN!r}")
    if cert.get("notBefore", 0) > now:
        problems.append("not valid yet")
    days = (cert.get("notAfter", 0) - now) / 86400
    if days <= MIN_DAYS:
        problems.append(f"{days:.1f} days left, needs more than {MIN_DAYS}")
    return problems


# ---------- checks done off the router, on what it returned and what Vault signed ----------

def load_cert(pem: str) -> x509.Certificate:
    return x509.load_pem_x509_certificate(pem.encode())


def csr_problems(csr_pem: str, cn: str, ip: str, key_modulus) -> list[str]:
    """Step 4: the CSR must ask for exactly this router's names and carry the router's key."""
    csr = x509.load_pem_x509_csr(csr_pem.encode())
    problems = []
    if not csr.is_signature_valid:
        problems.append("CSR signature invalid")
    names = [a.value for a in csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
    if names != [cn]:
        problems.append(f"CSR common name {names}, expected [{cn!r}]")
    try:
        san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        dns = set(san.get_values_for_type(x509.DNSName))
        ips = {str(i) for i in san.get_values_for_type(x509.IPAddress)}
    except x509.ExtensionNotFound:
        dns, ips = set(), set()
    if dns != {cn}:
        problems.append(f"CSR DNS SANs {sorted(dns)}, expected [{cn!r}]")
    if ips != {ip}:
        problems.append(f"CSR IP SANs {sorted(ips)}, expected [{ip!r}]")
    if csr.public_key().public_numbers().n != key_modulus:
        problems.append("CSR key is not the router's key")
    return problems


def chain_problems(leaf_pem: str, int_pem: str, root_pem: str, csr_pem: str) -> list[str]:
    """Step 5: what Vault returned must chain to the lab root and carry the CSR's key."""
    problems = []
    leaf, inter, root = load_cert(leaf_pem), load_cert(int_pem), load_cert(root_pem)
    for child, parent, label in ((leaf, inter, "certificate not issued by the intermediate"),
                                 (inter, root, "intermediate not issued by the lab root")):
        try:
            child.verify_directly_issued_by(parent)
        except Exception:
            problems.append(label)
    csr = x509.load_pem_x509_csr(csr_pem.encode())
    if leaf.public_key().public_numbers() != csr.public_key().public_numbers():
        problems.append("signed certificate carries a different key than the CSR")
    return problems


def facts(pem: str) -> dict:
    """Step 9: what the run record keeps."""
    c = load_cert(pem)
    return {"serial": format(c.serial_number, "x"),
            "sha256": c.fingerprint(hashes.SHA256()).hex(":"),
            "not_after": c.not_valid_after_utc.isoformat(),
            "subject": c.subject.rfc4514_string(),
            "issuer": c.issuer.rfc4514_string()}


# ---------- reading the router's stores (both tasks) ----------

def read_state(run, tls: dict) -> dict:
    """What the router holds under the intended file names. run(cmds, fmt) is one eAPI request."""
    def files(store):
        return set(FILE.findall(run([f"dir {store}:"], "text")[0].get("output", "")))

    def cert(fname):
        return run([f"show management security ssl certificate {fname}"])[0]["certificates"][fname]

    certs, keys = files("certificate"), files("sslkey")
    return {"certs": certs, "keys": keys,
            "cert": cert(tls["certificate"]) if tls["certificate"] in certs else None,
            "key": (run([f"show management security ssl key {tls['key']}"])[0]["publicKeys"][tls["key"]]
                    if tls["key"] in keys else None),
            "chain": cert(tls["chain"]) if tls["chain"] in certs else None,
            "trust": cert(tls["trust"]) if tls["trust"] in certs else None}


def support_problems(st: dict, tls: dict, root_serial: int) -> list[str]:
    """The chain and trust files: the lab intermediate and the lab root, both present."""
    problems = []
    if st["chain"] is None:
        problems.append(f"{tls['chain']} missing")
    elif st["chain"].get("subject", {}).get("commonName") != ISSUER_CN:
        problems.append(f"{tls['chain']} is not the lab intermediate")
    if st["trust"] is None:
        problems.append(f"{tls['trust']} missing")
    elif st["trust"].get("serialNumber") != root_serial:
        problems.append(f"{tls['trust']} is not the lab root")
    return problems


def time_only(problems: list[str]) -> bool:
    """True when the only thing wrong with a certificate is its time left: renewal is due."""
    return bool(problems) and all(p.endswith(f"needs more than {MIN_DAYS}") for p in problems)


# ---------- the install task ----------

def install_certificate(task: Task, accounts: dict[str, Account], sign, trust_pem: str,
                        check_only: bool = False, phase: Phase = Phase.BEFORE_COMMIT,
                        now: float | None = None) -> Result:
    """Nornir task. sign(csr_pem, cn, ip) -> (certificate, intermediate) is executor.vault.sign_router_csr.
    trust_pem is the lab root. check_only=True runs step 1 only and changes nothing."""
    now = time.time() if now is None else now
    status, tls = task.host.data["status"], task.host.data["tls"]
    ip, name = task.host.hostname, task.host.name
    crt, key, chain, trust = tls["certificate"], tls["key"], tls["chain"], tls["trust"]
    cn = f"{name}.{tls['domain']}"
    account = accounts[account_for(status, phase)]
    ev = {"device": name, "ip": ip, "nautobot_status": status, "account": account.username,
          "certificate_name": cn, "source": "eapi", "mode": "check" if check_only else "install",
          "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
          "checks": [], "actions": []}
    checks, actions = ev["checks"], ev["actions"]

    def run(cmds, fmt="json"):
        return eapi.run(ip, account, cmds, status, fmt)

    def show_key(fname):
        return run([f"show management security ssl key {fname}"])[0]["publicKeys"][fname]

    def read_state_():
        return read_state(run, tls)

    root_serial = load_cert(trust_pem).serial_number

    try:
        # 1. skip if done
        st = read_state_()
        leaf_problems = assess(st["cert"], st["key"], cn, ip, now)
        problems = leaf_problems + support_problems(st, tls, root_serial)
        if not problems:
            checks.append(check("installed", GREEN, f"valid: {crt} for {cn}, "
                                f"{(st['cert']['notAfter'] - now) / 86400:.0f} days left; {chain}, {trust} present"))
            raise Stop(GREEN, "done", "nothing to do")
        if check_only:
            raise Stop(RED, "installed", "install needed: " + "; ".join(problems))
        if st["cert"] is not None and time_only(leaf_problems):
            raise Stop(RED, "installed", f"{crt} is due for renewal ({'; '.join(leaf_problems)}): run "
                       f"'python -m orchestrator renew {name}' (design doc §4.13); nothing changed")
        if st["cert"] is not None and leaf_problems:
            raise Stop(RED, "installed", f"{crt} is present but fails the check ({'; '.join(leaf_problems)}); "
                       "not renewable, nothing changed")
        if st["cert"] is not None:
            raise Stop(RED, "installed", f"{crt} is valid but {'; '.join(problems)}: a partial install, "
                       "not handled yet; nothing changed")
        if st["trust"] is not None and st["trust"].get("serialNumber") != root_serial:
            raise Stop(RED, "installed", f"{trust} holds another certificate; not overwritten, nothing changed")
        checks.append(check("installed", GREEN, "install needed: " + "; ".join(problems)))

        # 2. key on the router, only if absent
        if st["key"] is None:
            run([f"security pki key generate rsa 2048 {key}"], "text")
            actions.append(f"generated {key} on the router (RSA 2048)")
        else:
            actions.append(f"kept the existing {key}")
        modulus = show_key(key).get("modulus")

        # 3. CSR on the router
        out = run([f"security pki certificate generate signing-request key {key} parameters "
                   f"common-name {cn} subject-alternative-name ip {ip} dns {cn}"], "text")[0].get("output", "")
        m = CSR.search(out)
        if not m:
            raise Stop(RED, "csr", "the router returned no CSR")
        csr = m.group(0) + "\n"

        # 4. check the CSR against intent and the router's key
        bad = csr_problems(csr, cn, ip, modulus)
        if bad:
            raise Stop(RED, "csr", "; ".join(bad))
        checks.append(check("csr", GREEN, f"CN and DNS SAN {cn}, IP SAN {ip}, router's key"))

        # 5. Vault signs; check the result before anything is installed
        leaf, inter = (p.strip() + "\n" for p in sign(csr, cn, ip))
        bad = chain_problems(leaf, inter, trust_pem, csr)
        if bad:
            raise Stop(RED, "signed", "; ".join(bad))
        checks.append(check("signed", GREEN, "chains intermediate -> lab root; carries the router's key"))
        if st["chain"] is not None and st["chain"].get("serialNumber") != load_cert(inter).serial_number:
            raise Stop(RED, "signed", f"{chain} holds another intermediate; not overwritten")

        # 6. install, never over an existing file
        for fname, pem, present in ((crt, leaf, False), (chain, inter, st["chain"] is not None),
                                    (trust, trust_pem.strip() + "\n", st["trust"] is not None)):
            if present:
                actions.append(f"kept {fname} (already the right certificate)")
                continue
            run([{"cmd": f"copy terminal: certificate:{fname}", "input": pem}], "text")
            actions.append(f"installed {fname}")

        # 7. verify on the router
        st = read_state_()
        bad = assess(st["cert"], st["key"], cn, ip, now)
        want = {crt: load_cert(leaf).serial_number, chain: load_cert(inter).serial_number, trust: root_serial}
        for fname, field in ((crt, "cert"), (chain, "chain"), (trust, "trust")):
            got = (st[field] or {}).get("serialNumber")
            if got != want[fname]:
                bad.append(f"{fname} serial on the router {got}, expected {want[fname]}")
        if bad:
            raise Stop(RED, "verified", "; ".join(bad))
        checks.append(check("verified", GREEN, "read back from the router: names, dates, key match, serials"))

        # 9. evidence
        ev["certificate"] = facts(leaf)
        ev["intermediate"] = facts(inter)
    except Stop as stop:
        if stop.status != GREEN:
            checks.append(check(stop.name, stop.status, stop.detail))
    except eapi.EapiUnreachable as err:
        checks.append(check("reachable", GREY, str(err)))
    except eapi.EapiError as err:  # login refused, or the router refused a command
        checks.append(check("eapi", RED, str(err)))
    ev["status"] = overall(checks)
    return Result(host=task.host, result=ev, failed=ev["status"] != GREEN)


# ---------- renewal (design doc §4.13: renewal keeps the key) ----------

def served_certificate(ip: str) -> x509.Certificate | None:
    """The certificate eAPI presents in the TLS handshake, read without checking it (the
    caller compares serials, and every request it trusts verifies against the lab root)."""
    try:
        return x509.load_pem_x509_certificate(ssl.get_server_certificate((ip, 443), timeout=5).encode())
    except Exception:
        return None


def install_by_cli(device: str, crt: str, pem: str) -> str:
    """Back-out when eAPI does not answer: docker cp into flash, then the container's own Cli
    copies it into the certificate store and deletes the flash copy. Proven on dc-core-02."""
    container = CONTAINER.format(device)
    tmp = Path(f"/tmp/{device}-{FLASH_FILE}")
    tmp.write_text(pem)
    try:
        r = subprocess.run(["docker", "cp", str(tmp), f"{container}:/mnt/flash/{FLASH_FILE}"],
                           capture_output=True, text=True)
    finally:
        tmp.unlink(missing_ok=True)
    if r.returncode:
        return f"docker cp failed: {r.stderr.strip()}"
    r = subprocess.run(["docker", "exec", container, "Cli", "-p", "15", "-c",
                        f"copy flash:{FLASH_FILE} certificate:{crt}\ndelete flash:{FLASH_FILE}"],
                       capture_output=True, text=True)
    return (r.stdout + r.stderr).strip() or "done"


def renew_certificate(task: Task, accounts: dict[str, Account], sign, trust_pem: str,
                      early: bool = False, plan: bool = False, now: float | None = None) -> Result:
    """Nornir task. plan=True only says whether renewal is due and changes nothing.
    early=True renews a certificate that is not due yet. Evidence keys: "due", "current",
    "previous" and "certificate" (facts), "restored" (after a failed renewal)."""
    test_clock = now is not None
    now = time.time() if now is None else now
    status, tls = task.host.data["status"], task.host.data["tls"]
    ip, name = task.host.hostname, task.host.name
    crt, key = tls["certificate"], tls["key"]
    cn = f"{name}.{tls['domain']}"
    ev = {"device": name, "ip": ip, "nautobot_status": status, "certificate_name": cn, "source": "eapi",
          "mode": "plan" if plan else "renew", "early": early,
          "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
          "checks": [], "actions": [], "timings": {}}
    checks, actions = ev["checks"], ev["actions"]
    if status != "Active":
        checks.append(check("active", RED, f"Nautobot status {status}: renewal is for Active routers; "
                            "a Staged router gets its certificate in its first push"))
        ev["status"] = overall(checks)
        return Result(host=task.host, result=ev, failed=True)
    account = accounts[account_for(status, Phase.CONFIRMED)]
    ev["account"] = account.username

    def run(cmds, fmt="json"):
        return eapi.run(ip, account, cmds, status, fmt)

    def wait_served(serial: int) -> tuple[bool, float, str]:
        """Until eAPI presents this serial and a verified request (lab root, IP SAN) works."""
        t0, last = time.monotonic(), "no attempt"
        while True:
            cert = served_certificate(ip)
            if cert is not None and cert.serial_number == serial:
                try:
                    run(["show version"])
                    return True, round(time.monotonic() - t0, 1), "served and verified"
                except eapi.EapiError as err:
                    last = str(err)
            else:
                last = "no answer" if cert is None else f"serving serial {cert.serial_number:x}"
            if time.monotonic() - t0 >= RENEW_WAIT_S:
                return False, round(time.monotonic() - t0, 1), last
            time.sleep(POLL_S)

    root_serial = load_cert(trust_pem).serial_number
    prev_pem = None
    try:
        # 1. is it due? Everything but the time left must already be right.
        st = read_state(run, tls)
        problems = assess(st["cert"], st["key"], cn, ip, now)
        support = support_problems(st, tls, root_serial)
        reasons = ([] if time_only(problems) else problems) + support
        if st["cert"] is None:
            reasons = [f"no {crt}: that is a first install, done by the first push"]
        if reasons:
            raise Stop(RED, "due", "not renewable: " + "; ".join(reasons) + "; nothing changed")
        days = (st["cert"]["notAfter"] - now) / 86400
        ev["current"] = {"serial": format(st["cert"]["serialNumber"], "x"), "days_left": round(days, 1),
                         "not_after": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(st["cert"]["notAfter"]))}
        ev["due"] = bool(problems) or early
        if not ev["due"]:
            checks.append(check("due", GREEN, f"not due: {days:.1f} days left; renewal is due at {MIN_DAYS} or fewer"))
            raise Stop(GREEN, "due", "not due")
        checks.append(check("due", GREEN, f"{days:.1f} days left" + ("; renewing early on request" if early and
                                                                     not problems else "")))
        if plan:
            raise Stop(GREEN, "due", "plan only")

        # back-out copy: the certificate eAPI presents now, which must be the installed one
        prev = served_certificate(ip)
        if prev is None or prev.serial_number != st["cert"]["serialNumber"]:
            raise Stop(RED, "back-out", f"eAPI does not present the installed {crt}; nothing changed")
        prev_pem = prev.public_bytes(Encoding.PEM).decode()
        ev["previous"] = facts(prev_pem)

        # 3-5. CSR from the kept key, checked; signed; checked
        out = run([f"security pki certificate generate signing-request key {key} parameters "
                   f"common-name {cn} subject-alternative-name ip {ip} dns {cn}"], "text")[0].get("output", "")
        m = CSR.search(out)
        if not m:
            raise Stop(RED, "csr", "the router returned no CSR")
        csr = m.group(0) + "\n"
        bad = csr_problems(csr, cn, ip, st["key"].get("modulus"))
        if bad:
            raise Stop(RED, "csr", "; ".join(bad))
        checks.append(check("csr", GREEN, f"from the kept {key}; CN and DNS SAN {cn}, IP SAN {ip}"))
        leaf, inter = (p.strip() + "\n" for p in sign(csr, cn, ip))
        bad = chain_problems(leaf, inter, trust_pem, csr)
        if st["chain"].get("serialNumber") != load_cert(inter).serial_number:
            bad.append(f"Vault's intermediate is not the installed {tls['chain']}")
        if bad:
            raise Stop(RED, "signed", "; ".join(bad) + "; nothing changed")
        new_serial = load_cert(leaf).serial_number
        checks.append(check("signed", GREEN, "chains intermediate -> lab root; carries the kept key"))

        # 6. overwrite mgmt.crt; a dropped connection is expected (eAPI restarts), read-back decides
        try:
            run([{"cmd": f"copy terminal: certificate:{crt}", "input": leaf}], "text")
        except eapi.EapiUnreachable:
            pass
        actions.append(f"replaced {crt} (key {key} kept)")

        # 7. served, verified and read back
        ok, waited, last = wait_served(new_serial)
        ev["timings"]["new certificate served (s)"] = waited
        if ok:
            st = read_state(run, tls)
            bad = assess(st["cert"], st["key"], cn, ip, now if test_clock else time.time())
            if st["cert"]["serialNumber"] != new_serial:
                bad.append(f"{crt} on the router has serial {st['cert']['serialNumber']:x}")
            if not bad:
                checks.append(check("verified", GREEN, f"eAPI serves serial {new_serial:x} after {waited} s, TLS "
                                    "verified against the lab root; read back: names, dates, key"))
                ev["certificate"] = facts(leaf)
                raise Stop(GREEN, "verified", "renewed")
            last = "; ".join(bad)
        checks.append(check("verified", RED, f"new certificate not in service within {RENEW_WAIT_S} s: {last}"))
        raise Stop(RED, "verified", "")
    except Stop as stop:
        if stop.status != GREEN and stop.detail:
            checks.append(check(stop.name, stop.status, stop.detail))
    except eapi.EapiUnreachable as err:
        checks.append(check("reachable", GREY, str(err)))
    except eapi.EapiError as err:
        checks.append(check("eapi", RED, str(err)))

    # back-out: only after mgmt.crt was replaced and the new one is not in service
    if any(a.startswith("replaced") for a in actions) and "certificate" not in ev and prev_pem:
        how = "eAPI"
        try:
            run([{"cmd": f"copy terminal: certificate:{crt}", "input": prev_pem}], "text")
        except eapi.EapiUnreachable:
            how = "Cli"
            actions.append(f"back-out through Cli: {install_by_cli(name, crt, prev_pem)}")
        except eapi.EapiError as err:
            how = "Cli"
            actions.append(f"eAPI refused the back-out ({err}); through Cli: {install_by_cli(name, crt, prev_pem)}")
        ok, waited, last = wait_served(load_cert(prev_pem).serial_number)
        ev["restored"] = ok
        checks.append(check("restored", GREEN if ok else RED,
                            f"previous certificate back in service through {how} after {waited} s" if ok
                            else f"previous certificate NOT proven back: {last}"))
        actions.append(f"put the previous {crt} back")
    ev["status"] = overall(checks)
    return Result(host=task.host, result=ev, failed=ev["status"] != GREEN)
