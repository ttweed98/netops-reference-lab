"""Prove the router certificate install on one router (design doc §4.13, §4.11).

Answers, on a live cEOS 4.34.0F router, the questions the executor depends on:
  A. Does eAPI generate a key on the router and return the CSR text?
  B. Can a certificate be installed over eAPI ("copy terminal:" with input)?
  C. How does EOS take the intermediate: a "chain certificate" line in the SSL
     profile, or leaf + intermediate in one file? (Checked by EOS's own verdict
     on a test profile that no service uses.)
  D. Does the installed certificate show the right subject, SANs and dates, and
     match the key made on the router?

It logs in as the executor will on a Staged router: the local account from Vault
(executor AppRole), eAPI over HTTPS without certificate checks (DV-8). Vault
signs a 1-hour certificate with role router-mgmt.

WHAT IT CHANGES ON THE ROUTER, AND HOW IT UNDOES IT
  - Files: chk-mgmt.key (sslkey:), chk-mgmt.crt, chk-int.crt, chk-bundle.crt
    (certificate:). All deleted at the end, also after a failure; the stores
    are listed before and after and must match.
  - Running config: two SSL profiles, CHK-CHAIN and CHK-BUNDLE, used by no
    service, committed only long enough to read EOS's verdict on them, then
    removed. Nothing is written to startup-config. The running-config hash is
    taken before and after and must match.
Nothing else is touched: eAPI, SSH and every other service keep running unchanged.

Usage (from the repo's top folder):
    uv run --with hvac==1.0.2 python tests/ceos/cert_check.py [router]
Writes the full output to /mnt/c/Users/tonyt/Downloads/<router>-cert-check.txt
"""

import importlib.util
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import hvac
import urllib3

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("bootstrap", ROOT / "topology" / "bootstrap.py")
bootstrap = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bootstrap)

DEVICE = sys.argv[1] if len(sys.argv) > 1 else "br1-rtr-01"
OUT = Path(f"/mnt/c/Users/tonyt/Downloads/{DEVICE}-cert-check.txt")
DOMAIN = "mgmt.netops.internal"
KEY, CRT, INT, BUNDLE = "chk-mgmt.key", "chk-mgmt.crt", "chk-int.crt", "chk-bundle.crt"
CLEAN = "router back as it was (stores, running config, no test sessions or profiles)"
lines, verdicts = [], {}


def log(text=""):
    lines.append(str(text))


def section(title):
    log("=" * 70)
    log(f"### {title}")
    log("=" * 70)


def vault_client():
    env = {}
    for line in (ROOT / "vault-clients.env").read_text().splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip()
    client = hvac.Client(url=env["VAULT_ADDR"], verify=str(ROOT / env["VAULT_CACERT"]))
    client.auth.approle.login(role_id=env["EXECUTOR_ROLE_ID"], secret_id=env["EXECUTOR_SECRET_ID"])
    return client


class Router:
    """eAPI as the executor would use it on a Staged router (local account, DV-8)."""

    def __init__(self, ip, user, password):
        self.ip, self.user, self.password = ip, user, password

    def run(self, cmd, fmt="text"):
        """One command; returns (ok, output text or error message). Never raises."""
        try:
            res = bootstrap.eapi(self.ip, self.user, self.password, [cmd], fmt)
            out = res[0].get("output", res[0]) if fmt == "text" else res[0]
            return True, out
        except Exception as err:  # the error text is the finding
            return False, str(err)


def openssl(*args, data=None):
    r = subprocess.run(["openssl", *args], input=data, capture_output=True, text=True)
    return r.stdout + r.stderr


def store(router, name):
    ok, out = router.run(f"dir {name}:")
    return sorted(re.findall(r"\s(\S+\.(?:crt|key))\s*$", out, re.M)) if ok else [f"ERROR {out}"]


PROFILES = ("CHK-CHAIN", "CHK-BUNDLE")


def profile_present(name):
    return re.search(rf"^{name}\s", bootstrap.cli(DEVICE, "show management security ssl profile"), re.M) is not None


def remove_profile(name):
    """Remove a test profile. After a 'no' line EOS stays in 'management security', so ONE exit
    returns to the session's top level, where commit is valid (a second exit would leave config
    mode and the commit would be refused)."""
    log(bootstrap.cli(DEVICE, f"configure session chk-rm-{name.lower()}\nmanagement security\n"
                              f"no ssl profile {name}\nexit\ncommit"))


def committed_profile_test(name, body):
    """Commit an unused SSL profile, read EOS's verdict, remove it. Via Cli, like the other checks.
    The body ends inside 'ssl profile', so TWO exits return to the session's top level."""
    log(bootstrap.cli(DEVICE, f"configure session chk-{name.lower()}\nmanagement security\n{body}\n"
                              f"exit\nexit\nshow session-config diffs\ncommit"))
    verdict = bootstrap.cli(DEVICE, f"show management security ssl profile {name}")
    log(verdict)
    remove_profile(name)
    # EOS prints a table: "<profile> <state> <additional information>"
    return re.search(rf"^{name}\s+valid\b", verdict, re.M) is not None


def main():
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)  # Staged router, DV-8
    ip = bootstrap.ceos_nodes()[DEVICE]
    user, password = bootstrap.vault_local_account()
    router = Router(ip, user, password)
    cn = f"{DEVICE}.{DOMAIN}"

    section(f"device {DEVICE} ({ip}), certificate name {cn}")
    before = bootstrap.running_hash(DEVICE)
    stores_before = {s: store(router, s) for s in ("certificate", "sslkey")}
    log(f"running-config hash BEFORE: {before}")
    log(f"stores BEFORE: {stores_before}")

    try:
        with tempfile.TemporaryDirectory() as tmp:
            section("A1. key generated on the router over eAPI")
            ok, out = router.run(f"security pki key generate rsa 2048 {KEY}")
            log(f"ok={ok}\n{out}")
            verdicts["A1 key generated over eAPI"] = ok and KEY in store(router, "sslkey")

            section("A2. CSR generated on the router; is the PEM returned over eAPI?")
            ok, out = router.run(
                f"security pki certificate generate signing-request key {KEY} parameters "
                f"common-name {cn} subject-alternative-name ip {ip} dns {cn}")
            log(f"ok={ok}\n{out}")
            m = re.search(r"-----BEGIN CERTIFICATE REQUEST-----.+?-----END CERTIFICATE REQUEST-----", str(out), re.S)
            verdicts["A2 CSR text returned over eAPI"] = bool(m)
            if not m:
                raise RuntimeError("no CSR text returned; stopping here (the answer to A2 is no)")
            csr = m.group(0) + "\n"
            text = openssl("req", "-noout", "-text", data=csr)
            log("\n".join(l.strip() for l in text.splitlines()
                          if "Subject:" in l or "DNS:" in l or "IP Address:" in l))
            csr_pub = openssl("req", "-noout", "-pubkey", data=csr)

            section("A3. Vault signs it (executor AppRole, router-mgmt, 1 hour)")
            v = vault_client()
            data = v.secrets.pki.sign_certificate(
                name="router-mgmt", csr=csr, common_name=cn,
                extra_params={"ip_sans": ip, "ttl": "1h"}, mount_point="pki_int")["data"]
            v.logout()
            leaf, inter = data["certificate"].strip() + "\n", data["issuing_ca"].strip() + "\n"
            log(openssl("x509", "-noout", "-subject", "-issuer", "-serial", "-dates", "-ext",
                        "subjectAltName,extendedKeyUsage", data=leaf))
            verdicts["A3 Vault signed the router CSR"] = True

            section("B. install over eAPI: copy terminal: with input")
            for fname, pem in ((CRT, leaf), (INT, inter), (BUNDLE, leaf + inter)):
                try:
                    res = bootstrap.eapi(ip, user, password,
                                         [{"cmd": f"copy terminal: certificate:{fname}", "input": pem}], "text")
                    log(f"{fname}: ok {res}")
                except Exception as err:
                    log(f"{fname}: FAILED {err}")
            now = store(router, "certificate")
            log(f"certificate store now: {now}")
            verdicts["B certificate installed over eAPI"] = CRT in now and INT in now

            section("D. what EOS shows for the installed certificate")
            ok, shown = router.run(f"show management security ssl certificate {CRT}")
            log(shown)
            ok_k, key_shown = router.run(f"show management security ssl key {KEY}")
            log(key_shown)
            leaf_pub = openssl("x509", "-noout", "-pubkey", data=leaf)
            verdicts["D certificate matches the key made on the router (CSR public key)"] = (
                leaf_pub.strip() == csr_pub.strip() and "BEGIN PUBLIC KEY" in leaf_pub)
            verdicts["D EOS shows the subject and SANs"] = ok and cn in str(shown) and ip in str(shown)

            section("C1. profile with a 'chain certificate' line (committed, unused, then removed)")
            verdicts["C1 'chain certificate' profile valid"] = committed_profile_test(
                "CHK-CHAIN",
                f"   ssl profile CHK-CHAIN\n      tls versions 1.2 1.3\n"
                f"      certificate {CRT} key {KEY}\n      chain certificate {INT}")
            section("C2. profile with leaf + intermediate in one file (committed, unused, then removed)")
            verdicts["C2 bundle-file profile valid"] = committed_profile_test(
                "CHK-BUNDLE",
                f"   ssl profile CHK-BUNDLE\n      tls versions 1.2 1.3\n"
                f"      certificate {BUNDLE} key {KEY}")
    except Exception as err:
        log(f"STOPPED: {err}")
    finally:
        section("cleanup: remove any test profile still present, then delete the test files")
        for name in PROFILES:
            if profile_present(name):
                remove_profile(name)
        for s, fname in (("certificate", CRT), ("certificate", INT), ("certificate", BUNDLE), ("sslkey", KEY)):
            if fname in store(router, s):
                ok, out = router.run(f"delete {s}:{fname}")
                log(f"delete {s}:{fname}: ok={ok} {out if not ok else ''}")
        stores_after = {s: store(router, s) for s in ("certificate", "sslkey")}
        after = bootstrap.running_hash(DEVICE)
        log(f"stores AFTER:  {stores_after}")
        log(f"running-config hash AFTER:  {after}")
        sessions = bootstrap.cli(DEVICE, "show configuration sessions")
        left = [l.split()[0] for l in sessions.splitlines() if l.strip().startswith("chk-")]
        profiles_left = [n for n in PROFILES if profile_present(n)]
        log(f"test sessions left: {left or 'none'}; test profiles left: {profiles_left or 'none'}")
        clean = stores_after == stores_before and after == before and not left and not profiles_left
        verdicts[CLEAN] = clean

    OUT.write_text("\n".join(lines) + "\n")
    print(f"Wrote {OUT} ({len(lines)} lines)")
    for k, val in verdicts.items():
        print(f"  {'yes ' if val else 'NO  '} {k}")
    return 0 if verdicts.get(CLEAN) else 1


if __name__ == "__main__":
    sys.exit(main())
