"""Prove the lab intermediate CA in Vault issues router management certificates correctly.

Checks:
  - the executor AppRole can sign a router CSR (CN and SANs under mgmt.netops.internal + IP)
  - the certificate chains to the lab root CA through the Vault intermediate
  - it carries server auth (eAPI, gNMI) and client auth (mutual TLS to the syslog
    receivers, docs/05-syslog-design.md), and is valid for at most 30 days
  - a CSR for a name outside mgmt.netops.internal is refused
  - the collector AppRole may not sign at all
  - the executor may not use the syslog receivers' role
The test key and CSR are generated here and discarded; nothing is written to Vault.

Usage (from the repo's top folder):
    uv run --with hvac==1.0.2 python services/tests/check_pki.py
"""

import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import hvac
from hvac.exceptions import Forbidden, InvalidRequest

ROOT = Path(__file__).resolve().parent.parent.parent
CA = ROOT / "services" / "vault" / "tls" / "ca.pem"
failed = 0


def report(name, ok, detail=""):
    global failed
    failed += not ok
    print(f"  {'PASS' if ok else 'FAIL'}  {name}{f' ({detail})' if detail and not ok else ''}")


def env():
    out = {}
    for line in (ROOT / "vault-clients.env").read_text().splitlines():
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def make_csr(tmp, cn, ip):
    key, csr = Path(tmp, "t.key"), Path(tmp, "t.csr")
    subprocess.run(
        ["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", csr,
         "-subj", f"/CN={cn}", "-addext", f"subjectAltName=DNS:{cn},IP:{ip}"],
        check=True, capture_output=True,
    )
    return csr.read_text()


def client(e, role):
    c = hvac.Client(url=e["VAULT_ADDR"], verify=str(ROOT / e["VAULT_CACERT"]), timeout=10)
    c.auth.approle.login(role_id=e[f"{role}_ROLE_ID"], secret_id=e[f"{role}_SECRET_ID"])
    return c


def main():
    e = env()
    ex = client(e, "EXECUTOR")
    with tempfile.TemporaryDirectory() as tmp:
        cn = "chk-rtr.mgmt.netops.internal"
        resp = ex.secrets.pki.sign_certificate(
            name="router-mgmt", csr=make_csr(tmp, cn, "10.255.9.9"), common_name=cn, mount_point="pki_int"
        )["data"]
        report("executor signs a router CSR", bool(resp.get("certificate")))

        cert, chain = Path(tmp, "leaf.pem"), Path(tmp, "chain.pem")
        cert.write_text(resp["certificate"])
        chain.write_text("\n".join(resp.get("ca_chain") or [resp["issuing_ca"]]))
        v = subprocess.run(["openssl", "verify", "-CAfile", CA, "-untrusted", chain, cert], capture_output=True, text=True)
        report("chains to the lab root CA via the Vault intermediate", v.returncode == 0, v.stdout + v.stderr)

        text = subprocess.run(["openssl", "x509", "-in", cert, "-noout", "-text"], capture_output=True, text=True).stdout
        report("SANs: DNS name and management IP", f"DNS:{cn}" in text and "IP Address:10.255.9.9" in text)
        report("server and client auth (mutual TLS)",
               "TLS Web Server Authentication" in text and "TLS Web Client Authentication" in text)
        end = subprocess.run(["openssl", "x509", "-in", cert, "-noout", "-enddate"], capture_output=True, text=True).stdout
        days = (datetime.strptime(end.strip().split("=", 1)[1], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                - datetime.now(timezone.utc)).days
        report(f"valid for at most 30 days ({days} days)", days <= 30)

        try:
            ex.secrets.pki.sign_certificate(
                name="router-mgmt", csr=make_csr(tmp, "evil.example.com", "10.255.9.9"),
                common_name="evil.example.com", mount_point="pki_int",
            )
            report("refuses a name outside mgmt.netops.internal", False, "signed")
        except (InvalidRequest, Forbidden):
            report("refuses a name outside mgmt.netops.internal", True)

        try:
            client(e, "COLLECTOR").secrets.pki.sign_certificate(
                name="router-mgmt", csr=make_csr(tmp, cn, "10.255.9.9"), common_name=cn, mount_point="pki_int"
            )
            report("collector may not sign", False, "signed")
        except Forbidden:
            report("collector may not sign", True)

        try:
            ex.secrets.pki.sign_certificate(
                name="syslog-server", csr=make_csr(tmp, "syslog-01.mgmt.netops.internal", "10.255.100.71"),
                common_name="syslog-01.mgmt.netops.internal", mount_point="pki_int",
            )
            report("executor may not sign as a syslog receiver", False, "signed")
        except Forbidden:
            report("executor may not sign as a syslog receiver", True)

    print(f"\n{'All checks passed.' if not failed else f'{failed} check(s) FAILED.'}")
    return 1 if failed else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as err:
        print(f"  FAIL  {type(err).__name__}: {err}")
        sys.exit(1)
