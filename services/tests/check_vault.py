"""Prove Vault works, from the lab host over the management network.

Checks:
  - the API answers over TLS that verifies against the lab CA, and is unsealed
  - an unauthenticated read is refused
  - the executor and collector AppRoles log in and read only their own paths
  - a wrong secret ID is refused
  - the Kea CA (pki_kea, docs/02 §5.11) is its own CA, not the lab CA; the executor may get
    a client certificate from it and may not sign a Kea server's; the collector may do neither
  - the 802.1X CA (pki_8021x, docs/02 §5.16) is its own CA, neither the lab CA nor the Kea CA;
    the executor may sign a host's 802.1X certificate and may not sign a RADIUS server's; the
    collector may do neither
  - the audit log is being written
It also proves that hvac 1.0.x, the newest version nautobot-secrets-providers
allows, works with this Vault release (AppRole login + KV v2 read).

Reads credentials from vault-clients.env. Prints one line per check, never a
secret value, and exits non-zero if any check fails.

Usage (from the repo's top folder):
    uv run --with hvac==1.0.2 python services/tests/check_vault.py
"""

import subprocess
import sys
from importlib.metadata import version
from pathlib import Path

import hvac
import requests
from hvac.exceptions import Forbidden, InvalidRequest

ROOT = Path(__file__).resolve().parent.parent.parent
CONTAINER = "netops-vault-vault-1"
OWN = {
    "executor": ["lab/aaa/accounts/svc-executor", "lab/aaa/local", "lab/dns/mgmt-executor", "lab/dns/data-executor"],
    "collector": ["lab/aaa/accounts/svc-collector"],
}
NOT_OWN = {
    "executor": ["lab/aaa/accounts/svc-collector", "lab/aaa/accounts/svc-backup", "lab/aaa/accounts/svc-telemetry", "lab/aaa/tacacs", "lab/aaa/local-hash", "lab/dns/mgmt-xfr",
                 "lab/dns/data-xfr", "lab/dns/data-ddns-dc-srv-01", "lab/dns/data-ddns-dc-srv-02"],
    "collector": ["lab/aaa/accounts/svc-executor", "lab/aaa/accounts/svc-backup", "lab/aaa/accounts/svc-telemetry", "lab/aaa/local", "lab/ntp", "lab/dns/mgmt-executor",
                  "lab/dns/mgmt-xfr", "lab/dns/data-executor", "lab/dns/data-xfr",
                  "lab/dns/data-ddns-dc-srv-01", "lab/dns/data-ddns-dc-srv-02"],
}


def load_env():
    env = {}
    for line in (ROOT / "vault-clients.env").read_text().splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip()
    return env


def can_read(client, path):
    try:
        client.secrets.kv.v2.read_secret_version(path=path, mount_point="secret")
        return True
    except Forbidden:
        return False


def can_write(client, path, data):
    try:
        client.adapter.post(f"/v1/{path}", json=data)
        return True
    except Forbidden:
        return False


def policy_lets_in(client, path, data):
    """True if the policy lets the request through. A dummy CSR is then refused by the PKI
    itself (InvalidRequest), so nothing is ever signed by this check."""
    try:
        client.adapter.post(f"/v1/{path}", json=data)
        return True
    except Forbidden:
        return False
    except InvalidRequest:
        return True


def main():
    env = load_env()
    url, ca = env["VAULT_ADDR"], str(ROOT / env["VAULT_CACERT"])
    checks = []

    health = requests.get(f"{url}/v1/sys/health", verify=ca, timeout=5)
    checks.append(("TLS verifies against the lab CA; API answers", health.status_code in (200, 429, 501, 503), True))
    checks.append(("Vault is unsealed", health.json().get("sealed"), False))

    anon = requests.get(f"{url}/v1/secret/data/lab/ntp", verify=ca, timeout=5)
    checks.append(("unauthenticated read refused", anon.status_code in (400, 401, 403), True))

    for role in ("executor", "collector"):
        R = role.upper()
        client = hvac.Client(url=url, verify=ca, timeout=5)
        client.auth.approle.login(role_id=env[f"{R}_ROLE_ID"], secret_id=env[f"{R}_SECRET_ID"])
        checks.append((f"{role} AppRole logs in (hvac {version('hvac')})", client.is_authenticated(), True))
        for p in OWN[role]:
            checks.append((f"{role} may read secret/{p}", can_read(client, p), True))
        for p in NOT_OWN[role]:
            checks.append((f"{role} may not read secret/{p}", can_read(client, p), False))

    kea_ca = requests.get(f"{url}/v1/pki_kea/ca/pem", verify=ca, timeout=5)
    lab_ca = Path(ca).read_text()
    checks.append(("Kea CA (pki_kea) exists and is not the lab CA",
                   kea_ca.status_code == 200 and "BEGIN CERTIFICATE" in kea_ca.text
                   and kea_ca.text.strip() not in lab_ca, True))
    issue = {"common_name": "executor.kea.netops.internal", "ttl": "5m"}
    sign = {"csr": "x", "common_name": "dc-srv-01.mgmt.netops.internal"}
    for role in ("executor", "collector"):
        R = role.upper()
        client = hvac.Client(url=url, verify=ca, timeout=5)
        client.auth.approle.login(role_id=env[f"{R}_ROLE_ID"], secret_id=env[f"{R}_SECRET_ID"])
        may = "may" if role == "executor" else "may not"
        checks.append((f"{role} {may} get a Kea client certificate (pki_kea/issue/kea-executor)",
                       can_write(client, "pki_kea/issue/kea-executor", issue), role == "executor"))
        try:
            client.adapter.post("/v1/pki_kea/sign/kea-server", json=sign)
            signed = True
        except Forbidden:
            signed = False
        except InvalidRequest:   # allowed through, then refused for the dummy CSR: the policy let it in
            signed = True
        checks.append((f"{role} may not sign a Kea server certificate (pki_kea/sign/kea-server)", signed, False))

    dot1x_ca = requests.get(f"{url}/v1/pki_8021x/ca/pem", verify=ca, timeout=5)
    checks.append(("802.1X CA (pki_8021x) exists and is neither the lab CA nor the Kea CA",
                   dot1x_ca.status_code == 200 and "BEGIN CERTIFICATE" in dot1x_ca.text
                   and dot1x_ca.text.strip() not in lab_ca and dot1x_ca.text.strip() != kea_ca.text.strip(), True))
    host_csr = {"csr": "x", "common_name": "br1-host-01.netops.internal"}
    server_csr = {"csr": "x", "common_name": "radius-01.mgmt.netops.internal"}
    for role in ("executor", "collector"):
        R = role.upper()
        client = hvac.Client(url=url, verify=ca, timeout=5)
        client.auth.approle.login(role_id=env[f"{R}_ROLE_ID"], secret_id=env[f"{R}_SECRET_ID"])
        may = "may" if role == "executor" else "may not"
        checks.append((f"{role} {may} sign a host's 802.1X certificate (pki_8021x/sign/host-8021x)",
                       policy_lets_in(client, "pki_8021x/sign/host-8021x", host_csr), role == "executor"))
        checks.append((f"{role} may not sign a RADIUS server certificate (pki_int/sign/radius-server)",
                       policy_lets_in(client, "pki_int/sign/radius-server", server_csr), False))

    bad = hvac.Client(url=url, verify=ca, timeout=5)
    try:
        bad.auth.approle.login(role_id=env["EXECUTOR_ROLE_ID"], secret_id=env["EXECUTOR_SECRET_ID"] + "x")
        refused = False
    except (InvalidRequest, Forbidden):
        refused = True
    checks.append(("wrong secret ID refused", refused, True))

    audit = subprocess.run(
        ["docker", "exec", CONTAINER, "sh", "-c", "test -s /vault/logs/audit.log && wc -l < /vault/logs/audit.log"],
        capture_output=True, text=True,
    )
    checks.append((f"audit log is written ({audit.stdout.strip() or 0} lines)", audit.returncode == 0, True))

    failed = 0
    for name, got, want in checks:
        ok = got == want
        failed += not ok
        print(f"  {'PASS' if ok else 'FAIL'}  {name}")
    print(f"\n{'All checks passed.' if not failed else f'{failed} check(s) FAILED.'}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    try:
        main()
    except Exception as err:  # unreachable, sealed, missing env file
        print(f"  FAIL  {type(err).__name__}: {err}")
        sys.exit(1)
