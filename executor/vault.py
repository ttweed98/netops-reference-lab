"""The executor's Vault access: one AppRole, logged in per use, logged out after.

Policy `executor` (services/vault/policies/executor.hcl) allows exactly:
  - read the local account and svc-executor (design doc §4.8)
  - sign router management certificates with pki_int role router-mgmt (§4.2, §4.13)
Every read and every signature is in Vault's audit log.
"""

from contextlib import contextmanager
from pathlib import Path

import hvac

ROOT = Path(__file__).resolve().parent.parent
CLIENT_ENV = ROOT / "vault-clients.env"  # written by services/vault/issue-host-approles.sh (git-ignored)


def _client_env() -> dict:
    env = {}
    for line in CLIENT_ENV.read_text().splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip()
    return env


@contextmanager
def executor_client():
    env = _client_env()
    client = hvac.Client(url=env["VAULT_ADDR"], verify=str(ROOT / env["VAULT_CACERT"]), timeout=10)
    client.auth.approle.login(role_id=env["EXECUTOR_ROLE_ID"], secret_id=env["EXECUTOR_SECRET_ID"])
    try:
        yield client
    finally:
        client.logout()


def read_secret(path: str) -> dict:
    with executor_client() as client:
        return client.secrets.kv.v2.read_secret_version(path=path, mount_point="secret")["data"]["data"]


def sign_router_csr(csr_pem: str, common_name: str, ip: str) -> tuple[str, str]:
    """Sign a CSR made on the router. Returns (certificate, issuing intermediate), both PEM.
    The role's own TTL applies (30 days); the role refuses names outside *.mgmt.netops.internal."""
    with executor_client() as client:
        data = client.secrets.pki.sign_certificate(
            name="router-mgmt", csr=csr_pem, common_name=common_name,
            extra_params={"ip_sans": ip}, mount_point="pki_int")["data"]
    return data["certificate"], data["issuing_ca"]
