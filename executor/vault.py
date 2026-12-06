"""The executor's Vault access: one AppRole, logged in per use, logged out after.

Policy `executor` (services/vault/policies/executor.hcl) allows exactly:
  - read the local account and svc-executor (design doc §4.8)
  - sign router management certificates with pki_int role router-mgmt (§4.2, §4.13)
  - sign the branch hosts' 802.1X certificates with pki_8021x role host-8021x (§5.16, R4)
  - get a short-lived Kea client certificate (pki_kea role kea-executor, §5.11)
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


def sign_host_csr(csr_pem: str, common_name: str, ttl: str | None = None) -> tuple[str, str]:
    """Sign a CSR made on a branch host for 802.1X EAP-TLS (docs/02 §5.16, R4). Returns
    (certificate, issuing CA), both PEM: the CA is the 802.1X CA, not the lab root. The role
    allows only br<N>-host-01.netops.internal, client auth, at most 30 days (its own TTL by
    default; check_radius.py asks for less for its throwaway test certificates)."""
    extra = {"ttl": ttl} if ttl else {}
    with executor_client() as client:
        data = client.secrets.pki.sign_certificate(
            name="host-8021x", csr=csr_pem, common_name=common_name,
            extra_params=extra, mount_point="pki_8021x")["data"]
    return data["certificate"], data["issuing_ca"]


def ca_pem(mount: str) -> str:
    """A PKI mount's CA certificate (PEM) from Vault's public endpoint, over TLS checked against
    the lab root. No token: a CA certificate is public (e.g. pki_8021x, the 802.1X CA)."""
    import requests
    env = _client_env()
    r = requests.get(f"{env['VAULT_ADDR']}/v1/{mount}/ca/pem", verify=str(ROOT / env["VAULT_CACERT"]), timeout=10)
    r.raise_for_status()
    if "BEGIN CERTIFICATE" not in r.text:
        raise ValueError(f"{mount}: Vault returned no CA certificate")
    return r.text
