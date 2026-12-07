"""The collector's Vault access: its own AppRole (`collector`, bound to the lab host), logged in
per use and out after. Policy services/vault/policies/collector.hcl allows exactly:
  - read the svc-collector account
  - issue a 1-hour client certificate from the Kea CA, role kea-collector (docs/02 §5.5, I4)
"""

from contextlib import contextmanager

import hvac

from executor.vault import ROOT, _client_env

KEA_ROLE = "kea-collector"
KEA_CN = "collector.kea.netops.internal"


@contextmanager
def collector_client():
    env = _client_env()
    client = hvac.Client(url=env["VAULT_ADDR"], verify=str(ROOT / env["VAULT_CACERT"]), timeout=10)
    client.auth.approle.login(role_id=env["COLLECTOR_ROLE_ID"], secret_id=env["COLLECTOR_SECRET_ID"])
    try:
        yield client
    finally:
        client.logout()


def kea_client_certificate() -> dict:
    """{"certificate", "private_key", "issuing_ca"}: a client certificate the Kea servers accept,
    valid 1 hour. The key exists only in this process and a temporary file while it runs."""
    with collector_client() as client:
        data = client.secrets.pki.generate_certificate(
            name=KEA_ROLE, common_name=KEA_CN, mount_point="pki_kea")["data"]
    return {k: data[k] for k in ("certificate", "private_key", "issuing_ca")}
