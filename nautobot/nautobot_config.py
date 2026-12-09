"""Nautobot configuration for the NetOps Reference Lab.

Nautobot's defaults (nautobot.core.settings) already read everything in .env:
database, Redis, secret key, allowed hosts. This file adds the apps.

Design doc: docs/02-phase4-5-design.md, §4.1 (apps) and §4.2 (Vault);
BGP Models: docs/03-bgp-design.md, decision D1.
"""

import os

from nautobot.core.settings import *  # noqa: F401,F403

# Don't send anonymous usage data from the lab.
INSTALLATION_METRICS_ENABLED = False

PLUGINS = [
    "nautobot_plugin_nornir",
    "nautobot_golden_config",
    "nautobot_secrets_providers",
    "nautobot_dns_models",
    # BGP intent: ASNs, routing instances, peer groups, peerings (D1).
    "nautobot_bgp_models",
]

PLUGINS_CONFIG = {
    "nautobot_plugin_nornir": {
        "nornir_settings": {
            # Device logins come from each device's Secrets Group, which
            # points at Vault (svc-collector for backups, design doc §4.8).
            "credentials": "nautobot_plugin_nornir.plugins.credentials.nautobot_secrets.CredentialsNautobotSecrets",
            "runner": {"plugin": "threaded", "options": {"num_workers": 10}},
        },
        "use_config_context": {"secrets": False, "connection_options": True},
        "connection_options": {
            # NAPALM's EOS driver talks to eAPI over HTTPS (in VRF MGMT).
            "napalm": {"extras": {"optional_args": {"transport": "https"}}},
        },
    },
    "nautobot_golden_config": {
        "enable_intended": True,
        "enable_backup": True,
        "enable_compliance": True,
        "enable_sotagg": True,
        # Nautobot never changes the network: deploy stays with the Executor.
        # Plans are on (docs/07 M12, J2): a person generates and approves a plan
        # here, and the orchestrator pushes it; Golden Config's deploy stays off.
        "enable_plan": True,
        "enable_deploy": False,
        # render_secrets (the default postprocessing step) resolves secret
        # references through Vault at request time; intended configs in Git
        # hold references only.
        "enable_postprocessing": True,
        "jinja_env": {
            "undefined": "jinja2.StrictUndefined",
            "trim_blocks": True,
            "lstrip_blocks": False,
        },
    },
    "nautobot_secrets_providers": {
        "hashicorp_vault": {
            "url": os.getenv("NAUTOBOT_VAULT_URL", "https://10.255.100.51:8200"),
            "auth_method": "approle",
            "role_id": os.getenv("NAUTOBOT_VAULT_ROLE_ID", ""),
            "secret_id": os.getenv("NAUTOBOT_VAULT_SECRET_ID", ""),
            "ca_cert": "/opt/nautobot/vault-ca.pem",
            "default_mount_point": "secret",
            "kv_version": "v2",
        },
    },
}
