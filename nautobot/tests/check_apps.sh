#!/bin/sh
# Prove the custom Nautobot image: apps loaded, Golden Config settings as
# designed, the worker on netops-mgmt, and a Vault-backed Secret resolving.
# Run from the repo's top folder:  sh nautobot/tests/check_apps.sh
# Prints one line per check, never a secret value.
set -u
W=netops-nautobot-nautobot-1
fail=0
check() { if [ "$2" = "$3" ]; then echo "  PASS  $1"; else echo "  FAIL  $1 (got: $2)"; fail=$((fail+1)); fi; }

py() { docker exec "$W" nautobot-server shell -c "$1" 2>/dev/null | tail -1; }

check "web container healthy" "$(docker inspect -f '{{.State.Health.Status}}' "$W")" healthy
check "worker healthy" "$(docker inspect -f '{{.State.Health.Status}}' netops-nautobot-celery-worker-1)" healthy
check "worker on netops-mgmt at 10.255.100.11" \
    "$(docker inspect -f '{{(index .NetworkSettings.Networks "netops-mgmt").IPAddress}}' netops-nautobot-celery-worker-1)" 10.255.100.11

check "apps loaded" "$(py 'from django.conf import settings; print(",".join(settings.PLUGINS))')" \
    "nautobot_plugin_nornir,nautobot_golden_config,nautobot_secrets_providers,nautobot_dns_models,nautobot_bgp_models"
check "Golden Config deploy off, plans on (docs/07 M12), postprocessing on" \
    "$(py 'from django.conf import settings as s; c=s.PLUGINS_CONFIG["nautobot_golden_config"]; print(c["enable_deploy"],c["enable_plan"], c["enable_postprocessing"])')" \
    "False True True"
check "installed versions" \
    "$(py 'from importlib.metadata import version as v; print(v("nautobot"), v("nautobot-golden-config"), v("nautobot-plugin-nornir"), v("nautobot-secrets-providers"), v("nautobot-dns-models"), v("nautobot-bgp-models"), v("hvac"))')" \
    "3.2.10 3.1.0 3.4.0 4.1.0 3.0.0 3.1.1 1.0.2"
check "no unapplied database migrations (incl. BGP Models tables)" \
    "$(py 'from django.db import connection; from django.db.migrations.executor import MigrationExecutor as M; e=M(connection); print(len(e.migration_plan(e.loader.graph.leaf_nodes())))')" \
    0

# A temporary Secret pointing at Vault; resolve the (non-secret) username field, then delete it.
check "Vault-backed Secret resolves through AppRole + TLS" "$(py '
from nautobot.extras.models import Secret
s, _ = Secret.objects.get_or_create(name="check-vault-github-username", defaults={"provider": "hashicorp-vault", "parameters": {"path": "lab/git/github", "key": "username"}})
try:
    print(s.get_value())
finally:
    s.delete()
')" ttweed98

echo
[ "$fail" -eq 0 ] && echo "All checks passed." || { echo "$fail check(s) FAILED."; exit 1; }
