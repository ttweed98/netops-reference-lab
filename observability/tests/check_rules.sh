#!/bin/sh
# Prometheus rules: syntax and unit tests with promtool from the pinned Prometheus image (docs/07 step f,
# F6, and step h's alerts; the same commands run in CI), then, with --reload, Prometheus is told to read them again (SIGHUP)
# and asked which rule groups it loaded.
#
#   sh observability/tests/check_rules.sh            check config, check rules, test rules (read-only)
#   sh observability/tests/check_rules.sh --reload   the same, then SIGHUP Prometheus and read /api/v1/rules
#
# The rules folder is a directory mount (observability/compose.yaml), so a new file appears inside the
# running container; prometheus.yml is a single-file mount and needs a recreate instead (docs/07 §14).
# Writes rules-check-<time>.txt to Downloads.
set -u
TOP="$(cd "$(dirname "$0")/../.." && pwd)"
IMAGE=prom/prometheus:v3.13.5@sha256:aafa9d694e6a883c02db516d9f6e5b84e14195f49a2a6456a4cca815edda72b9
OUT=/mnt/c/Users/tonyt/Downloads/rules-check-$(date -u +%Y%m%dT%H%M%SZ).txt
PROMTOOL="docker run --rm --entrypoint promtool -v $TOP/observability/prometheus:/etc/prometheus:ro $IMAGE"
fail=0
{
    echo "rules check $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "== promtool check config"; $PROMTOOL check config /etc/prometheus/prometheus.yml || fail=1
    echo "== promtool check rules"; $PROMTOOL check rules /etc/prometheus/rules/evidence.yml /etc/prometheus/rules/alerts.yml || fail=1
    echo "== promtool test rules"; $PROMTOOL test rules /etc/prometheus/tests/evidence_test.yml /etc/prometheus/tests/alerts_test.yml || fail=1
    if [ "${1:-}" = "--reload" ] && [ $fail -eq 0 ]; then
        echo "== reload (SIGHUP)"
        (cd "$TOP/observability" && docker compose kill -s SIGHUP prometheus) || fail=1
        sleep 20   # one evaluation interval (15 s) and a margin
        curl -s http://127.0.0.1:9090/api/v1/rules | python3 -c 'import json, sys
groups = json.load(sys.stdin)["data"]["groups"]
names = [g["name"] for g in groups]
rules = [r for g in groups for r in g["rules"]]
bad = [(r["name"], r.get("lastError")) for r in rules if r.get("health") != "ok"]
print("groups:", names, "rules:", len(rules), "not ok:", bad)
sys.exit(0 if {"netops_evidence", "netops_alerts"} <= set(names) and not bad else 1)' || fail=1
        echo "== evidence rows by check and state"
        curl -s -G http://127.0.0.1:9090/api/v1/query --data-urlencode 'query=count by (check) (netops_evidence == 0)' \
            | python3 -c 'import json,sys; print("green:", {r["metric"]["check"]: r["value"][1] for r in json.load(sys.stdin)["data"]["result"]})'
        curl -s -G http://127.0.0.1:9090/api/v1/query --data-urlencode 'query=netops_evidence > 0' \
            | python3 -c 'import json,sys; [print("NOT GREEN", r["metric"], r["value"][1]) for r in json.load(sys.stdin)["data"]["result"]]'
        echo "== alerts active (pending or firing)"
        curl -s http://127.0.0.1:9090/api/v1/alerts \
            | python3 -c 'import json,sys; a=json.load(sys.stdin)["data"]["alerts"]; [print(x["state"], x["labels"]) for x in a]; print(len(a), "active")'
    fi
    echo
    [ $fail -eq 0 ] && echo "Result: PASS" || echo "Result: FAIL"
} 2>&1 | tee "$OUT"
echo "Wrote $OUT"
grep -q "^Result: PASS" "$OUT"
