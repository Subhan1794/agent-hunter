#!/usr/bin/env bash
# Operator smoke test for Agent Hunter.
#
# Docker is NOT available in the dev sandbox, so this script is the
# runnable proof instead: it validates every operator YAML, proves the
# controller imports (including the stdlib `operator` name-collision
# shim), and runs the controller --once against the mock Kubernetes
# API stub, asserting the seeded scans land in the expected phases.
# Run from the repo root:
#
#   bash scripts/operator-smoke.sh
#
# Exit code is 0 only if every step passes. No live cluster and no
# Docker are required.
set -euo pipefail

cd "$(dirname "$0")/.."

PY=".venv/bin/python"

echo "== 1. Validate operator YAMLs parse =="
$PY - <<'EOF'
import sys
import yaml
from pathlib import Path

files = [
    "operator/crds/agenthunterscan.yaml",
    "operator/crds/agenthunterpolicy.yaml",
    "operator/deploy/rbac.yaml",
    "operator/deploy/deployment.yaml",
    "operator/deploy/kustomization.yaml",
]
for name in files:
    docs = list(yaml.safe_load_all(Path(name).read_text(encoding="utf-8")))
    docs = [d for d in docs if d is not None]
    kinds = [d.get("kind") for d in docs]
    print(f"  {name}: {len(docs)} doc(s), kinds={kinds}")
    assert docs, f"{name} parsed to no documents"
print("YAML parse OK")
EOF

echo "== 2. Controller imports (stdlib operator shim) =="
$PY -c "import operator.controller.controller; print('  controller import OK')"
$PY -c "
import operator.controller.controller  # noqa: F401  (import order matters)
from operator import attrgetter, itemgetter
from types import SimpleNamespace
assert attrgetter('x')(SimpleNamespace(x=42)) == 42
assert itemgetter(0)([7]) == 7
print('  stdlib operator names still work after importing our package')
"

echo "== 3. Controller --once against the mock API server =="
WORKDIR="$(mktemp -d)"
STATUS_LOG="$WORKDIR/status.jsonl"
trap 'kill ${MOCK_PID:-} 2>/dev/null || true; rm -rf "$WORKDIR"' EXIT

$PY operator/tests-stub/mock_apiserver.py --port 18080 --status-log "$STATUS_LOG" > "$WORKDIR/mock.log" 2>&1 &
MOCK_PID=$!
# Wait for the stub to listen (max 10s).
for _ in $(seq 1 20); do
    if $PY -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:18080/apis/agenthunter.io/v1alpha1/namespaces/default/agenthunterscans', timeout=1)" 2>/dev/null; then
        break
    fi
    sleep 0.5
done

$PY -m operator.controller.controller \
    --once \
    --api-server http://127.0.0.1:18080 \
    --namespace default \
    --log-level INFO

echo "== 4. Assert seeded scans reached the expected phases =="
$PY - "$STATUS_LOG" <<'EOF'
import json
import sys

status_log = sys.argv[1]
final = {}
for line in open(status_log, encoding="utf-8"):
    if not line.strip():
        continue
    record = json.loads(line)
    final[record["name"]] = record["status"]

print(f"  status writes: {json.dumps(final, indent=2)}")
demo = final.get("demo-scan", {})
healthy = final.get("healthy-scan", {})
policy = final.get("policy-scan", {})
assert demo.get("phase") == "Failed", f"demo-scan should be Failed, got {demo}"
assert demo.get("alertsFound", 0) > 0, "demo-scan should have alerts"
assert healthy.get("phase") == "Succeeded", f"healthy-scan should be Succeeded, got {healthy}"
assert healthy.get("alertsFound", -1) == 0, "healthy-scan should have 0 alerts"
assert policy.get("phase") == "Failed", f"policy-scan should be Failed, got {policy}"
assert policy.get("alertsFound", 0) > 0, "policy-scan should have alerts"
assert policy.get("blockedSessions") == ["evil"], (
    "policy-scan should block session 'evil' under the strict policy, "
    f"got {policy.get('blockedSessions')}"
)
print("  demo-scan Failed with alerts; healthy-scan Succeeded with 0 alerts")
print("  policy-scan Failed with alerts and blocked session 'evil'")
EOF

echo "Operator smoke test PASSED"
