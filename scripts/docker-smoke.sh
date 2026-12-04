#!/usr/bin/env bash
# Docker smoke test for Agent Hunter.
#
# Docker is NOT available in the dev sandbox, so this script is the
# runnable proof instead: it validates the compose file, builds the
# image, and runs the real train → hunt demo inside the container
# against the repo fixtures. Run from the repo root:
#
#   bash scripts/docker-smoke.sh
#
# Exit code is 0 only if every step passes.
set -euo pipefail

cd "$(dirname "$0")/.."

if ! command -v docker >/dev/null 2>&1; then
    echo "ERROR: docker is not installed or not on PATH" >&2
    exit 1
fi

# Prefer Compose v2 ("docker compose"), fall back to v1 ("docker-compose").
if docker compose version >/dev/null 2>&1; then
    COMPOSE="docker compose"
elif command -v docker-compose >/dev/null 2>&1; then
    COMPOSE="docker-compose"
else
    echo "ERROR: neither 'docker compose' nor 'docker-compose' is available" >&2
    exit 1
fi

echo "== 1. Validate docker-compose.yml =="
$COMPOSE config -q
echo "compose file OK"

echo "== 2. Build image =="
docker build -t agent-hunter:smoke .

WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT

echo "== 3. Train a baseline inside the container =="
docker run --rm \
    -v "$PWD/tests/fixtures:/fixtures:ro" \
    -v "$WORKDIR:/work" \
    agent-hunter:smoke \
    baseline train -i /fixtures/healthy.jsonl -a jsonl -o /work/model.json

echo "== 4. Hunt the malicious trace inside the container =="
# The hunt exits 1 when a critical alert fires — that IS the pass.
set +e
docker run --rm \
    -v "$PWD/tests/fixtures:/fixtures:ro" \
    -v "$WORKDIR:/work" \
    agent-hunter:smoke \
    hunt -i /fixtures/malicious_trace.jsonl -a jsonl -b /work/model.json --fail-on critical
HUNT_EXIT=$?
set -e
if [ "$HUNT_EXIT" -ne 1 ]; then
    echo "ERROR: expected hunt to exit 1 (critical alert), got $HUNT_EXIT" >&2
    exit 1
fi

echo "== 5. Version check inside the container =="
docker run --rm agent-hunter:smoke version

echo "Docker smoke test PASSED"
