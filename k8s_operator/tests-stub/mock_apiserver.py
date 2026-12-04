#!/usr/bin/env python3
"""Tiny mock Kubernetes API server for operator smoke tests.

TEST-ONLY — not shipped in the operator image (the Dockerfile copies
only k8s_operator/controller + k8s_operator/crds) and not part of the
kustomize resources. Serves just enough of the API for the controller
--once run: list/get AgentHunterScan CRs, get ConfigMaps and
AgentHunterPolicy CRs, and accept status PUTs (which it records to a
JSON-lines status log for the smoke script to assert on).

Seeded with three scans in namespace "default":
  * demo-scan    — trace from ConfigMap "demo-trace" (the repo's
                   malicious_trace.jsonl fixture), NO baseline ->
                   alerts fire low-confidence; expects 1 critical
                   alert, phase Failed with failOn critical.
  * healthy-scan — traceInline from healthy.jsonl WITH a baseline
                   trained on that same trace (ConfigMap
                   "demo-baseline") -> no alerts, phase Succeeded.
  * policy-scan  — same malicious trace, WITH Policy "strict-policy"
                   (enforcement on, blockOn critical/high) -> the
                   critical alert blocks session "evil": phase Failed
                   and blockedSessions ["evil"].

No auth, plain HTTP. Usage:
  python3 k8s_operator/tests-stub/mock_apiserver.py \
      --port 18080 --status-log /tmp/mock-status.jsonl
"""

from __future__ import annotations

import argparse
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, cast
from urllib.parse import parse_qs, urlparse

REPO_ROOT = Path(__file__).resolve().parents[2]
NAMESPACE = "default"


def _read_fixture(name: str) -> str:
    return (REPO_ROOT / "tests" / "fixtures" / name).read_text(encoding="utf-8")


def build_seed() -> dict[str, Any]:
    import tempfile

    from agenthunter.adapters.jsonl_adapter import JsonlAdapter
    from agenthunter.engine.baseline import Baseline

    healthy_text = _read_fixture("healthy.jsonl")
    lines = [
        json.loads(line)
        for line in healthy_text.splitlines()
        if line.strip()
    ]
    events = list(JsonlAdapter().parse({"lines": lines}))
    with tempfile.TemporaryDirectory(prefix="mock-baseline-") as tmp:
        baseline_path = Baseline().train(events).save(f"{tmp}/baseline.json")
        baseline_json = Path(baseline_path).read_text(encoding="utf-8")
    scans = [
        {
            "apiVersion": "agenthunter.io/v1alpha1",
            "kind": "AgentHunterScan",
            "metadata": {
                "name": "demo-scan",
                "namespace": NAMESPACE,
                "generation": 1,
                "resourceVersion": "1",
            },
            "spec": {
                "traceConfigMap": "demo-trace",
                "adapter": "jsonl",
                "failOn": "critical",
            },
        },
        {
            "apiVersion": "agenthunter.io/v1alpha1",
            "kind": "AgentHunterScan",
            "metadata": {
                "name": "healthy-scan",
                "namespace": NAMESPACE,
                "generation": 1,
                "resourceVersion": "2",
            },
            "spec": {
                "traceInline": healthy_text,
                "baselineConfigMap": "demo-baseline",
                "adapter": "jsonl",
                "failOn": "critical",
            },
        },
        {
            "apiVersion": "agenthunter.io/v1alpha1",
            "kind": "AgentHunterScan",
            "metadata": {
                "name": "policy-scan",
                "namespace": NAMESPACE,
                "generation": 1,
                "resourceVersion": "3",
            },
            "spec": {
                "traceConfigMap": "demo-trace",
                "policyRef": "strict-policy",
                "adapter": "jsonl",
                "failOn": "critical",
            },
        },
    ]
    policies = {
        "strict-policy": {
            "apiVersion": "agenthunter.io/v1alpha1",
            "kind": "AgentHunterPolicy",
            "metadata": {"name": "strict-policy", "namespace": NAMESPACE},
            "spec": {
                "enforcement": {"enabled": True, "blockOn": ["critical", "high"]},
                "budget": {"maxTokensPerSession": 100000},
            },
        },
    }
    configmaps = {
        "demo-trace": {
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "demo-trace", "namespace": NAMESPACE},
            "data": {"trace.jsonl": _read_fixture("malicious_trace.jsonl")},
        },
        "demo-baseline": {
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "demo-baseline", "namespace": NAMESPACE},
            "data": {"baseline.json": baseline_json},
        },
    }
    return {"scans": scans, "configmaps": configmaps, "policies": policies}


class MockApiServer(ThreadingHTTPServer):
    """HTTP server carrying the seed data and the status log path."""

    seed: dict[str, Any]
    status_log: str


class MockApiHandler(BaseHTTPRequestHandler):
    server_version = "MockKubernetes/1.0"
    protocol_version = "HTTP/1.1"

    @property
    def api_server(self) -> MockApiServer:
        return cast(MockApiServer, self.server)

    def log_message(self, *args: Any) -> None:  # keep test output quiet
        pass

    def _send_json(self, payload: dict[str, Any], status: int = 200) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _not_found(self, what: str) -> None:
        self._send_json({"code": 404, "message": f"{what} not found"}, status=404)

    def _parts(self) -> list[str]:
        return [p for p in urlparse(self.path).path.split("/") if p]

    def do_GET(self) -> None:  # noqa: N802 - http.server naming
        parts = self._parts()
        seed = self.api_server.seed
        # /apis/agenthunter.io/v1alpha1/namespaces/{ns}/agenthunterscans
        if (
            len(parts) == 6
            and parts[0] == "apis"
            and parts[1] == "agenthunter.io"
            and parts[3] == "namespaces"
            and parts[5] == "agenthunterscans"
        ):
            if parse_qs(urlparse(self.path).query).get("watch") == ["true"]:
                events = b"".join(
                    json.dumps({"type": "ADDED", "object": s}).encode() + b"\n"
                    for s in seed["scans"]
                )
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(events)))
                self.end_headers()
                self.wfile.write(events)
                return
            self._send_json(
                {
                    "apiVersion": "agenthunter.io/v1alpha1",
                    "kind": "AgentHunterScanList",
                    "metadata": {"resourceVersion": "3"},
                    "items": seed["scans"],
                }
            )
            return
        # /apis/agenthunter.io/v1alpha1/namespaces/{ns}/agenthunterscans/{name}
        if (
            len(parts) == 7
            and parts[0] == "apis"
            and parts[1] == "agenthunter.io"
            and parts[3] == "namespaces"
            and parts[5] == "agenthunterscans"
        ):
            scan = next(
                (s for s in seed["scans"] if s["metadata"]["name"] == parts[6]),
                None,
            )
            if scan is None:
                self._not_found(f"scan {parts[6]}")
                return
            self._send_json(scan)
            return
        # /api/v1/namespaces/{ns}/configmaps/{name}
        if (
            len(parts) == 6
            and parts[0] == "api"
            and parts[1] == "v1"
            and parts[2] == "namespaces"
            and parts[4] == "configmaps"
        ):
            configmap = seed["configmaps"].get(parts[5])
            if configmap is None:
                self._not_found(f"configmap {parts[5]}")
                return
            self._send_json(configmap)
            return
        # /apis/.../agenthunterpolicies/{name}
        if (
            len(parts) == 7
            and parts[0] == "apis"
            and parts[1] == "agenthunter.io"
            and parts[3] == "namespaces"
            and parts[5] == "agenthunterpolicies"
        ):
            policy = seed["policies"].get(parts[6])
            if policy is None:
                self._not_found(f"policy {parts[6]}")
                return
            self._send_json(policy)
            return
        self._not_found(f"route {self.path}")

    def do_PUT(self) -> None:  # noqa: N802 - http.server naming
        parts = self._parts()
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8"))
        # .../agenthunterscans/{name}/status
        if (
            len(parts) == 8
            and parts[0] == "apis"
            and parts[1] == "agenthunter.io"
            and parts[3] == "namespaces"
            and parts[5] == "agenthunterscans"
            and parts[7] == "status"
        ):
            record = {"name": parts[6], "status": body.get("status", {})}
            with open(self.api_server.status_log, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(record) + "\n")
            self._send_json(body)
            return
        self._not_found(f"route {self.path}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=18080)
    parser.add_argument("--status-log", required=True)
    args = parser.parse_args(argv)
    Path(args.status_log).write_text("", encoding="utf-8")
    server = MockApiServer(("127.0.0.1", args.port), MockApiHandler)
    server.seed = build_seed()
    server.status_log = args.status_log
    print(
        f"mock Kubernetes API on http://127.0.0.1:{args.port} "
        f"(status log: {args.status_log})",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
