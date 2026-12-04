"""v0.5.0 operator reconcile tests (k8s_operator/controller/controller.py).

Runs the real AgentHunterController --once logic against the mock
Kubernetes API server (k8s_operator/tests-stub/mock_apiserver.py) on an
ephemeral port: a malicious scan fails with alerts, a healthy scan
with a trained baseline succeeds with 0 alerts, a policy scan with
enforcement on records blocked sessions, a scan with no trace source
fails with a clear error, and schedule-based re-runs honour cron_due.
"""

from __future__ import annotations

import importlib.util
import json
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from k8s_operator.controller.controller import (
    AgentHunterController,
    K8sClient,
    main,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
OPERATOR_ROOT = REPO_ROOT / "k8s_operator"
FIXTURES = REPO_ROOT / "tests" / "fixtures"


def _load_mock_module() -> Any:
    spec = importlib.util.spec_from_file_location(
        "mock_apiserver", OPERATOR_ROOT / "tests-stub" / "mock_apiserver.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _rfc3339(when: datetime) -> str:
    return when.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _final_statuses(log: Path) -> dict[str, dict[str, Any]]:
    """Last status PUT per scan name, from the mock's status log."""
    final: dict[str, dict[str, Any]] = {}
    if not log.exists():
        return final
    for line in log.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        record = json.loads(line)
        final[record["name"]] = record["status"]
    return final


@pytest.fixture(scope="module")
def mock_api(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    """Mock API server (module-scoped: build_seed trains a baseline)."""
    module = _load_mock_module()
    server = module.MockApiServer(("127.0.0.1", 0), module.MockApiHandler)
    server.seed = module.build_seed()
    log = tmp_path_factory.mktemp("mock-api") / "status.jsonl"
    log.write_text("", encoding="utf-8")
    server.status_log = str(log)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield {
            "server": server,
            "port": server.server_address[1],
            "log": log,
        }
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture
def controller(mock_api: dict[str, Any]) -> AgentHunterController:
    client = K8sClient(
        api_server=f"http://127.0.0.1:{mock_api['port']}", token="test-token"
    )
    return AgentHunterController(client, "default")


@pytest.fixture
def status_log(
    mock_api: dict[str, Any], tmp_path: Path
) -> Path:
    """Fresh status log per test (the mock reads the path per PUT)."""
    log = tmp_path / "status.jsonl"
    log.write_text("", encoding="utf-8")
    mock_api["server"].status_log = str(log)
    return log


@pytest.fixture
def fresh_seed(mock_api: dict[str, Any]) -> Any:
    """Restore the seeded scan list after a test that mutates it."""
    saved = list(mock_api["server"].seed["scans"])
    yield
    mock_api["server"].seed["scans"] = saved


def _healthy_scan(name: str, **extra: Any) -> dict[str, Any]:
    healthy_text = (FIXTURES / "healthy.jsonl").read_text(encoding="utf-8")
    spec: dict[str, Any] = {
        "traceInline": healthy_text,
        "baselineConfigMap": "demo-baseline",
        "adapter": "jsonl",
        "failOn": "critical",
    }
    spec.update(extra)
    return {
        "apiVersion": "agenthunter.io/v1alpha1",
        "kind": "AgentHunterScan",
        "metadata": {"name": name, "namespace": "default", "generation": 1},
        "spec": spec,
    }


def test_once_end_to_end(
    controller: AgentHunterController, status_log: Path
) -> None:
    outcomes = controller.run_once()
    assert ("demo-scan", "Failed") in outcomes
    assert ("healthy-scan", "Succeeded") in outcomes
    assert ("policy-scan", "Failed") in outcomes

    final = _final_statuses(status_log)
    demo = final["demo-scan"]
    assert demo["phase"] == "Failed"
    assert demo["alertsFound"] == 1
    assert "tool_misuse" in demo["message"]
    assert "[critical]" in demo["message"]
    assert demo["blockedSessions"] == []
    assert demo["observedGeneration"] == 1
    assert demo["lastRun"]

    healthy = final["healthy-scan"]
    assert healthy["phase"] == "Succeeded"
    assert healthy["alertsFound"] == 0
    assert healthy["blockedSessions"] == []

    policy = final["policy-scan"]
    assert policy["phase"] == "Failed"
    assert policy["alertsFound"] == 1
    assert policy["blockedSessions"] == ["evil"]
    assert "blocked sessions: evil" in policy["message"]


def test_scan_without_trace_source_fails_with_clear_error(
    controller: AgentHunterController,
    mock_api: dict[str, Any],
    status_log: Path,
    fresh_seed: Any,
) -> None:
    mock_api["server"].seed["scans"].append(
        {
            "apiVersion": "agenthunter.io/v1alpha1",
            "kind": "AgentHunterScan",
            "metadata": {"name": "no-source", "namespace": "default", "generation": 1},
            "spec": {"adapter": "jsonl", "failOn": "critical"},
        }
    )
    outcomes = controller.run_once()
    assert ("no-source", "Failed") in outcomes
    final = _final_statuses(status_log)
    assert final["no-source"]["phase"] == "Failed"
    assert final["no-source"]["alertsFound"] == 0
    assert "exactly one trace source" in final["no-source"]["message"]


def test_schedule_rerun_only_when_cron_is_due(
    controller: AgentHunterController,
    mock_api: dict[str, Any],
    status_log: Path,
    fresh_seed: Any,
) -> None:
    now = datetime.now(timezone.utc)
    due = _healthy_scan("sched-due", schedule="* * * * *")
    due["status"] = {
        "observedGeneration": 1,
        "phase": "Succeeded",
        "lastRun": _rfc3339(now - timedelta(minutes=5)),
        "alertsFound": 0,
        "message": "previous run",
        "blockedSessions": [],
    }
    idle = _healthy_scan("sched-idle", schedule="0 0 29 2 *")
    idle["status"] = {
        "observedGeneration": 1,
        "phase": "Succeeded",
        "lastRun": _rfc3339(now - timedelta(hours=1)),
        "alertsFound": 0,
        "message": "previous run",
        "blockedSessions": [],
    }
    mock_api["server"].seed["scans"].extend([due, idle])
    outcomes = controller.run_once()
    names = [name for name, _ in outcomes]
    assert "sched-due" in names
    assert dict(outcomes)["sched-due"] == "Succeeded"
    assert "sched-idle" not in names
    final = _final_statuses(status_log)
    assert final["sched-due"]["phase"] == "Succeeded"
    assert final["sched-due"]["alertsFound"] == 0
    assert "sched-idle" not in final


def test_should_process_generation_and_schedule_rules() -> None:
    controller = AgentHunterController(None, "default")  # type: ignore[arg-type]
    now = datetime.now(timezone.utc)
    base: dict[str, Any] = {
        "metadata": {"generation": 1},
        "spec": {},
        "status": {},
    }
    assert controller.should_process(base, now)  # never ran
    assert controller.should_process(
        {**base, "status": {"observedGeneration": 1}}, now
    )  # no phase yet
    assert not controller.should_process(
        {**base, "status": {"observedGeneration": 1, "phase": "Succeeded"}}, now
    )
    assert controller.should_process(
        {
            "metadata": {"generation": 2},
            "spec": {},
            "status": {"observedGeneration": 1, "phase": "Succeeded"},
        },
        now,
    )  # spec changed
    assert controller.should_process(
        {
            "metadata": {"generation": 1},
            "spec": {"schedule": "* * * * *"},
            "status": {
                "observedGeneration": 1,
                "phase": "Succeeded",
                "lastRun": _rfc3339(now - timedelta(minutes=5)),
            },
        },
        now,
    )  # cron fired since last run
    assert not controller.should_process(
        {
            "metadata": {"generation": 1},
            "spec": {"schedule": "0 0 29 2 *"},
            "status": {
                "observedGeneration": 1,
                "phase": "Succeeded",
                "lastRun": _rfc3339(now - timedelta(hours=1)),
            },
        },
        now,
    )  # cron did not fire


def test_main_once_returns_zero(
    mock_api: dict[str, Any], status_log: Path
) -> None:
    rc = main(
        [
            "--once",
            "--api-server",
            f"http://127.0.0.1:{mock_api['port']}",
            "--namespace",
            "default",
        ]
    )
    assert rc == 0
    final = _final_statuses(status_log)
    assert final["demo-scan"]["phase"] == "Failed"
    assert final["healthy-scan"]["phase"] == "Succeeded"
    assert final["policy-scan"]["blockedSessions"] == ["evil"]


def test_bad_cron_fails_the_scan_not_the_loop(
    controller: AgentHunterController,
    mock_api: dict[str, Any],
    status_log: Path,
    fresh_seed: Any,
) -> None:
    """Regression: an invalid spec.schedule must fail that scan (phase
    Failed) instead of raising out of run_once() and crashing the loop."""
    bad = _healthy_scan(
        "bad-cron-scan",
        schedule="not a cron",
    )
    bad["status"] = {
        "observedGeneration": 1,
        "phase": "Succeeded",
        "lastRun": _rfc3339(datetime.now(timezone.utc) - timedelta(days=1)),
    }
    mock_api["server"].seed["scans"].append(bad)
    outcomes = controller.run_once()  # must not raise
    assert ("bad-cron-scan", "Failed") in outcomes
    final = _final_statuses(status_log)
    assert final["bad-cron-scan"]["phase"] == "Failed"
    assert "cron" in final["bad-cron-scan"]["message"].lower()
