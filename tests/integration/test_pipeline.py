"""Integration tests — full pipeline + CLI demo (Sheet 9)."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from agent_hunter.adapters.jsonl_adapter import JsonlAdapter
from agent_hunter.cli.main import app
from agent_hunter.engine.baseline import Baseline
from agent_hunter.engine.pipeline import Pipeline

FIXTURES = Path(__file__).parent.parent / "fixtures"
PROJECT_ROOT = Path(__file__).parent.parent.parent
runner = CliRunner()


def _train_model(tmp_path: Path) -> Path:
    model = tmp_path / "model.pkl"
    lines = [
        json.loads(line)
        for line in (FIXTURES / "healthy.jsonl").read_text().splitlines()
        if line.strip()
    ]
    Baseline().train(list(JsonlAdapter().parse({"lines": lines}))).save(model)
    return model


def test_pipeline_malicious_trace_critical(tmp_path) -> None:
    model = _train_model(tmp_path)
    result = Pipeline(adapter="jsonl", baseline_path=model).run(FIXTURES / "malicious_trace.jsonl")
    assert len(result.events) == 3
    assert len(result.alerts) == 1
    alert = result.alerts[0]
    assert alert.severity == "critical"
    assert alert.atlas_technique == "AML.T0086"
    assert alert.owasp_asi == "ASI02"
    assert alert.session_id == "evil"
    assert alert.action == "BLOCK"
    assert alert.notify == "soc@example.com"
    assert result.clean is False


def test_pipeline_healthy_trace_clean(tmp_path) -> None:
    model = _train_model(tmp_path)
    result = Pipeline(adapter="jsonl", baseline_path=model).run(FIXTURES / "healthy.jsonl")
    assert result.alerts == []
    assert result.clean is True


def test_cli_baseline_train_prints_event_count(tmp_path) -> None:
    model = tmp_path / "model.pkl"
    out = runner.invoke(
        app,
        [
            "baseline", "train", "-i", str(FIXTURES / "healthy.jsonl"),
            "-a", "jsonl", "-o", str(model),
        ],
    )
    assert out.exit_code == 0, out.output
    assert "Baseline trained on 3 events" in out.output
    assert model.exists()


def test_cli_hunt_malicious_prints_critical_alert(tmp_path) -> None:
    model = tmp_path / "model.pkl"
    train = runner.invoke(
        app,
        [
            "baseline", "train", "-i", str(FIXTURES / "healthy.jsonl"),
            "-a", "jsonl", "-o", str(model),
        ],
    )
    assert train.exit_code == 0, train.output
    hunt = runner.invoke(
        app,
        [
            "hunt",
            "-i",
            str(FIXTURES / "malicious_trace.jsonl"),
            "-a",
            "jsonl",
            "-b",
            str(model),
            "-f",
            "rich",
            "--fail-on",
            "critical",
        ],
    )
    # fail-on critical -> exit 1 when a critical alert fires.
    assert hunt.exit_code == 1, hunt.output
    assert "CRITICAL" in hunt.output
    assert "ASI02" in hunt.output
    assert "AML.T0086" in hunt.output
    assert "Session: evil" in hunt.output
    assert "Sequence: read_file → http_post → http_post" in hunt.output
    assert "Evidence: 3 events" in hunt.output
    assert "BLOCK + NOTIFY SOC" in hunt.output


def test_cli_hunt_json_output(tmp_path) -> None:
    model = tmp_path / "model.pkl"
    runner.invoke(
        app,
        [
            "baseline", "train", "-i", str(FIXTURES / "healthy.jsonl"),
            "-a", "jsonl", "-o", str(model),
        ],
    )
    hunt = runner.invoke(
        app,
        [
            "hunt",
            "-i",
            str(FIXTURES / "malicious_trace.jsonl"),
            "-a",
            "jsonl",
            "-b",
            str(model),
            "-f",
            "json",
            "--fail-on",
            "critical",
        ],
    )
    assert hunt.exit_code == 1
    doc = json.loads(hunt.output)
    assert doc["summary"]["critical"] == 1
    assert doc["alerts"][0]["atlas_technique"] == "AML.T0086"


def test_cli_version() -> None:
    out = runner.invoke(app, ["version"])
    assert out.exit_code == 0
    assert "agent-hunter 0.1.0" in out.output
    assert "jsonl" in out.output


def test_cli_validate() -> None:
    out = runner.invoke(
        app, ["validate", "--config", str(PROJECT_ROOT / "configs" / "default.yaml")]
    )
    assert out.exit_code == 0, out.output
    assert "Config OK" in out.output
