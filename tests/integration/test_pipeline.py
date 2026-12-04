"""Integration tests — full pipeline + CLI demo (Sheet 9)."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from agenthunter.adapters.jsonl_adapter import JsonlAdapter
from agenthunter.cli.main import app
from agenthunter.engine.baseline import Baseline
from agenthunter.engine.pipeline import Pipeline

FIXTURES = Path(__file__).parent.parent / "fixtures"
PROJECT_ROOT = Path(__file__).parent.parent.parent
runner = CliRunner()


def _train_model(tmp_path: Path) -> Path:
    model = tmp_path / "model.json"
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
    assert alert.notify == "subhanashfaq66@gmail.com"
    assert result.clean is False


def test_pipeline_healthy_trace_clean(tmp_path) -> None:
    model = _train_model(tmp_path)
    result = Pipeline(adapter="jsonl", baseline_path=model).run(FIXTURES / "healthy.jsonl")
    assert result.alerts == []
    assert result.clean is True


def test_cli_baseline_train_prints_event_count(tmp_path) -> None:
    model = tmp_path / "model.json"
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
    model = tmp_path / "model.json"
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
    model = tmp_path / "model.json"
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


def test_pipeline_skips_malformed_lines(tmp_path) -> None:
    model = _train_model(tmp_path)
    bad = tmp_path / "bad.jsonl"
    good = json.loads((FIXTURES / "healthy.jsonl").read_text().splitlines()[0])
    bad.write_text(
        json.dumps(good) + "\n"
        "{this is not json}\n"
        + json.dumps({**good, "timestamp": "not-a-timestamp"}) + "\n",
        encoding="utf-8",
    )
    result = Pipeline(adapter="jsonl", baseline_path=model).run(bad)
    assert len(result.events) == 1
    assert result.events[0].tool_name == good["tool_name"]


def test_pipeline_empty_file_is_inconclusive_not_clean(tmp_path) -> None:
    model = _train_model(tmp_path)
    empty = tmp_path / "empty.jsonl"
    empty.write_text("\n", encoding="utf-8")
    result = Pipeline(adapter="jsonl", baseline_path=model).run(empty)
    assert result.events == []
    assert result.clean is False
    assert "no events parsed" in result.clean_reason


def test_cli_hunt_clean_message_printed_once(tmp_path) -> None:
    model = _train_model(tmp_path)
    hunt = runner.invoke(
        app,
        [
            "hunt",
            "-i", str(FIXTURES / "healthy.jsonl"),
            "-a", "jsonl",
            "-b", str(model),
            "-f", "rich",
        ],
    )
    assert hunt.exit_code == 0, hunt.output
    assert hunt.output.count("No anomalies detected — clean.") == 1


def test_cli_hunt_inconclusive_on_empty_file(tmp_path) -> None:
    model = _train_model(tmp_path)
    empty = tmp_path / "empty.jsonl"
    empty.write_text("\n", encoding="utf-8")
    hunt = runner.invoke(
        app,
        [
            "hunt",
            "-i", str(empty),
            "-a", "jsonl",
            "-b", str(model),
            "-f", "rich",
        ],
    )
    assert hunt.exit_code == 0, hunt.output
    assert "Inconclusive" in hunt.output
    assert "No anomalies detected — clean." not in hunt.output


def test_cli_hunt_json_writes_output_file(tmp_path) -> None:
    model = _train_model(tmp_path)
    out_file = tmp_path / "report.json"
    hunt = runner.invoke(
        app,
        [
            "hunt",
            "-i", str(FIXTURES / "malicious_trace.jsonl"),
            "-a", "jsonl",
            "-b", str(model),
            "-f", "json",
            "-o", str(out_file),
            "--fail-on", "critical",
        ],
    )
    assert hunt.exit_code == 1, hunt.output
    assert out_file.exists()
    doc = json.loads(out_file.read_text(encoding="utf-8"))
    assert doc["summary"]["critical"] == 1
    assert doc["alerts"][0]["atlas_technique"] == "AML.T0086"


def test_cli_hunt_invalid_fail_on_errors(tmp_path) -> None:
    model = _train_model(tmp_path)
    hunt = runner.invoke(
        app,
        [
            "hunt",
            "-i", str(FIXTURES / "healthy.jsonl"),
            "-a", "jsonl",
            "-b", str(model),
            "--fail-on", "banana",
        ],
    )
    assert hunt.exit_code == 2
    # Click renders BadParameter differently across versions: older Click
    # prints our message ("invalid --fail-on value: ..."), newer Click
    # prints "Invalid value for '--fail-on': ...". Accept either.
    assert ("invalid --fail-on" in hunt.output) or (
        "Invalid value for '--fail-on'" in hunt.output
    )


def test_cli_hunt_invalid_format_errors(tmp_path) -> None:
    model = _train_model(tmp_path)
    hunt = runner.invoke(
        app,
        [
            "hunt",
            "-i", str(FIXTURES / "healthy.jsonl"),
            "-a", "jsonl",
            "-b", str(model),
            "-f", "xml",
        ],
    )
    assert hunt.exit_code == 2
    assert "unknown output format" in hunt.output
