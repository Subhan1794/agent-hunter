# Architecture

Agent Hunter separates the **engine** (core logic), the **interface**
(CLI/API), and **I/O** (telemetry ingestion/output) so each can be tested
and extended independently.

```text
Telemetry Sources (LiteLLM / OTel / JSONL / MCP Proxy)
        │
        ▼
Ingestion Layer (adapters/) — normalizes every event into AgentEvent
        │
        ▼
Detection Engine (engine/)
  Baselining (UEBA model) → Anomaly Scoring → ATLAS Mapper
        │
        ▼
Output & Interface — CLI Alerts / SARIF / JSON / Web Dashboard
```

## Modules

- `models/` — Pydantic schemas (`AgentEvent`, `Alert`).
- `adapters/` — one adapter per telemetry source, all implementing
  `BaseAdapter.parse(raw) -> Iterator[AgentEvent]`.
- `engine/baseline.py` — 3-gram Counter model + optional IsolationForest.
- `engine/scorer.py` — unseen-gram scoring + CUSUM drift detection.
- `engine/mapper.py` — sequence → MITRE ATLAS / OWASP ASI.
- `engine/gates.py` — false-positive gate + negative-result gate.
- `engine/pipeline.py` — orchestrates ingest → detect → output.
- `detectors/` — one playbook per attack class.
- `reporting/` — SARIF 2.1.0, JSON, Rich console.
- `cli/` — Typer app (`hunt`, `baseline train`, `validate`, `version`).
