# 🎯 Agent Hunter

Behavioral threat hunting for LLM agent pipelines — detect goal hijack, tool misuse, and memory poisoning before data leaves.

[![CI](https://github.com/Subhan1794/agent-hunter/actions/workflows/ci.yml/badge.svg)](https://github.com/Subhan1794/agent-hunter/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)

## The Problem

Traditional EDR/SIEM tools are blind inside agent gateways. Attacks like Agent Goal Hijack (ASI01), Tool Misuse (ASI02), and Memory Poisoning (ASI06) use **valid credentials and legitimate tool calls** — the only signal is **behavior**.

## The Solution

Agent Hunter learns each agent's normal tool-call sequence, flags deviations from the learned baseline, and maps every anomaly to **MITRE ATLAS** and the **OWASP Top 10 for Agentic Applications** — producing alerts a SOC analyst can act on immediately.

## 30-Second Demo

> **Note:** the demo GIF has not been recorded yet.

```bash
# 1. Train a baseline on healthy telemetry
agent-hunter baseline train -i tests/fixtures/healthy.jsonl -a litellm -o model.json
# Baseline trained on 3 events

# 2. Hunt a malicious trace
agent-hunter hunt -i tests/fixtures/malicious_trace.jsonl -a litellm -b model.json -f rich
```

Output:

```text
[CRITICAL] ASI02 / AML.T0086 — Tool Misuse & Exfiltration detected in session evil
Session: evil
Sequence: read_file → http_post → http_post
Evidence: 3 events
Action: BLOCK + NOTIFY SOC
```

## Install

From source:

```bash
git clone https://github.com/Subhan1794/agent-hunter.git
cd agent-hunter
pip install -e ".[dev]"
```

## Quickstart

```bash
agent-hunter baseline train -i tests/fixtures/healthy.jsonl -a litellm -o model.json
agent-hunter hunt -i tests/fixtures/malicious_trace.jsonl -a litellm -b model.json -f rich
```

Programmatic use (see `examples/quickstart.py`):

```python
from agent_hunter.engine.pipeline import Pipeline

result = Pipeline(adapter="jsonl", baseline_path="model.json").run("traces.jsonl")
for alert in result.alerts:
    print(f"[{alert.severity.upper()}] {alert.owasp_asi} / {alert.atlas_technique} — {alert.message}")
```

## Docker

```bash
docker compose up
```

The compose setup expects user-supplied `./data/traces.jsonl` and
`./data/model.json` — train a baseline first and copy both files into `data/`.

## Features

- **5 detectors**: goal hijack (ASI01), tool misuse (ASI02), memory poisoning (ASI06), MCP rug pull, plan drift
- **Adapters**: LiteLLM, OpenTelemetry, JSONL, MCP proxy
- **SARIF output** for GitHub Code Scanning
- **CPU-only** — no GPU required
- **Policy engine**: sentinel policy maps critical AML.T0086 hits to BLOCK + SOC notify

## Why Agent Hunter

Existing tools are **preventative** (they block prompt injection) or red-team oriented. Agent Hunter is **detective and hunter-first**: it turns raw agent logs into a queryable map of an attack in progress.

## Documentation

- [Architecture](docs/architecture.md)
- [Detection Playbooks](docs/detection-playbooks.md)
- [Telemetry Schema](docs/telemetry-schema.md)
- [Comparison with alternatives](docs/COMPARISON.md)
- [Launch playbook](docs/LAUNCH.md)

## Roadmap

See [ROADMAP.md](ROADMAP.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache 2.0 — see [LICENSE](LICENSE).
