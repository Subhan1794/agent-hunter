# 🎯 Agent Hunter

**Behavioral threat hunting for LLM agent pipelines** — detect goal hijack, tool misuse, and memory poisoning before data leaves.

[![CI](https://github.com/Subhan1794/agent-hunter/actions/workflows/ci.yml/badge.svg)](https://github.com/Subhan1794/agent-hunter/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![Coverage 88%](https://img.shields.io/badge/coverage-88%25-brightgreen.svg)](https://github.com/Subhan1794/agent-hunter/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)

---

## Contents

- [The Problem](#the-problem)
- [Demo](#-demo)
- [What's New in v0.2.0](#whats-new-in-v020)
- [How It Works](#how-it-works)
- [Detectors](#detectors)
- [Adapters](#adapters)
- [Install](#install)
- [Quickstart](#quickstart)
- [CLI Reference](#cli-reference)
- [Output Formats](#output-formats)
- [Policy Engine](#policy-engine)
- [Programmatic Use](#programmatic-use)
- [Testing](#testing)
- [Documentation](#documentation)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [License](#license)

---

## The Problem

Traditional EDR/SIEM tools are blind inside agent gateways. Attacks like Agent Goal Hijack (ASI01), Tool Misuse (ASI02), and Memory Poisoning (ASI06) use **valid credentials and legitimate tool calls** — the only signal is **behavior**.

## The Solution

Agent Hunter learns each agent's normal tool-call sequence, flags deviations from the learned baseline, and maps every anomaly to **MITRE ATLAS** and the **OWASP Top 10 for Agentic Applications** — producing alerts a SOC analyst can act on immediately.

---

## 🎬 Demo

![Agent Hunter demo — train a baseline, then catch a malicious trace](docs/demo.gif)

Train a baseline on healthy telemetry, then hunt a malicious trace:

```bash
# 1. Train a baseline on healthy telemetry
agent-hunter baseline train -i tests/fixtures/healthy.jsonl -a jsonl -o model.json
# Baseline trained on 3 events

# 2. Hunt a malicious trace
agent-hunter hunt -i tests/fixtures/malicious_trace.jsonl -a jsonl -b model.json
```

Output — a **CRITICAL** alert for an unseen tool sequence (`read_file → http_post → http_post`):

![Agent Hunter hunt output — CRITICAL tool_misuse alert](docs/images/demo.png)

---

## What's New in v0.2.0

- **Semantic exfiltration detection.** The old pair rule only fired for the exact tools `read_file` + an external POST tool, so `read_file → send_email` passed silently. The detector now classifies tools by role — read-like tools vs network-send-like tools — and flags **any** read → send pair in a session, regardless of the tool names.
- **2-gram coverage.** The scorer now checks unseen **2-grams as well as 3-grams**, so a two-step exfiltration can no longer hide between 3-gram windows.
- **Description-only rug pull.** A tool-description change now fires even when the event carries no schema (see [Rug pull fields](#rug-pull-fields)); with both fields present, the classic rule still applies.
- **Baseline maturity.** Training on fewer than 20 events now prints a warning, and alerts raised against such a thin baseline are marked low-confidence (see [Baselines](#baselines)).
- **Doc corrections.** `agent-hunter validate` validates a YAML config file (not a telemetry file); the detectors table now matches the code exactly (`memory_poison` AML.T0080, `rug_pull` AML.T0099 / ASI02, `drift` AML.T0019 / ASI01).
- **New tests.** `goal_hijack` and `memory_poison` detectors and the `litellm`, `otel`, and `mcp_proxy` adapters are now covered by tests.

---

## How It Works

```mermaid
flowchart LR
    A[Agent telemetry<br/>JSONL / LiteLLM / OTel / MCP] --> B[Adapters<br/>normalize events]
    B --> C[Baseline<br/>learn normal behavior]
    C --> D[5 detectors<br/>score every event]
    D --> E[Scorer + gates<br/>severity + policy]
    E --> F[Alerts<br/>rich / JSON / SARIF]
```

1. **Collect** — adapters normalize raw agent telemetry (tool calls, sequences, descriptions) into a common event model.
2. **Learn** — a baseline is trained from healthy traces: which tools run, in which order, how often.
3. **Detect** — five detectors score every new event against the baseline and against known attack patterns.
4. **Decide** — the scorer assigns a severity (Low / Medium / High / Critical); the policy engine maps critical hits to actions (e.g. BLOCK + NOTIFY SOC).
5. **Report** — alerts render as a rich terminal table, machine-readable JSON, or SARIF for GitHub Code Scanning.

---

## Detectors

| Detector | What it catches | Method | ATLAS | OWASP ASI |
|---|---|---|---|---|
| **goal_hijack** | Agent's goal silently redirected mid-run | KL divergence > 1.2 vs baseline goal distribution | AML.T0051 | ASI01 |
| **tool_misuse** | Unseen / suspicious tool sequences, exfiltration chains | Unseen 2-gram and 3-gram tool sequences, plus semantic read → send pairs | AML.T0086 | ASI02 |
| **memory_poison** | Poisoned memory or knowledge entries steering the agent | Anomaly score > mean + 3σ | AML.T0080 | ASI06 |
| **rug_pull** | A tool's description changed after approval | SHA-256 description-hash change with identical schema hash (see [Rug pull fields](#rug-pull-fields)) | AML.T0099 | ASI02 |
| **drift** | Agent stuck repeating the same action | Same tool call ≥ 3 repeats | AML.T0019 | ASI01 |

> **Note:** `drift` and `goal_hijack` both map to ASI01 in the current scheme — a known mapping question, not a silent change.

Every alert carries its detector, severity, ATLAS technique, OWASP ASI mapping, session, and evidence (the events that triggered it).

### Baselines

A baseline is only as good as the healthy traffic it was trained on. With a tiny baseline (for example the 3-event fixture), **any** new but legitimate sequence looks unseen and raises a `tool_misuse` alert — that is expected, not a bug. A real baseline needs substantial healthy traffic covering the agent's normal tool sequences.

From v0.2.0, the tool warns when the baseline was trained on fewer than 20 events and marks alerts raised against such a small baseline as low-confidence, so a thin baseline cannot silently look authoritative.

### Rug pull fields

The `rug_pull` detector reads two fields from each event's raw payload:

- `tool_description` — the tool's human-readable description (hashed with SHA-256)
- `tool_schema` — the tool's input schema (hashed with SHA-256 as canonical JSON)

In v0.1.0 the detector only fired when **both** fields were present and the description hash changed while the schema hash stayed identical — a description-only event silently produced nothing. From v0.2.0, a description change fires even when no schema is present; when both fields are present, the classic rule (description changed, schema identical) still applies.

---

## Adapters

| Adapter | Source | Use |
|---|---|---|
| `jsonl` | JSON Lines files | Local traces, fixtures, offline analysis |
| `litellm` | LiteLLM proxy logs | Production LLM gateway traffic |
| `otel` | OpenTelemetry spans | Distributed traces from instrumented agents |
| `mcp` | MCP server logs | Model Context Protocol tool calls |
| `mcp_proxy` | MCP proxy | Live interception between agent and MCP server |

---

## Install

**Requirements:** Python 3.10+ · CPU-only, no GPU needed.

From source:

```bash
git clone https://github.com/Subhan1794/agent-hunter.git
cd agent-hunter
pip install -e ".[dev]"
```

Docker:

```bash
docker compose up
```

The compose setup expects user-supplied `./data/traces.jsonl` and `./data/model.json` — train a baseline first and copy both files into `data/`.

Try it in the cloud — **Google Colab** (no local setup):

```python
!git clone https://github.com/Subhan1794/agent-hunter.git
%cd agent-hunter
!pip install -e ".[dev]"
!python examples/quickstart.py
!pytest tests/ -q
```

(Kaggle works the same way — enable **Internet** in the notebook settings first so the clone can reach GitHub.)

---

## Quickstart

```bash
# Train a baseline from healthy telemetry
agent-hunter baseline train -i tests/fixtures/healthy.jsonl -a jsonl -o model.json

# Hunt a malicious trace against it
agent-hunter hunt -i tests/fixtures/malicious_trace.jsonl -a jsonl -b model.json

# Hunt and fail (exit 1) when a High-or-worse alert fires
agent-hunter hunt -i traces.jsonl -a jsonl -b model.json --fail-on high
```

---

## CLI Reference

| Command | What it does |
|---|---|
| `agent-hunter hunt` | Run detection against a telemetry file |
| `agent-hunter baseline train` | Train a baseline from healthy telemetry |
| `agent-hunter baseline validate` | Validate a baseline file |
| `agent-hunter validate` | Validate a YAML config file (`--config`) and print the canonical JSON schemas |
| `agent-hunter version` | Print the version |

`hunt` options: `--input/-i` (telemetry file) · `--adapter/-a` (jsonl, litellm, otel, mcp, mcp_proxy) · `--baseline/-b` (trained `.json`) · `--format/-f` (rich, json, sarif) · `--output/-o` (write the report to a file) · `--fail-on` (exit 1 at this severity or higher: low, medium, high, critical) · `--config` (YAML config) · `--policy` (sentinel policy JSON).

---

## Output Formats

- **rich** (default) — colored terminal panels and an alert summary table, built for a SOC analyst reading a screen.
- **json** — machine-readable alerts (`--output report.json`), easy to pipe into a SIEM.
- **sarif** — SARIF 2.1.0 for GitHub Code Scanning and other SARIF consumers (`--output results.sarif`).

---

## Policy Engine

A sentinel policy (JSON) maps detections to actions. The default policy maps a **critical AML.T0086** hit to **BLOCK + NOTIFY SOC** (`subhanashfaq66@gmail.com`). Supply your own with `--policy policy.json` — see `examples/sentinel_policy.json`.

---

## Programmatic Use

See `examples/quickstart.py` (trains a baseline from the healthy fixture, then hunts the malicious trace):

```python
from agenthunter.engine.pipeline import Pipeline

result = Pipeline(adapter="jsonl", baseline_path="model.json").run("traces.jsonl")
for alert in result.alerts:
    print(f"[{alert.severity.upper()}] {alert.owasp_asi} / {alert.atlas_technique} — {alert.message}")
```

An interactive exploration notebook lives at `examples/notebooks/exploration.ipynb`.

---

## Testing

**54 tests, 88% coverage, CI green** on every push to `main` (lint with Ruff, type check with MyPy strict, tests with pytest + coverage gate at 80%).

![Agent Hunter tests — 54 passed, 88.44% coverage](docs/images/tests.png)

```bash
pytest tests/ --cov=agenthunter --cov-fail-under=80   # full suite + coverage
ruff check src tests                                   # lint
mypy src                                               # strict type check
python examples/quickstart.py                          # runnable end-to-end demo
```

---

## Why Agent Hunter

Existing tools are **preventative** (they block prompt injection) or red-team oriented. Agent Hunter is **detective and hunter-first**: it turns raw agent logs into a queryable map of an attack in progress.

See [Comparison with alternatives](docs/COMPARISON.md) for a detailed side-by-side.

---

## Documentation

- [Architecture](docs/architecture.md)
- [Detection Playbooks](docs/detection-playbooks.md)
- [Telemetry Schema](docs/telemetry-schema.md)
- [Comparison with alternatives](docs/COMPARISON.md)
- [Launch playbook](docs/LAUNCH.md)

---

## Roadmap

See [ROADMAP.md](ROADMAP.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache 2.0 — see [LICENSE](LICENSE).
