# 🎯 Agent Hunter

**The complete agent-security platform** — behavioral threat hunting for LLM agent pipelines: detect, block, and measure attacks on AI agents. Goal hijack, exfiltration, prompt injection, token traps, and secrets leaks — caught before data leaves, with live blocking, token budgets, and a benchmark that proves the detectors work.

[![CI](https://github.com/Subhan1794/agent-hunter/actions/workflows/ci.yml/badge.svg)](https://github.com/Subhan1794/agent-hunter/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![Coverage 87%](https://img.shields.io/badge/coverage-87%25-brightgreen.svg)](https://github.com/Subhan1794/agent-hunter/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)

---

## Contents

- [The Problem](#the-problem)
- [Demo](#-demo)
- [What's New in v0.5.0](#whats-new-in-v050)
- [What's New in v0.4.0](#whats-new-in-v040)
- [What's New in v0.3.0](#whats-new-in-v030)
- [What's New in v0.2.0](#whats-new-in-v020)
- [How It Works](#how-it-works)
- [Detectors](#detectors)
- [Live Blocking](#live-blocking)
- [Token Budget Guard](#token-budget-guard)
- [Notifiers](#notifiers)
- [Web Dashboard](#web-dashboard)
- [Session Replay](#session-replay)
- [Eval Benchmark](#eval-benchmark)
- [Kubernetes Operator](#kubernetes-operator)
- [Adapters](#adapters)
- [Install](#install)
- [Quickstart](#quickstart)
- [CLI Reference](#cli-reference)
- [Interactive TUI](#interactive-tui)
- [Integrations](#integrations)
- [Output Formats](#output-formats)
- [Policy Engine](#policy-engine)
- [Programmatic Use](#programmatic-use)
- [Testing](#testing)
- [Show and Tell](#show-and-tell)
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

## What's New in v0.5.0

v0.5.0 adds the **Kubernetes operator** — the last item from the v0.4.0 "whole bug project" list. Agent Hunter now runs inside a cluster as a real controller: you declare a hunt as a custom resource, and the operator runs the same detection Pipeline as the CLI and writes the outcome back to the resource's status. No detection logic is duplicated — the controller stages the trace, baseline, and config into temp files and hands them to `Pipeline` exactly as `agent-hunter hunt` does.

- **Custom resources (v1alpha1, `agenthunter.io`).** `AgentHunterScan` — one hunt run over a trace from a ConfigMap (`trace.jsonl`) or inline, with an optional baseline, config, and policy reference, plus `failOn` and a cron `schedule`. `AgentHunterPolicy` — reusable enforcement / budget / notifier settings a Scan references by name (see [Kubernetes Operator](#kubernetes-operator)).
- **Stdlib-only controller.** The controller talks to the Kubernetes API with `urllib` — no kubernetes client dependency. It runs `--once` (process every due Scan and exit, used by the smoke test) or in watch mode (list → watch → re-list on a resync interval, default 60s). API errors never crash the loop.
- **RBAC, Deployment, Dockerfile.** Least-privilege RBAC, single-replica Deployment (`agent-hunter:0.5.0`), `python:3.12-slim` image. Install with `kubectl apply -k k8s_operator/deploy` (see [docs/operator.md](docs/operator.md)).
- **Operator smoke test.** `scripts/operator-smoke.sh` proves the operator against a mock API server — no live cluster, no Docker: `demo-scan` Failed with alerts, `healthy-scan` Succeeded with 0 alerts, `policy-scan` Failed with alerts and blocked session `evil`.
- **Repo cleanup.** The legacy `src/agent_hunter/` package directory (kept alongside the renamed `src/agenthunter/` since v0.1.0) is deleted from the repo. No behavior changes — the installed package has been `agenthunter` since the rename.

**Honest limits:** the operator image is not built or published (no Docker in the sandbox — the Deployment still references the local image name `agent-hunter:0.5.0`); single replica, no leader election; end-to-end behavior is unproven on a live cluster — the smoke test proves the logic against the mock API server only.

---

## What's New in v0.4.0

v0.4.0 is the complete agent-security platform release — the "whole bug project". Detection was only half the job; this release adds **enforcement, budgets, notifications, a live dashboard, replay, and a benchmark**, so the tool doesn't just find attacks, it stops them and proves it works.

- **Live blocking via MCP proxy.** Admin-optional enforcement: with `enforcement.enabled: true`, once a session raises a blocking-severity alert the proxy refuses that session's further tool calls (JSON-RPC error, code -32000) instead of only reporting them. Off by default — an admin must opt in (see [Live Blocking](#live-blocking)).
- **Secrets-leak detector.** A 10th detector that flags API keys, passwords, and tokens in an agent's tool inputs or outputs — AWS keys, GitHub/Slack tokens, private keys, JWTs, plus a Shannon-entropy check on sensitive-key values. AML.T0086 / ASI02 / High.
- **Token budget guard.** A per-session token budget (`budget.max_tokens_per_session`, default 100,000; 0 disables it). A session over budget raises one Critical alert — and, when enforcement is on, is blocked automatically. Token counts come from the events' token fields, or a ~4-chars-per-token estimate when the events carry none (see [Token Budget Guard](#token-budget-guard)).
- **Notifiers.** Slack and Discord webhooks plus SMTP email, wired into `hunt --notify` — a Critical/High alert pages the team the moment it fires instead of waiting for someone to read a report (see [Notifiers](#notifiers)).
- **Web dashboard.** A stdlib-only live dashboard (`agent-hunter dashboard`) — alerts and graphs in the browser, no extra dependencies (see [Web Dashboard](#web-dashboard)).
- **Session replay.** Re-run a saved trace through the pipeline (`agent-hunter replay`) for forensics and regression checks — a timeline with each alert inline at the checkpoint where it first became detectable (see [Session Replay](#session-replay)).
- **Eval benchmark.** `agent-hunter eval` scores the detectors against labeled traces and reports per-detector true/false positives and negatives, detection rate, and a false-positive summary over benign traces — so a new rule can prove it helps before it ships. Labels live in `<name>.expected.json` sidecars (or a directory `manifest.json`); example traces ship under `examples/eval/` (see [Eval Benchmark](#eval-benchmark)).

---

## What's New in v0.3.0

v0.3.0 shipped in full — every item below is released and CI green.

- **Prompt-injection detector.** Flags known injection patterns in tool inputs and descriptions, as an extra layer on top of the behavioral detectors. 11 default patterns, configurable via `prompt_injection.patterns`.
- **Resource-abuse detector.** Flags an agent making an unusually high number of API calls or consuming excessive tokens — a possible denial-of-service or cryptojacking attempt. Per-session event-rate and token totals vs the baseline (mean + 3σ, `resource_abuse.sigma` configurable).
- **Context-trap / token-exhaustion detector.** Protects an agent sent to explore a target from planted fake content designed to drain its tokens: context flooding, giant repetitive outputs, recursive links, and tar-pit pages. When it fires, the policy can BLOCK or pause the run (see [Context traps](#context-traps)).
- **Exfiltration payload checks.** The `exfiltration` detector gained payload-size and unknown-domain checks, so large payloads sent to external, unrecognized domains alert even when the tool sequence looks normal.
- **Incremental learning.** Baselines can update slowly from new healthy traffic (`baseline train --update`), so legitimate behavior drift stops raising false positives over time.
- **Per-environment baselines.** Separate baselines per deployment environment (`--env dev` vs `--env prod`), for tool sets that differ between environments.
- **Interactive TUI.** A full Textual terminal UI (`agent-hunter tui`) for exploring alerts and drilling into evidence.
- **Integrations.** Ready-made Splunk and Elastic configurations, a Grafana dashboard, and Kubernetes deployment manifests under `integrations/` — the Kubernetes piece is a deployment manifest, not an operator.

---

## How It Works

```mermaid
flowchart LR
    A[Agent telemetry<br/>JSONL / LiteLLM / OTel / MCP] --> B[Adapters<br/>normalize events]
    B --> C[Baseline<br/>learn normal behavior]
    C --> D[10 detectors<br/>score every event]
    D --> E[Scorer + gates<br/>severity + policy]
    E --> F[Alerts + enforcement<br/>rich / JSON / SARIF / block]
```

1. **Collect** — adapters normalize raw agent telemetry (tool calls, sequences, descriptions) into a common event model.
2. **Learn** — a baseline is trained from healthy traces: which tools run, in which order, how often.
3. **Detect** — ten detectors score every new event against the baseline and against known attack patterns.
4. **Decide** — the scorer assigns a severity (Low / Medium / High / Critical); the policy engine maps critical hits to actions (e.g. BLOCK + NOTIFY SOC). From v0.4.0, with enforcement enabled, BLOCK is real: the MCP proxy refuses the tool call (see [Live Blocking](#live-blocking)).
5. **Report** — alerts render as a rich terminal table, machine-readable JSON, or SARIF for GitHub Code Scanning — and from v0.4.0, also as Slack/Discord/email notifications and a live web dashboard.

---

## Detectors

| Detector | What it catches | Method | ATLAS | OWASP ASI |
|---|---|---|---|---|
| **goal_hijack** | Agent's goal silently redirected mid-run | KL divergence > 1.2 vs baseline goal distribution | AML.T0051 | ASI01 |
| **tool_misuse** | Unseen / suspicious tool sequences, exfiltration chains | Unseen 2-gram and 3-gram tool sequences, plus semantic read → send pairs | AML.T0086 | ASI02 |
| **memory_poison** | Poisoned memory or knowledge entries steering the agent | Anomaly score > mean + 3σ | AML.T0080 | ASI06 |
| **rug_pull** | A tool's description changed after approval | SHA-256 description-hash change with identical schema hash (see [Rug pull fields](#rug-pull-fields)) | AML.T0099 | ASI02 |
| **drift** | Agent stuck repeating the same action | Same tool call ≥ 3 repeats | AML.T0019 | ASI01 |
| **prompt_injection** | Known injection patterns in tool inputs or descriptions | Curated pattern list matched case-insensitively against tool inputs + descriptions; configurable via `prompt_injection.patterns` | AML.T0051 | ASI01 |
| **resource_abuse** | Unusually high API-call or token usage | Per-session event rate and token totals vs baseline (mean + 3σ); silent when the baseline has no rate/token stats | AML.T0086 | ASI02 |
| **context_trap** | Token-draining fake content planted to trap an exploring agent | Flags context flooding, giant repetitive outputs, recursive links, and tar-pit pages (see [Context traps](#context-traps)) | AML.T0051 | ASI01 |
| **secrets_leak** | API keys, passwords, or tokens in an agent's tool inputs or outputs | Credential regexes (AWS keys, GitHub/Slack tokens, private keys, JWTs) + Shannon-entropy check on sensitive-key values; configurable via `secrets_leak.patterns` | AML.T0086 | ASI02 |

> **Note:** `drift`, `goal_hijack`, and `context_trap` all map to ASI01 in the current scheme — a known mapping question, not a silent change. `prompt_injection` shares the goal-hijack family (AML.T0051 / ASI01) because injection is the mechanism of a goal hijack.

The `exfiltration` detector also checks payload size and destination domain: a SEND-like tool event whose payload exceeds `max_payload_bytes` (default 100,000) AND whose destination domain is not in `known_domains` fires a High alert, even when the tool sequence looks normal.

### Context traps

Picture an AI agent sent to explore a target — a website, a document store, a codebase. The target can fight back by planting fake content designed to drain the agent's tokens: pages stuffed with repetitive junk (context flooding), giant outputs that eat the context window, links that lead in circles (recursive links), or slow pages that keep the agent waiting and re-reading (tar-pit pages). Left alone, the agent burns its token budget, hits its limit, or loops forever — and the exploration fails.

The `context_trap` detector watches for exactly that shape: runaway output sizes, heavy repetition, link loops, and tar-pit behavior in what the agent is reading. When it fires, the sentinel policy can **BLOCK or pause the run** before the budget is gone, so a hostile target cannot drain the agent dry.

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

## Live Blocking

Detection alone doesn't stop an attack in progress — it only reports it. Live blocking closes that gap: when the MCP proxy sits between the agent and its tools, the proxy asks the `McpProxyEnforcer` gate before executing each tool call. Once a session has raised a blocking-severity alert, the gate returns a JSON-RPC error payload (code -32000) and the proxy returns it to the agent **instead of** executing the call. The first malicious call still goes through — the alert only exists after detection — but the session's further calls are refused, so an attack cannot keep running after it has been caught.

**It is off by default, and it stays off until an admin opts in.** Blocking is a sharp tool — a false positive stops a legitimate agent mid-task — so it ships disabled and is enabled explicitly in the YAML config:

```yaml
enforcement:
  enabled: true          # DEFAULT false — admin opt-in only
  block_on: ["critical", "high"]   # severities that block (default)
```

`block_on` is a plain list of severities (lower-cased; anything else in the list is ignored, and an empty or missing list falls back to `["critical", "high"]`). When a session is blocked, the agent receives a refusal (not a silent drop — the message names the session, the detectors, and the severities), the alert is recorded with the block action, and the session is flagged for review. What gets blocked is decided by the policy severity match — the team that writes the policy controls the enforcement. Full admin guide: [docs/enforcement.md](docs/enforcement.md).

## Token Budget Guard

Detectors catch known attack shapes; a budget catches everything else. The token budget guard tracks tokens per session and raises **one Critical alert per session** whose token total passes the limit:

```yaml
budget:
  max_tokens_per_session: 100000   # default; 0 disables the guard entirely
```

Token counts come from the events' token fields (`total_tokens` / `tokens` / prompt + completion) when present; when the events carry none, the count is estimated at ~4 characters = 1 token from the tool params and output text — so a session that burns tokens through huge payloads is still caught. When enforcement is on, a budget alert is Critical, so the session is also blocked automatically (see [Live Blocking](#live-blocking)). A budget trip is reported as its own alert, so the team can tell a hostile target from a legitimately heavy task. Override the budget for one run with `hunt --budget N` (`0` disables it for that run). Set the budget from your own traffic: train a baseline, look at the token totals of healthy sessions, and set the limit comfortably above the highest healthy total.

## Notifiers

A report nobody reads is a detector nobody hears. Notifiers push an alert to the team the moment it fires — Slack and Discord webhooks, plus SMTP email — wired into `hunt --notify` (opt-in per run; off unless the flag is passed):

```yaml
notifications:
  slack_webhook: "${AGENT_HUNTER_SLACK_WEBHOOK}"
  discord_webhook: "${AGENT_HUNTER_DISCORD_WEBHOOK}"
  smtp:
    host: smtp.example.com
    port: 587
    user: agent-hunter@example.com
    from: agent-hunter@example.com
    use_tls: true
  email_to:
    - soc@example.com
```

Only **Critical and High** alerts are ever notified — there is no per-notifier severity setting; a Medium or Low alert never pages anyone, by design. Each message carries a summary line plus up to 10 alerts (severity, detector, ATLAS/ASI, message). Webhook URLs may also come from the environment (`AGENT_HUNTER_SLACK_WEBHOOK`, `AGENT_HUNTER_DISCORD_WEBHOOK`); the SMTP password comes **only** from `AGENT_HUNTER_SMTP_PASSWORD` and is never written into a config file. A channel that is not configured is skipped silently — never reported as a failure — and a failed post is logged and reported as `failed`, never raised. **Never put a webhook URL, password, or token in a committed config file** — pass secrets through environment variables or a local, gitignored config. Setup details: [docs/notifiers.md](docs/notifiers.md).

## Web Dashboard

A live view for the team that watches agents all day:

```bash
agent-hunter dashboard report.json --port 8080
```

The dashboard is built on the Python standard library only — `http.server`, no extra dependencies, no separate service to deploy. It serves the JSON report `hunt` already produces as an HTML page: alert counts by severity and by detector, a simple inline-SVG bar chart, and an alerts table — plus a `/api/alerts` JSON endpoint for anything that wants the raw alerts. It binds `127.0.0.1` by default (loopback only — the dashboard is for the local operator, not the public internet; pass `--host` to bind elsewhere) and runs until Ctrl-C, then shuts down cleanly. It reads a report file, so it works with yesterday's traces as well as today's.

## Session Replay

Forensics and regression checks need the same trace to run twice and give the same answer:

```bash
agent-hunter replay traces/suspicious-session.jsonl -a jsonl -b model.json
```

Replay runs a saved trace through the pipeline event by event and prints a timeline: each event (timestamp, tool, params summary) with every alert inline at the checkpoint where it first fires, plus a final summary. Detection logic is not duplicated — each checkpoint is a real `Pipeline.run_events` call on the prefix so far, so replay shows exactly when each alert became detectable. Long traces are evaluated at every 10th event (plus the final event) instead of every event, to keep the replay fast. `--fail-on` (default `critical`) exits 1 when an alert of that severity or higher fires, so replay doubles as a regression check: a replay that produces different alerts than the original run is itself a signal (baseline drift, config change, or a rule regression).

## Eval Benchmark

A detector that has never been measured is a guess. The eval benchmark scores every detector against labeled traces — traces where the right answer is already known — and prints a per-detector table: true positives, false positives, false negatives, **detection rate** (TP / (TP + FN)), and a false-positive summary over the benign traces:

```bash
agent-hunter eval --traces examples/eval/ -a jsonl -b model.json
```

Labels live in a sidecar file next to each trace — `<name>.expected.json` with `{"expected_detectors": [...]}` — or in a single directory `manifest.json` (a list of `{"file", "label", "expected_detector"}` entries, one expected detector per trace, or null for benign), which takes precedence over sidecars when present. A trace with no sidecar and no manifest entry is skipped with a warning — unlabeled traces cannot be scored. Example traces ship under `examples/eval/` (five attacks, two benign, plus a manifest), so the benchmark works out of the box. A new rule ships only when its eval numbers beat the previous release's — no more "it felt better".

---

## Kubernetes Operator

Agent Hunter runs inside a cluster as a real controller — not just a Deployment manifest. You declare a hunt as a custom resource; the operator runs the same in-process detection Pipeline as the CLI and writes the outcome back to the resource's status. Full reference: [docs/operator.md](docs/operator.md).

**Install** (needs a cluster and the built image — see the limits below):

```bash
kubectl apply -k k8s_operator/deploy
```

This installs the `AgentHunterScan` and `AgentHunterPolicy` CRDs (v1alpha1, group `agenthunter.io`), least-privilege RBAC, and a single-replica Deployment (`agent-hunter:0.5.0`) in namespace `agent-hunter`.

**A scan** — a hunt over a trace stored in a ConfigMap:

```yaml
apiVersion: agenthunter.io/v1alpha1
kind: AgentHunterScan
metadata:
  name: demo-scan
  namespace: agent-hunter
spec:
  traceConfigMap: demo-trace        # ConfigMap holding trace.jsonl
  baselineConfigMap: demo-baseline  # optional; key baseline.json
  failOn: critical                  # phase Failed on a Critical alert
```

Watch it land in status: `kubectl get ahscan demo-scan` shows `Phase`, `Alerts`, and `Last Run`; `kubectl describe` shows the alert breakdown in `status.message`. Without a baseline the run still fires alerts, but they are low-confidence (the baseline-maturity rule). A small trace can also go inline (`spec.traceInline`), and `spec.schedule` (a 5-field cron expression) re-runs the scan whenever the cron fires.

**A policy** — reusable enforcement / budget / notifier settings a Scan references by name:

```yaml
apiVersion: agenthunter.io/v1alpha1
kind: AgentHunterPolicy
metadata:
  name: strict
  namespace: agent-hunter
spec:
  enforcement:
    enabled: true                   # DEFAULT IS OFF — an admin must opt in
    blockOn: [critical, high]
  budget:
    maxTokensPerSession: 50000      # 0 disables the guard
  notifiers:
    slackWebhook: https://hooks.slack.com/services/...
```

```yaml
spec:
  traceConfigMap: demo-trace
  policyRef: strict                 # this Scan runs under the policy
```

**Running the controller locally** (no cluster needed for a dry run — the smoke test does this against a mock API server):

```bash
bash scripts/operator-smoke.sh
python k8s_operator/run_controller.py --once --api-server http://127.0.0.1:18080 --namespace default
```

The controller is stdlib-only (`urllib` for the Kubernetes API — no kubernetes client dependency). In-cluster it uses the ServiceAccount token; locally it reads `--kubeconfig` (default `~/.kube/config`). `--once` processes every due Scan once and exits; the default mode lists, watches, and re-lists on a resync interval (default 60s) so cron schedules are honoured. A Scan is re-processed when its `metadata.generation` differs from `status.observedGeneration`, when it has never run, or when its cron fired since `status.lastRun`.

**Honest limits:** the operator image is **not built or published** — no Docker in the dev sandbox, and the Deployment still references the local image name `agent-hunter:0.5.0` (replace it with your published image, e.g. `ghcr.io/subhan1794/agent-hunter-operator:0.5.0`). **Single replica, no leader election** — a second replica would race on status updates, so run exactly one. **End-to-end behavior is unproven on a live cluster** — the smoke test proves the logic against the mock API server only; the CRDs, RBAC, and manifests are validated YAML, not cluster-applied. The operator package is named `k8s_operator` on purpose — `operator` is a Python stdlib module and a package with that name broke CI collection (see [docs/operator.md](docs/operator.md#why-k8s_operator-not-operator)).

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

### Per-environment baselines

Dev and prod agents often use different tool sets, so one baseline fits neither. Use a separate baseline per environment:

```bash
agent-hunter baseline train -i prod-healthy.jsonl -a jsonl -o model-prod.json --env prod
agent-hunter hunt -i prod-traces.jsonl -a jsonl -b model-prod.json --env prod
```

With `--env NAME` and no `--baseline`, the baseline is read from `model-<env>.json`, and an `[environments.<env>]` section in the YAML config overlays the defaults for that environment.

### Incremental learning

A static baseline goes stale as an agent's legitimate behavior evolves. Fold new healthy traffic into an existing baseline instead of retraining from scratch, so the baseline adapts slowly instead of flagging every legitimate change:

```bash
agent-hunter baseline train -i new-healthy.jsonl -a jsonl --update model.json -o model.json
```

---

## CLI Reference

| Command | What it does |
|---|---|
| `agent-hunter hunt` | Run detection against a telemetry file |
| `agent-hunter tui` | Interactive terminal UI for exploring alerts (reads a JSON report) |
| `agent-hunter baseline train` | Train a baseline from healthy telemetry (`--update` merges into an existing baseline) |
| `agent-hunter baseline validate` | Validate a baseline file |
| `agent-hunter validate` | Validate a YAML config file (`--config`) and print the canonical JSON schemas |
| `agent-hunter version` | Print the version |
| `agent-hunter dashboard` | Live web dashboard for a JSON report |
| `agent-hunter replay` | Re-run a saved trace through the pipeline, event by event |
| `agent-hunter eval` | Score detectors against labeled traces |

`hunt` options: `--input/-i` (telemetry file) · `--adapter/-a` (jsonl, litellm, otel, mcp, mcp_proxy) · `--baseline/-b` (trained `.json`) · `--format/-f` (rich, json, sarif) · `--output/-o` (write the report to a file) · `--fail-on` (exit 1 at this severity or higher: low, medium, high, critical) · `--config` (YAML config) · `--policy` (sentinel policy JSON) · `--env` (per-environment baseline) · `--budget N` (per-session token budget for this run; 0 disables) · `--notify` (send Critical/High alerts to configured notifiers).

---

## Interactive TUI

`agent-hunter tui` is a full interactive terminal UI (built on Textual) for exploring alerts and drilling down into the evidence behind each one — aimed at SOC analysts who live in the terminal. It reads a JSON report produced by a hunt:

```bash
agent-hunter hunt -i traces.jsonl -a jsonl -b model.json -f json -o report.json
agent-hunter tui report.json
```

Arrow keys move, Enter shows evidence and details, `q` quits. Textual is an optional dependency — without it, the command prints a clear "install textual" message instead of crashing.

---

## Integrations

Ready-made integration files live under `integrations/`:

| Integration | What it is |
|---|---|
| Splunk | Configuration for ingesting Agent Hunter JSON output |
| Elastic | Configuration for ingesting Agent Hunter JSON output |
| Grafana | A dashboard template consuming the JSON output |
| Kubernetes | A real operator under `k8s_operator/` — `AgentHunterScan` / `AgentHunterPolicy` CRDs, stdlib-only controller, RBAC + Deployment (`kubectl apply -k k8s_operator/deploy`). The plain manifests under `integrations/k8s/` remain for running the CLI in a cluster without the operator. See [Kubernetes Operator](#kubernetes-operator). |

See the `integrations/` README for setup notes per integration.

---

## Output Formats

- **rich** (default) — colored terminal panels and an alert summary table, built for a SOC analyst reading a screen.
- **json** — machine-readable alerts (`--output report.json`), easy to pipe into a SIEM.
- **sarif** — SARIF 2.1.0 for GitHub Code Scanning and other SARIF consumers (`--output results.sarif`).

---

## Policy Engine

A sentinel policy (JSON) maps detections to actions. The default policy maps a **critical AML.T0086** hit to **BLOCK + NOTIFY SOC** (`subhanashfaq66@gmail.com`). Supply your own with `--policy policy.json` — see `examples/sentinel_policy.json`.

Today, a `block` action is a label in the report — the tool detects and reports, it does not refuse the call. From v0.4.0, with enforcement enabled by an admin, `block` becomes real: the MCP proxy refuses the matching tool call (see [Live Blocking](#live-blocking) and [docs/enforcement.md](docs/enforcement.md)).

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

**145 tests, 87% coverage** (pytest + coverage gate at 80%; lint with Ruff, type check with MyPy strict). The suite runs on every push to `main`.

![Agent Hunter tests — 145 passed](docs/images/tests.png)

> The screenshot above shows the v0.4.0 suite (145 passed). It is regenerated on each release; if the count here has grown past 145, the image is one release behind until it is re-rendered.

```bash
pytest tests/ --cov=agenthunter --cov-fail-under=80   # full suite + coverage
ruff check src tests                                   # lint
mypy src                                               # strict type check
python examples/quickstart.py                          # runnable end-to-end demo
```

---

## Show and Tell

Built a custom detection rule, a new adapter, or a policy that caught something real? Share it — see [Community](docs/community.md) for the submission format (rule name, detector, example trace, expected alert) and where to post it. Good submissions get featured here and in the docs.

---

## Why Agent Hunter

Existing tools are **preventative** (they block prompt injection) or red-team oriented. Agent Hunter is **detective and hunter-first**: it turns raw agent logs into a queryable map of an attack in progress.

See [Comparison with alternatives](docs/COMPARISON.md) for a detailed side-by-side.

---

## Documentation

- [Tutorial: Catching an Agent Goal Hijack](docs/tutorials/detecting-goal-hijack.md)
- [Kubernetes operator guide](docs/operator.md) — CRDs, install, policies, troubleshooting
- [Enforcement admin guide](docs/enforcement.md) — how to enable live blocking safely
- [Notifiers setup](docs/notifiers.md) — Slack, Discord, and SMTP email alerts
- [Community & Show and Tell](docs/community.md)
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
