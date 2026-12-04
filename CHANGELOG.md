# Changelog

All notable changes to Agent Hunter are documented here. The format is based
on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.3.0] - 2026-12-04

> v0.3.0 is in development; the items below are landing incrementally.
> Detector classes for prompt injection and resource abuse are implemented;
> pipeline wiring, the TUI, incremental learning, per-environment baselines,
> integrations, and the context-trap detector are still landing.

### Added

- **Prompt-injection detector (planned).** Known injection patterns in tool
  inputs and descriptions (11 default patterns, configurable via
  `prompt_injection.patterns`). AML.T0051 / ASI01 / High.
- **Resource-abuse detector (planned).** Per-session event-rate and token
  totals vs the baseline (mean + 3σ, `resource_abuse.sigma` configurable);
  stays silent when the baseline has no rate/token stats. AML.T0086 /
  ASI02 / Medium.
- **Context-trap / token-exhaustion detector (planned).** Protects an agent
  sent to explore a target from planted token-draining fake content:
  context flooding, giant repetitive outputs, recursive links, tar-pit
  pages. The policy can BLOCK or pause the run when it fires.
- **Exfiltration payload checks (planned).** Payload-size and
  unknown-domain checks on top of the read → send pair rule.
- **Incremental learning (planned).** Fold new healthy traffic into an
  existing baseline so legitimate behavior drift stops raising false
  positives.
- **Per-environment baselines (planned).** Separate baselines per
  deployment environment (`--env dev` vs `--env prod`).
- **Interactive TUI (planned).** A Textual terminal UI (`agent-hunter tui`)
  for exploring alerts and drilling into evidence.
- **Integrations (planned).** Splunk and Elastic configurations, a Grafana
  dashboard, and Kubernetes deployment manifests under `integrations/`
  (a deployment manifest, not an operator).
- **Tutorial: Catching an Agent Goal Hijack.** A runnable deep-dive in
  `docs/tutorials/detecting-goal-hijack.md` (train, hijacked trace, KL
  evidence, SOC next steps).
- **Community page and Show and Tell.** `docs/community.md` plus a Show and
  Tell section in the README; three `good first issue` issues filed
  ([#1](https://github.com/Subhan1794/agent-hunter/issues/1),
  [#2](https://github.com/Subhan1794/agent-hunter/issues/2),
  [#3](https://github.com/Subhan1794/agent-hunter/issues/3)).

## [0.2.0] - 2026-12-04

### Fixed

- **Evasion by tool name (tool_misuse).** The exfiltration pair rule only
  fired for the exact tools `read_file` + an external POST tool, so
  `read_file → send_email` passed silently. The detector now classifies
  tools by role and flags any read-like tool followed by a network-send-like
  tool in the same session, regardless of tool names.
- **Two-step exfiltration hid between 3-gram windows.** The scorer now
  checks unseen 2-grams as well as 3-grams.
- **Rug pull needed both fields.** A description-only event silently
  produced nothing. A description change now fires even when no schema is
  present; with both fields present, the classic rule (description changed,
  schema identical) still applies.
- **False positives on tiny baselines.** Training on fewer than 20 events
  now prints a warning, and alerts raised against such a thin baseline are
  marked low-confidence.
- **Doc corrections.** `agent-hunter validate` validates a YAML config file,
  not a telemetry file. The detectors table now matches the code exactly
  (`memory_poison` AML.T0080, `rug_pull` AML.T0099 / ASI02, `drift`
  AML.T0019 / ASI01).

### Added

- Tests for the `goal_hijack` and `memory_poison` detectors and for the
  `litellm`, `otel`, and `mcp_proxy` adapters.

## [0.1.0] - 2026-12-04

### Added

- Initial release: behavioral baselining (3-gram tool sequences).
- Detectors: goal hijack (ASI01), tool misuse (ASI02), memory poisoning (ASI06),
  MCP rug pull, plan drift.
- Adapters: JSONL, LiteLLM, OpenTelemetry, MCP proxy.
- MITRE ATLAS + OWASP ASI mapping (AML.T0086, AML.T0051, AML.T0099, AML.T0080,
  AML.T0019, AML.T0000).
- SARIF 2.1.0, JSON and Rich console reporting.
- Typer CLI: `baseline train`, `hunt`, `validate`, `version`.
- Sentinel policy engine (block + SOC notify on critical AML.T0086 hits).
- Dockerfile + docker-compose.
