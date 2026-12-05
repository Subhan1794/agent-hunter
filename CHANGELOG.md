# Changelog

All notable changes to Agent Hunter are documented here. The format is based
on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.6.0] - 2026-12-05

> v0.6.0 is the one-click cloud gateway release: a new person can use
> Agent Hunter in 30 seconds, with any major provider, from one
> integration — and the tool keeps teaching itself from the traffic
> it sees.

### Added

- **One-click cloud gateway (`agent-hunter gateway`).** Stdlib-only
  local HTTP gateway on `127.0.0.1:8787`, OpenAI-compatible
  `POST /v1/chat/completions` (streaming and non-streaming) plus
  `GET /healthz`. Provider presets for OpenAI, Gemini, Grok,
  DeepSeek, OpenRouter, and local Ollama. Sessions are logged as
  JSONL with live Pipeline detection; `Authorization` is stripped
  from traces. See [docs/gateway.md](docs/gateway.md).
- **Setup wizard (`agent-hunter setup`).** Interactive setup (or
  `--yes` for scripts): picks a provider, asks for the key with
  hidden input (`getpass`, no echo) or reads the provider env var
  if set, validates it with a cheap `GET /v1/models` call, stores
  it in `~/.config/agent-hunter/credentials.json` (mode 0600, dir
  0700, one entry per provider), writes the provider preset into
  `config.yaml`, and prints the exact one-line integration per
  framework (OpenAI SDK `base_url`, LangChain/LiteLLM, generic
  HTTP). The key never goes into `config.yaml`, the repo, traces,
  or logs; listing shows only the last 4 characters;
  `setup --remove-provider <name>` deletes a stored key. An env
  var, when set, always wins over a stored key.
- **Auto self-training.** Sessions that raise no alert are learned
  into the baseline automatically; alert sessions are never
  learned. Writes are atomic (temp file + rename) with a backup of
  the previous baseline. See [docs/self-learning.md](docs/self-learning.md).
- **Self-filtering.** Sequences seen in at least 5 clean sessions
  stop alerting, and the token budget adapts to healthy traffic
  (1.5x the highest healthy session total).
- **`agent-hunter learn`.** `learn --status` shows what the mind
  has learned (sessions, sequences, adaptive budget, last learn
  time); `learn --reset` clears the learned state.
- **Control panel (`agent-hunter panel`).** A local web UI on
  `127.0.0.1:8081` behind a username+password login (salted scrypt
  hash, standard library). Pages: overview, providers, alerts,
  sessions, learning, settings. One-click connect for all 15
  providers (see below) — paste the key, the panel validates it
  with a cheap models-list call before saving, and the card flips
  to Connected. See [docs/panel.md](docs/panel.md).
- **Fernet encryption of stored secrets.** Provider keys and
  panel-entered webhook/SMTP settings are encrypted with Fernet
  (`cryptography` package); the Fernet key is derived from the
  login password with PBKDF2, so it exists only in memory while
  logged in. The login password itself is never stored (salted
  scrypt hash only). Traces, sessions logs, reports, and the
  learning log are NOT encrypted — same files the gateway writes.
  Forgot password has no recovery: `setup --reset-login`
  destroys the login and the encrypted store with it, and every
  stored key must be re-entered.
- **15 one-click providers.** OpenAI/ChatGPT, Gemini, Grok,
  Claude, Kimi, DeepSeek, OpenRouter, Ollama, Mistral,
  Perplexity, Cohere, Together, Fireworks, Groq, Azure OpenAI.
  Claude's key is stored and validated in the panel, but gateway
  forwarding is OpenAI-compatible only — Claude traffic goes via
  the LiteLLM callback adapter. Azure OpenAI needs its endpoint
  URL as well as the key. An env var, when set, always wins over
  a stored key.
- **Panel notifications — auto-notify toggle + test button.**
  Settings holds an auto-notify switch (off by default) and a Test
  button; both reuse the existing `notify()` path — only
  Critical/High alerts are ever sent, at most 10 per message,
  through Slack, Discord, and SMTP as configured. The test sends
  one synthetic Critical test alert and reports per-channel
  success; unconfigured channels are skipped, never failed.

### Changed

- Version 0.6.0. The operator Deployment image is now
  `agent-hunter:0.6.0`.

## [0.5.0] - 2026-12-05

> v0.5.0 adds the Kubernetes operator — the remaining item from the
> v0.4.0 "whole bug project" list. Agent Hunter now runs inside a
> cluster as a real controller: custom resources, reconciliation, and
> the same in-process detection Pipeline as the CLI, with no
> duplicated detection logic.

### Added

- **Kubernetes operator (`k8s_operator/`).** Stdlib-only controller
  (`urllib` for the Kubernetes API — no kubernetes client
  dependency) that watches `AgentHunterScan` CRs and runs the real
  in-process detection Pipeline for each one: the trace, baseline,
  and config are staged into temp files and handed to
  `Pipeline` exactly as `agent-hunter hunt` does. Two run modes:
  `--once` (process every due Scan once and exit) and the default
  watch mode (list → watch → re-list on a resync interval, default
  60s, so `spec.schedule` cron re-runs are honoured). API errors
  never crash the loop: a failed Scan gets phase `Failed` with the
  error in `status.message`, and watch disconnects re-list with
  backoff. See [docs/operator.md](docs/operator.md).
- **Custom resources (v1alpha1, group `agenthunter.io`).**
  `AgentHunterScan` (short name `ahscan`): one hunt run over a
  trace — `spec.traceConfigMap` (ConfigMap key `trace.jsonl`) or
  `spec.traceInline`, optional `spec.baselineConfigMap` (key
  `baseline.json`), `spec.configConfigMap` (key `config.yaml`),
  `spec.policyRef`, `spec.adapter` (`jsonl` / `litellm` / `otel`,
  default `jsonl`), `spec.failOn` (default `critical`; `none`
  never fails on alerts), `spec.schedule` (optional 5-field cron).
  Status reports `phase` (`Pending` / `Running` / `Succeeded` /
  `Failed`), `alertsFound`, `lastRun`, `message`,
  `observedGeneration`, and `blockedSessions`.
  `AgentHunterPolicy` (short name `ahpolicy`): reusable
  enforcement / budget / notifier settings a Scan references by
  name — `enforcement.enabled` (DEFAULT OFF, admin opt-in, exactly
  as in the CLI), `enforcement.blockOn` (default `critical`,
  `high`), `budget.maxTokensPerSession` (0 disables the guard),
  `notifiers.slackWebhook` / `discordWebhook` / `emailTo`. A
  Policy is pure configuration: no status, no controller action of
  its own. SMTP credentials never go in a CR — they come from the
  operator's own config/env.
- **RBAC, Deployment, Dockerfile.** Least-privilege RBAC (read
  Scans/Policies and ConfigMaps; write back Scan status only);
  single-replica Deployment (`agent-hunter:0.5.0`,
  `imagePullPolicy: IfNotPresent`, namespace from
  `AGENT_HUNTER_NAMESPACE`); `python:3.12-slim` image that installs
  the package from the repo and runs
  `k8s_operator/run_controller.py` as its entrypoint. Install with
  `kubectl apply -k k8s_operator/deploy`.
- **Operator smoke test (`scripts/operator-smoke.sh`).** Validates
  every operator YAML, proves the controller imports, and runs the
  controller `--once` against the mock API server
  (`k8s_operator/tests-stub/mock_apiserver.py`), asserting the seeded
  scans land in the expected phases: `demo-scan` Failed with
  alerts, `healthy-scan` Succeeded with 0 alerts, `policy-scan`
  Failed with alerts and blocked session `evil`. Needs no live
  cluster and no Docker.
- **Cron scheduling for scans.** Minimal 5-field cron matcher
  (`k8s_operator/controller/cron.py`, stdlib only): `*`, lists,
  ranges, steps, month/weekday names, standard day-of-month /
  day-of-week semantics.

### Removed

- **Legacy `src/agent_hunter/` package directory.** The old
  package (kept alongside the renamed `src/agenthunter/` since the
  v0.1.0 rename) is deleted from the repo. Repo cleanup only: the
  installed package has been `agenthunter` since the rename, so no
  import, CLI command, or behavior changes.

### Fixed

- **Operator package renamed `operator/` → `k8s_operator/`.** The
  old name collided with the Python standard-library `operator`
  module: plain `pytest` imports the stdlib module first (pytest's
  own startup imports), so all three operator test files failed at
  collection with `ModuleNotFoundError: No module named
  'operator.controller'; 'operator' is not a package` (CI run #71).
  `python -m pytest` masked it locally (the `-m` flag puts the repo
  root first on `sys.path`), which is why it only showed up on CI.
  The rename removes the collision entirely; the PEP 562 shim and
  the launcher's `sys.modules` workaround are deleted with it.
- **Bad `spec.schedule` no longer crashes the controller loop.** An
  invalid cron expression raised `ValueError` out of
  `should_process`, which `run()` did not catch — the whole watch
  loop died. The schedule is now validated in `_run_scan`, so the
  offending Scan fails with phase `Failed` and a clear message
  instead (regression test
  `test_bad_cron_fails_the_scan_not_the_loop`).

### Known limits (honest)

- The operator image is **not built or published** — no Docker in
  the dev sandbox, and the Deployment still references the local
  image name `agent-hunter:0.5.0` (replace with your published
  image, e.g. `ghcr.io/subhan1794/agent-hunter-operator:0.5.0`).
- **Single replica, no leader election** — the controller is one
  watch loop; a second replica would race on status updates.
- **End-to-end behavior is unproven on a live cluster** — the
  smoke test proves the logic against the mock API server only.
  The CRDs, RBAC, and manifests are validated YAML, not
  cluster-applied.

## [0.4.0] - 2026-12-05

> v0.4.0 is the complete agent-security platform release — the "whole
> bug project": detection, enforcement, budgets, notifications, a live
> dashboard, replay, and a benchmark. All seven features are
> implemented and wired into the CLI.

### Added

- **Live blocking via MCP proxy.** Admin-optional enforcement:
  `enforcement.enabled` (DEFAULT OFF — admin opt-in) with
  `enforcement.block_on` (severity list, default
  `["critical", "high"]`). Once a session raises a blocking-severity
  alert, the `McpProxyEnforcer` refuses that session's further tool
  calls with a JSON-RPC error (code -32000). See
  [docs/enforcement.md](docs/enforcement.md).
- **Secrets-leak detector.** 10th detector, wired into the pipeline:
  credential regexes (AWS keys, GitHub/Slack tokens, private keys,
  JWTs) plus a Shannon-entropy check (min 4.5) on sensitive-key
  values. Configurable via `secrets_leak.patterns`.
  AML.T0086 / ASI02 / High.
- **Token budget guard.** `budget.max_tokens_per_session` (default
  100,000; 0 disables it); one Critical alert per over-budget session,
  auto-blocked when enforcement is on. Token counts from the events'
  token fields, else a ~4-chars-per-token estimate. Overridable per
  run with `hunt --budget N`.
- **Notifiers.** Slack and Discord webhooks plus SMTP email
  (`reporting/notifiers.py`), wired into `hunt --notify` (opt-in per
  run). Only Critical/High alerts are ever notified; webhook URLs from
  config or environment, SMTP password from
  `AGENT_HUNTER_SMTP_PASSWORD` only. See
  [docs/notifiers.md](docs/notifiers.md).
- **Web dashboard.** Stdlib-only dashboard (`agent-hunter dashboard`):
  serves a JSON report as an HTML page (counts by severity/detector,
  SVG bars, alerts table) plus an `/api/alerts` endpoint; binds
  127.0.0.1 by default.
- **Session replay.** `agent-hunter replay`: re-runs a saved trace
  event by event with each alert inline at the checkpoint where it
  first became detectable (real `Pipeline.run_events` calls; stride
  10 over 200 events).
- **Eval benchmark.** `agent-hunter eval` scores the detectors
  against labeled traces: per-detector TP / FP / FN, detection rate
  (TP / (TP + FN)), and a false-positive summary over benign traces.
  Labels via `<name>.expected.json` sidecars or a directory
  `manifest.json`; example traces ship under `examples/eval/`.

## [0.3.0] - 2026-12-04

> v0.3.0 shipped in full — all items below are released and CI green
> on the final commit (96 passed, 2 skipped, coverage 87.57%).

### Added

- **Prompt-injection detector.** Known injection patterns in tool
  inputs and descriptions (11 default patterns, configurable via
  `prompt_injection.patterns`). AML.T0051 / ASI01 / High.
- **Resource-abuse detector.** Per-session event-rate and token
  totals vs the baseline (mean + 3σ, `resource_abuse.sigma` configurable);
  stays silent when the baseline has no rate/token stats. AML.T0086 /
  ASI02 / Medium.
- **Context-trap / token-exhaustion detector.** Protects an agent
  sent to explore a target from planted token-draining fake content:
  context flooding, giant repetitive outputs, recursive links, tar-pit
  pages. The policy can BLOCK or pause the run when it fires.
  AML.T0051 / ASI01 / High.
- **Exfiltration payload checks.** Payload-size and
  unknown-domain checks on top of the read → send pair rule.
- **Incremental learning.** Fold new healthy traffic into an
  existing baseline (`baseline train --update`) so legitimate behavior
  drift stops raising false positives.
- **Per-environment baselines.** Separate baselines per
  deployment environment (`--env dev` vs `--env prod`).
- **Interactive TUI.** A Textual terminal UI (`agent-hunter tui`)
  for exploring alerts and drilling into evidence.
- **Integrations.** Splunk and Elastic configurations, a Grafana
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
