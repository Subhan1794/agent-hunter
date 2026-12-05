# Roadmap

## Released

### v0.1.0 — 2026-12-04

- Behavioral baselining (3-gram tool sequences); detectors: goal hijack,
  tool misuse, memory poisoning, MCP rug pull, plan drift.
- Adapters: JSONL, LiteLLM, OpenTelemetry, MCP proxy.
- MITRE ATLAS + OWASP ASI mapping; SARIF 2.1.0, JSON, Rich reporting.
- Typer CLI: `baseline train`, `hunt`, `validate`, `version`.
- Sentinel policy engine; Dockerfile + docker-compose.

### v0.2.0 — 2026-12-04

- Semantic exfiltration detection (read → send by tool role, any tool
  names); 2-gram coverage; description-only rug pull.
- Baseline maturity: warning + low-confidence alerts below 20 events.
- Detector/ATLAS mappings corrected to match the code.

### v0.3.0 — 2026-12-04

- Prompt-injection detector (11 default patterns), resource-abuse
  detector (rate + tokens vs baseline), context-trap / token-exhaustion
  detector (token-draining fake content planted to trap an exploring
  agent).
- Exfiltration payload-size + unknown-domain checks.
- Incremental learning (`baseline train --update`); per-environment
  baselines (`--env`).
- Interactive TUI (`agent-hunter tui`); Splunk/Elastic configs, Grafana
  dashboard, Kubernetes deployment manifests under `integrations/`.
- Tutorial (goal-hijack deep-dive), community page, Show and Tell,
  three `good first issue` issues.

## v0.4.0

The complete agent-security platform release — the "whole bug project".
Detection was only half the job; this release adds enforcement, budgets,
notifications, a live dashboard, replay, and a benchmark. All seven
items are implemented and wired into the CLI:

- Live blocking via MCP proxy (admin-optional, off by default).
- Secrets-leak detector (10th detector, wired in).
- Token budget guard (`budget.max_tokens_per_session`).
- Notifiers: Slack + Discord webhooks, SMTP email (`hunt --notify`).
- Web dashboard (stdlib-only, `agent-hunter dashboard`).
- Session replay (`agent-hunter replay`).
- Eval benchmark (`agent-hunter eval` with labeled traces under
  `examples/eval/`).

## v0.5.0

The Kubernetes operator — the last item from the v0.4.0 "whole bug project" list. Agent Hunter now runs inside a cluster as a real controller:

- Custom resources `AgentHunterScan` / `AgentHunterPolicy` (v1alpha1, group `agenthunter.io`).
- Stdlib-only controller (`urllib` for the Kubernetes API, no kubernetes client dependency): `--once` mode + watch mode with resync, cron schedules, status write-back (`phase`, `alertsFound`, `blockedSessions`).
- Least-privilege RBAC, single-replica Deployment (`agent-hunter:0.5.0`), `python:3.12-slim` Dockerfile. Install with `kubectl apply -k k8s_operator/deploy`.
- Smoke test (`scripts/operator-smoke.sh`) proves the operator against a mock API server — no live cluster, no Docker.
- Repo cleanup: the legacy `src/agent_hunter/` package directory is deleted.

Honest limits, unchanged from the release notes: the image is not built or published (no Docker in the sandbox); single replica, no leader election; end-to-end behavior unproven on a live cluster.

## v0.6.0 — current release

The one-click cloud gateway — a new person can use Agent Hunter in 30 seconds, with any major provider, from one integration, and the tool keeps teaching itself from the traffic it sees:

- One-click cloud gateway (`agent-hunter gateway`): stdlib-only local HTTP gateway on `127.0.0.1:8787`, OpenAI-compatible `POST /v1/chat/completions` (streaming + non-streaming), provider presets for OpenAI, Gemini, Grok, DeepSeek, OpenRouter, and local Ollama; sessions logged as JSONL with live Pipeline detection.
- Setup wizard (`agent-hunter setup`): provider + key (hidden input or env var, validated with `GET /v1/models`) stored in `~/.config/agent-hunter/credentials.json` (0600), preset written to `config.yaml`, one-line integration printed per framework.
- Auto self-training: clean sessions learned into the baseline automatically; alert sessions never learned; atomic writes with backup.
- Self-filtering: sequences seen in ≥5 clean sessions stop alerting; token budget adapts to 1.5x the highest healthy session total.
- `agent-hunter learn --status` / `--reset`.

Honest limits: the gateway is localhost-only by default with no auth on its port; it only sees traffic sent through it. A stored key on disk is only as safe as the machine (0600 file, not encrypted — OS-keyring support is a future improvement). Live provider verification was not done in the sandbox (no keys, no provider network).

## Known unproven (not code gaps — proof gaps)

- **Live provider verification.** ChatGPT / Gemini / Grok with a real key — the sandbox had no keys and no provider network, so end-to-end verification of each provider preset is an open item for the user's machine.
- **Docker live-build.** The operator image and the main Dockerfile have never been built live — no Docker in the dev sandbox. `scripts/docker-smoke.sh` and `scripts/operator-smoke.sh` exist; the former is untested live.
- **Integrations live-runs.** The Splunk / Elastic / Grafana / K8s integration configs are syntactically validated only — never run against live instances.

## Future

- **Full Kubernetes operator.** DONE in v0.5.0 — custom resources, reconciliation, and the smoke test (`k8s_operator/`). The repo still ships plain deployment manifests (`integrations/k8s/`) for running the CLI in a cluster without the operator.
- **Managed cloud service.** A hosted version would lower the barrier
  for teams without dedicated infrastructure — but it needs real
  infrastructure (hosting, multi-tenancy, billing), not just code.
  Explicitly out of scope for the open-source releases.
- **PyPI release.** Publish `agent-hunter` to PyPI so `pip install
  agent-hunter` works without cloning.
- **More adapters.** Additional telemetry sources as the community asks
  for them (see [Show and Tell](docs/community.md)).

## Original plan (kept for history)

- **Week 1 — Scaffold:** project scaffold, Pydantic models, JSONL
  adapter; baseline trainer (3-gram Counter) + scorer (CUSUM);
  CLI `hunt` end-to-end.
- **Week 2 — First real adapter:** LiteLLM adapter, tool_misuse
  detector, SARIF output, README v1.
- **Week 3 — Detectors + quality:** 4 more detectors (goal hijack,
  memory poisoning, rug pull, drift), gates; tests ≥ 80% coverage,
  CI green.
- **Week 4 — Demo + launch:** demo GIF, launch on Hacker News + Reddit.
- **Month 2 — Dashboard:** FastAPI dashboard, Docker image,
  3 contributors.
- **Month 3 — PyPI v0.2:** PyPI v0.2, OTel adapter hardening, policy
  engine.
- **Month 6 — v1.0:** v1.0, 1K stars, 10 contributors, LiteLLM
  integration.
