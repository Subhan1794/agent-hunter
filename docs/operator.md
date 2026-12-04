# Kubernetes Operator

Agent Hunter runs inside a cluster as a real controller — not just a Deployment manifest. You declare a hunt as a custom resource (`AgentHunterScan`); the operator runs the same in-process detection Pipeline as the `agent-hunter hunt` CLI and writes the outcome back to the resource's `.status`. No detection logic is duplicated: the trace, baseline, and config are staged into temp files and handed to `Pipeline` exactly as the CLI does.

## Install

```bash
kubectl apply -k operator/deploy
```

This installs, in namespace `agent-hunter`:

- The `AgentHunterScan` and `AgentHunterPolicy` CRDs (v1alpha1, group `agenthunter.io`).
- Least-privilege RBAC: a ServiceAccount, a ClusterRole (read Scans/Policies and ConfigMaps; write back Scan status only), and its binding.
- A single-replica Deployment running `python /app/operator/run_controller.py --resync-seconds 60`.

The image is `agent-hunter:0.5.0` with `imagePullPolicy: IfNotPresent` — **it is not built or published** (no Docker in the dev sandbox). Replace it with your published image, e.g. `ghcr.io/subhan1794/agent-hunter-operator:0.5.0`, before applying in a real cluster. The namespace comes from the `AGENT_HUNTER_NAMESPACE` env var (default `agent-hunter`).

To remove everything: `kubectl delete -k operator/deploy`.

## AgentHunterScan

One hunt run over an agent telemetry trace. Short name: `ahscan`. Scope: Namespaced.

### Spec fields

| Field | Type | Default | What it does |
|---|---|---|---|
| `traceConfigMap` | string | — | ConfigMap in the same namespace holding the JSONL trace under key `trace.jsonl`. Exactly one of this and `traceInline` must be set. |
| `traceInline` | string | — | The JSONL trace text itself (one event per line). Use for small traces; prefer `traceConfigMap` for anything large. |
| `baselineConfigMap` | string | — | ConfigMap holding the trained baseline under key `baseline.json` (a file produced by `agent-hunter baseline train`). Optional — without it the run uses an empty baseline: alerts still fire, but confidence is `low` (the pipeline's baseline-maturity rule). |
| `configConfigMap` | string | — | ConfigMap holding a YAML config under key `config.yaml` (same shape as `configs/default.yaml`). Optional. |
| `policyRef` | string | — | Name of an `AgentHunterPolicy` in the same namespace; its enforcement / budget / notifier settings overlay this run's config. Optional. |
| `adapter` | enum | `jsonl` | Telemetry format of the trace (`jsonl`, `litellm`, `otel`) — same adapters as `agent-hunter hunt --adapter`. |
| `failOn` | enum | `critical` | The scan's phase becomes `Failed` when an alert of this severity or higher fires. `none` never fails on alerts. Mirrors the CLI `--fail-on` flag. |
| `schedule` | string | — | Optional 5-field cron expression (`"* * * * *"`). When set, the operator re-runs the scan whenever the cron fires. Without it the scan runs once per spec change. |

### Status fields

| Field | What it means |
|---|---|
| `phase` | `Pending` (never run), `Running` (run in progress), `Succeeded` (run finished without failing alerts, or with `failOn: none`), `Failed` (the run errored, or a failing alert fired). |
| `alertsFound` | Number of alerts the last run produced. |
| `lastRun` | UTC timestamp of the last run. |
| `message` | Human-readable outcome of the last run (alert breakdown, highest-severity alert, or the error that failed the run). |
| `observedGeneration` | The `metadata.generation` the last run was based on; the operator re-runs when this differs from the current generation. |
| `blockedSessions` | Sessions enforcement blocked during the last run (empty unless the policy enabled enforcement and a blocking alert fired). |

### Example

```yaml
apiVersion: agenthunter.io/v1alpha1
kind: AgentHunterScan
metadata:
  name: demo-scan
  namespace: agent-hunter
spec:
  traceConfigMap: demo-trace
  baselineConfigMap: demo-baseline
  failOn: critical
```

```bash
kubectl get ahscan demo-scan
# NAME        PHASE      ALERTS   LAST RUN
# demo-scan   Failed     2        2026-12-05T...
kubectl describe ahscan demo-scan   # status.message has the alert breakdown
```

### When a Scan re-runs

A Scan is (re-)processed when its `metadata.generation` differs from `status.observedGeneration`, when it has never run, or when its cron schedule fired since `status.lastRun`. Editing the spec bumps `generation`, so an edit re-runs the hunt.

## AgentHunterPolicy

Reusable enforcement / budget / notifier settings for Scans. Short name: `ahpolicy`. Scope: Namespaced. A Scan references a Policy by name (`spec.policyRef`). The Policy's fields overlay the run's config, section by section, exactly as the same keys would in a YAML config file (see `src/agenthunter/utils/config.py` `DEFAULT_CONFIG`).

| Field | Type | Default | What it does |
|---|---|---|---|
| `enforcement.enabled` | bool | `false` | When true, sessions that raise a blocking alert are blocked. **DEFAULT IS OFF — an admin must opt in**, exactly as in the CLI. |
| `enforcement.blockOn` | list | `[critical, high]` | Severities that block a session when enforcement is enabled. |
| `budget.maxTokensPerSession` | int | `100000` | Per-session token budget. A session over budget raises a Critical alert (and is blocked when enforcement is on). `0` disables the guard. |
| `notifiers.slackWebhook` | string | — | Slack incoming-webhook URL for Critical/High alerts. Prefer a Secret reference in production — a plain URL in the CR is visible to anyone who can read the Policy. |
| `notifiers.discordWebhook` | string | — | Discord webhook URL for Critical/High alerts (same visibility note). |
| `notifiers.emailTo` | list | — | Recipient addresses for email alerts. SMTP host/credentials come from the operator's own config/env, **never from the CR** — the SMTP password is never written into a CR. |

A Policy is pure configuration: it has no status and no controller action of its own. All fields are optional; an empty Policy applies the built-in defaults.

### Examples

Strict policy — block on High/Critical, tight budget, page Slack:

```yaml
apiVersion: agenthunter.io/v1alpha1
kind: AgentHunterPolicy
metadata:
  name: strict
  namespace: agent-hunter
spec:
  enforcement:
    enabled: true
    blockOn: [critical, high]
  budget:
    maxTokensPerSession: 50000
  notifiers:
    slackWebhook: https://hooks.slack.com/services/...
```

```yaml
# a Scan that runs under it
spec:
  traceConfigMap: demo-trace
  policyRef: strict
```

Observe-only policy — alerts only, never blocks, no budget:

```yaml
apiVersion: agenthunter.io/v1alpha1
kind: AgentHunterPolicy
metadata:
  name: observe-only
  namespace: agent-hunter
spec:
  enforcement:
    enabled: false
  budget:
    maxTokensPerSession: 0
```

## Running the controller

The controller is stdlib-only: it talks to the Kubernetes API with `urllib` — no kubernetes client dependency. Two ways to reach the API server:

- **In-cluster:** `KUBERNETES_SERVICE_HOST` / `KUBERNETES_SERVICE_PORT` plus the ServiceAccount token and CA mounted by Kubernetes (automatic in the Deployment).
- **Local dev:** `--kubeconfig` (default `~/.kube/config`) with a bearer token and optional CA data / `insecure-skip-tls-verify`.

```
agent-hunter-operator --namespace agent-hunter [--kubeconfig PATH]
                      [--api-server URL] [--token TOKEN]
                      [--once] [--resync-seconds 60] [--log-level INFO]
```

| Flag | Default | What it does |
|---|---|---|
| `--namespace` | env `AGENT_HUNTER_NAMESPACE`, else `default` | Namespace to watch. |
| `--kubeconfig` | `~/.kube/config` | Path to kubeconfig (local dev; ignored in-cluster). |
| `--api-server` | — | API server URL (overrides kubeconfig / in-cluster discovery). |
| `--token` | — | Bearer token for the API server. |
| `--once` | off | Process every due Scan once, then exit. Used by the smoke test. |
| `--resync-seconds` | `60` | Watch timeout / resync interval in seconds. The default watch mode re-lists on this interval so cron schedules are honoured. |
| `--log-level` | `INFO` | `DEBUG`, `INFO`, `WARNING`, `ERROR`. |

Run modes: `--once` processes every due Scan once and exits; the default mode lists, watches, and re-lists forever. API errors never crash the loop — a failed Scan gets phase `Failed` with the error in `status.message`, and watch disconnects re-list with backoff. A connection failure at startup exits with code 2 (`cannot connect to Kubernetes`).

The controller runs as a script, not a module: `python operator/run_controller.py` (the Deployment does this). See [The `operator` name collision](#the-operator-name-collision).

## The smoke test

```bash
bash scripts/operator-smoke.sh
```

Docker is not available in the dev sandbox, so this script is the runnable proof instead. It needs no live cluster and no Docker:

1. Validates every operator YAML parses (`operator/crds/*.yaml`, `operator/deploy/*.yaml`).
2. Proves the controller imports — including the stdlib `operator` name-collision shim, and that `from operator import attrgetter` still works afterwards.
3. Runs the controller `--once` against the mock Kubernetes API stub (`operator/tests-stub/mock_apiserver.py`), asserting the seeded scans land in the expected phases:
   - `demo-scan` → `Failed` with alerts.
   - `healthy-scan` → `Succeeded` with 0 alerts.
   - `policy-scan` → `Failed` with alerts and `blockedSessions: ["evil"]` (the strict policy blocked session `evil`).

Exit code is 0 only if every step passes.

### What the smoke test proves vs what needs a live cluster

| Proved by the smoke test | Needs a live cluster (unproven) |
|---|---|
| All operator YAMLs parse and carry the expected kinds | `kubectl apply -k operator/deploy` succeeds against a real API server |
| The controller imports and the name-collision shim works | The image builds and runs in a Pod (`agent-hunter:0.5.0` is not built or published) |
| Scan reconciliation end to end: list → run Pipeline → write status | Real watch streams, resync, and cron re-runs over time |
| Policy overlay: enforcement blocks (`blockedSessions: ["evil"]` under the strict policy) | Webhook/SMTP delivery from inside a cluster (the seeded smoke-test policy carries no notifiers) |
| Cron parsing and due-checks | Nothing else — the cron matcher is pure stdlib and unit-tested |

## The `operator` name collision

The operator package shares its name with the Python standard library `operator` module. Two things keep that safe:

1. `operator/__init__.py` re-exports the stdlib module's public names **lazily** via PEP 562 `__getattr__` (the stdlib file is read and executed into the package namespace on first access), so code that does `from operator import attrgetter` (`typing`, `collections`, `enum`, and friends) keeps working after this package is imported. The module imports nothing at the top level, so the lazy load can never deadlock on the import chain that triggered it.
2. A Python that pre-loads the stdlib `operator` at startup (Debian's `sitecustomize` does) cannot import this package with a plain `import operator` — the launcher `operator/run_controller.py` drops the pre-loaded stdlib module from `sys.modules` first, puts the repo root on `sys.path`, and then imports the real controller. Always run the controller via the launcher, never via `python -m operator...`.

## Troubleshooting

- **`cannot connect to Kubernetes` (exit 2).** In-cluster: check the ServiceAccount token mount and that `KUBERNETES_SERVICE_HOST` is set. Locally: check `--kubeconfig` points at a valid kubeconfig (default `~/.kube/config`), or pass `--api-server` + `--token` directly.
- **Scan stuck in `Pending`.** The controller only watches one namespace (`--namespace` / `AGENT_HUNTER_NAMESPACE`). The Scan must be in that namespace. Check the controller logs for watch errors.
- **Scan `Failed` with a ConfigMap error in `status.message`.** The referenced ConfigMap must be in the same namespace as the Scan, with the trace under key `trace.jsonl` (baseline under `baseline.json`, config under `config.yaml`).
- **Alerts fire but confidence is `low`.** No baseline was supplied (`spec.baselineConfigMap` unset) — the run used an empty baseline. Train one with `agent-hunter baseline train` and put it in a ConfigMap.
- **Policy has no effect.** A Policy does nothing on its own — a Scan must reference it via `spec.policyRef`, and the Policy must be in the same namespace as the Scan. Enforcement also needs `enforcement.enabled: true` (default off).
- **Two replicas race on status updates.** The Deployment is single-replica on purpose — there is no leader election in v0.5.0. Run exactly one.
