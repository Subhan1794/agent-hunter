# Gateway Guide — the One-Click Cloud Gateway

The gateway is the v0.6.0 answer to "how does a new person use this?" — one integration, then every request an agent makes flows through Agent Hunter: ChatGPT, Gemini, Grok, DeepSeek, OpenRouter, or a local Ollama model, all from the same local endpoint.

## The idea in one paragraph

`agent-hunter gateway` is a small local HTTP server (Python standard library only — no extra dependencies). It speaks the OpenAI chat-completions API, so any OpenAI-compatible client can point at it with a single `base_url` change. For each request it forwards the call to the real provider upstream, streams the answer back to your app, logs the session as JSONL, and runs the live Pipeline on it. Detection happens on your traffic, on your machine, in real time.

## 30-second start

```bash
agent-hunter setup          # pick a provider, paste the key (hidden input)
agent-hunter gateway        # serves on http://127.0.0.1:8787
```

Then point your app at the gateway — `setup` prints the exact one-liner for your framework:

```python
from openai import OpenAI
client = OpenAI(base_url="http://127.0.0.1:8787/v1", api_key="not-needed")
```

That is the whole integration. No code change in your agent beyond the `base_url`.

## Starting the gateway

```bash
agent-hunter gateway
agent-hunter gateway --host 127.0.0.1 --port 8787 --provider openai
agent-hunter gateway --config config.yaml --baseline model.json
```

Defaults: host `127.0.0.1`, port `8787`, provider and baseline from `config.yaml` (written by `agent-hunter setup`). The gateway prints its listening address, the active provider, and the sessions-log path on startup. `agent-hunter gateway --help` is authoritative for the flags.

> **Localhost only, by design.** The gateway binds `127.0.0.1` by default and has **no auth on its port** — anyone who can reach the port can use your stored provider key. That is why it binds loopback. Pass `--host` to bind elsewhere only if you understand that risk and protect the port yourself (firewall, reverse proxy with auth).

## Endpoints

### `POST /v1/chat/completions`

OpenAI-compatible chat completions. Both modes work:

- **Non-streaming** (`"stream": false` or absent): the gateway forwards the request, waits for the full upstream response, logs the completed session, runs detection, and returns the response.
- **Streaming** (`"stream": true`): the gateway forwards the request and relays the upstream server-sent events (SSE) to your client as they arrive. Deltas are reassembled best-effort into the full response for logging and detection — detection runs on the completed session, so an alert about a streamed session lands after the stream ends, not mid-chunk.

The request body is forwarded as-is (model, messages, temperature, tools, and tool-call definitions included). The response shape is the provider's shape, passed through unchanged.

### `GET /healthz`

Liveness check. Returns HTTP 200 with a small JSON status payload (`status: "ok"` plus the active provider) when the gateway is up. Use it for scripts, process managers, and smoke tests:

```bash
curl http://127.0.0.1:8787/healthz
```

Any other path returns 404; any method other than the ones above returns 405.

## Providers

| Provider | Base URL | Key env var | Notes |
|---|---|---|---|
| OpenAI / ChatGPT | `https://api.openai.com/v1` | `OPENAI_API_KEY` | The reference OpenAI-compatible API. |
| Gemini | `https://generativelanguage.googleapis.com/v1beta/openai/` | `GEMINI_API_KEY` | Google's OpenAI-compatible endpoint. |
| Grok (xAI) | `https://api.x.ai/v1` | `XAI_API_KEY` | |
| DeepSeek | `https://api.deepseek.com/v1` | `DEEPSEEK_API_KEY` | |
| OpenRouter | `https://openrouter.ai/api/v1` | `OPENROUTER_API_KEY` | One key, many models. |
| Ollama (local) | `http://localhost:11434/v1` | — (no key) | Runs on your own machine; nothing leaves it. |

Anthropic's native API is **not** OpenAI-compatible, so it does not go through the gateway — use the LiteLLM callback adapter for Anthropic traffic (see the [Adapters](../README.md#adapters) table).

The model comes from the request itself — the gateway does not validate or rewrite it. If the model name is wrong for the provider, the provider returns the error and the gateway passes it through.

## Keys — how they flow

Keys are handled inside the tool, never on a command line:

1. `agent-hunter setup` asks for the key with hidden input (`getpass`, no echo) — or reads the provider's environment variable if one is already set.
2. The key is validated with a cheap `GET /v1/models` call **before** anything is saved. A bad key fails setup with a clear error; nothing is stored.
3. A valid key is stored in `~/.config/agent-hunter/credentials.json` — file mode `0600`, directory mode `0700`, one entry per provider. The key never goes into `config.yaml`, the repo, traces, or logs.
4. `setup` writes the chosen provider preset into `config.yaml` and prints the exact one-line integration for your framework (OpenAI SDK `base_url`, LangChain / LiteLLM equivalent, generic HTTP).
5. The gateway uses the stored key automatically — no key on the gateway command line. An environment variable, when set, **always wins** over a stored key.

Managing stored keys:

```bash
agent-hunter setup                    # add or replace a provider key
agent-hunter setup --remove-provider openai   # delete a stored key
```

Listing stored keys shows only the last 4 characters of each key, never the full value.

> **A stored key on disk is only as safe as the machine.** The credentials file is mode `0600` but **not encrypted** — anyone with read access to your user account (or a backup of your home directory) can read it. Treat the machine as the trust boundary. OS-keyring support is a planned future improvement. Never commit the credentials file, and never paste a key into a shared terminal session.

## What the gateway logs

Every session is appended as JSONL to the sessions log (the gateway prints the path on startup; by default it lives under `~/.config/agent-hunter/`). One JSON object per event, in the canonical `AgentEvent` shape (see [Telemetry Schema](telemetry-schema.md)): `session_id`, `timestamp`, `action_type` (`tool_call` / `tool_response` / `decision` / `error`), `tool_name`, `tool_params_hash`, `target_uri`, plus the raw record.

Two things are stripped before anything is written:

- **`Authorization` headers are removed.** The key is never in a trace or a log.
- **Secrets in tool inputs/outputs are masked by the secrets-leak detector** the same way they are in hunt reports.

The sessions log is the input for everything else: `agent-hunter hunt` can re-score it offline, `agent-hunter replay` can walk it event by event, and the self-learning loop reads it to train the baseline (see [Self-Learning](self-learning.md)).

## Enforcement through the gateway

Detection runs live on every session. What happens when an alert fires depends on `enforcement.enabled` in `config.yaml` (default **off** — the same admin opt-in as the MCP proxy):

- **Off (default):** alerts are recorded and reported; traffic flows normally.
- **On:** a session that raises a blocking-severity alert (`block_on`, default `critical` + `high`) is refused further completions — the gateway answers with an error carrying the alert details instead of forwarding to the provider. The refusal is a JSON-RPC error with code `-32000` (server error), the same shape the MCP proxy enforcer returns (`block_error` in `engine/enforcement.py`) — a client that speaks JSON-RPC sees a normal server error, not a dropped connection. The first request still goes through (the alert only exists after detection); the session cannot keep running after it has been caught.

The same `budget.max_tokens_per_session` guard applies per session, and `hunt --notify` / notifier settings apply to gateway alerts the same way they apply to hunt alerts.

## Config keys

The gateway reads its settings from `config.yaml` (written by `setup`; the generated file is authoritative — `agent-hunter validate --config config.yaml` checks it):

```yaml
gateway:
  host: 127.0.0.1        # bind address; 127.0.0.1 by default, never 0.0.0.0 unless you mean it
  port: 8787             # listen port
  provider: openai       # preset name: openai, gemini, grok, deepseek, openrouter, ollama
  # sessions_file: ~/.config/agent-hunter/sessions.jsonl   # override the sessions log path

enforcement:
  enabled: false         # admin opt-in; when true, blocking-severity alerts refuse the session
  block_on: ["critical", "high"]

budget:
  max_tokens_per_session: 100000   # 0 disables; self-learning adapts this (see self-learning.md)
```

## Troubleshooting

- **Port in use (`address already in use`).** Another gateway (or another program) already holds `8787`. Stop it, or start this one on another port: `agent-hunter gateway --port 8788` — and point your app at the new port.
- **Missing key (`no API key configured`).** Run `agent-hunter setup` and paste the key, or set the provider env var (`OPENAI_API_KEY`, etc.). The env var wins over a stored key when both exist.
- **Upstream 401 (`incorrect API key`).** The provider rejected the stored key — it may be revoked, expired, or for the wrong provider. Re-run `agent-hunter setup` for that provider and paste a fresh key. The gateway passes upstream errors through unchanged, so the provider's message is what you see.
- **Gateway sees no traffic.** Your app is probably calling the provider directly. Check the client's `base_url` — it must be `http://127.0.0.1:8787/v1` (note the `/v1`). Any SDK call that does not use the gateway's base URL bypasses it completely and is invisible.
- **Streaming looks stuck or empty.** The client must accept `text/event-stream` and read incrementally. Some clients buffer the whole stream before returning — that is the client, not the gateway. If the client disconnects mid-stream, the session is still logged with whatever arrived.
- **Tool-call arguments look truncated in the log.** Streamed tool-call arguments arrive split across many deltas and are reassembled best-effort. If the stream ends early (client disconnect, upstream cut), the reassembled arguments may be incomplete — the log keeps what arrived and marks the session accordingly.
- **Model not found (upstream 404).** The model name comes from your request, not from the gateway. Check the name against the provider's model list (`GET /v1/models` against the provider, or the provider dashboard).
- **`/healthz` does not answer.** The gateway is not running, or it is on another port/host. Start it and check the address it prints on startup.

## Honest limits

- **Localhost only by default, no auth on the port.** Bind `0.0.0.0` only behind your own auth.
- **Only traffic sent through it is seen.** Direct SDK calls that bypass `base_url` are invisible — the gateway cannot intercept what never reaches it.
- **Streaming tool-call arguments are reassembled best-effort.** A cut stream can leave partial arguments in the log.
- **Detection runs on the completed session.** A streamed attack is caught when the session completes, not mid-chunk.
- **Live provider testing was not done in the sandbox.** There were no keys and no provider network there — each provider preset needs a real key on a real machine to verify end to end.
