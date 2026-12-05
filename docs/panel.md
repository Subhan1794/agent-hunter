# Control Panel — the Graphical Front Door

The panel is the v0.6.0 answer to "I don't want the CLI" — a local web UI for everything the gateway does. Open it, log in, click a provider, paste the key, and the gateway is live. Alerts, sessions, and the learning mind are all visible as pages instead of files.

```bash
agent-hunter panel        # serves on http://127.0.0.1:8081
```

First run asks you to create a login (username + password) before it serves anything. After that, the login screen guards every page.

> **Localhost only, by design.** The panel binds `127.0.0.1` by default and its only auth is the login form — it is **not hardened for the public internet** (no HTTPS, no rate limiting, no lockout — see [Honest limits](#honest-limits)). Bind it elsewhere only behind your own auth (reverse proxy, firewall, VPN).

## Pages

- **Overview.** Status cards: gateway up or down (probed via `GET /healthz` on the gateway port), providers connected, sessions seen, alerts by severity, and the learning state — what the mind has learned so far.
- **Providers.** One card per provider (15 — see below). Each card shows Connected or Not connected, the last validation time, and a Connect / Disconnect button. Connecting is one click: paste the key, the panel validates it, and the card flips to Connected.
- **Alerts.** The alerts from the latest reports, filterable by severity and detector — the same alerts `hunt` prints, as a table.
- **Sessions.** Recent sessions from the sessions log (the gateway's JSONL). Click a session to expand its events.
- **Learning.** What the mind knows: clean sessions learned, sequences known and how many reached the ≥5 suppression threshold, the current adaptive budget, and the last learn time — the same data as `agent-hunter learn --status`, plus a Reset button (same as `learn --reset`).
- **Settings.** Notifications (auto-notify toggle + test button — see below), and change password. Provider presets live in `config.yaml`; the panel edits them through `setup`, not by hand.

The panel reads state from disk — the sessions log, reports, and the learning log — the same files the CLI reads. It does not keep its own copy of your traffic.

## One-click provider connect

Click a provider card, paste the key into the password field (hidden input), click Connect. The panel:

1. Validates the key with a cheap models-list call against that provider's API **before** saving anything. A bad key fails with a clear error and nothing is stored.
2. Saves the key encrypted (see [Login & encryption](#login--encryption)) with the provider preset, and records the validation time.
3. The card shows Connected. The gateway picks the key up automatically — no restart, no key on any command line.

Disconnect removes the stored key for that provider. Listing a stored key shows only its last 4 characters, never the full value.

| Provider | Base URL | Key (env var) | Gateway? | Notes |
|---|---|---|---|---|
| OpenAI / ChatGPT | `https://api.openai.com/v1` | `OPENAI_API_KEY` | Yes | The reference OpenAI-compatible API. |
| Gemini | `https://generativelanguage.googleapis.com/v1beta/openai/` | `GEMINI_API_KEY` | Yes | Google's OpenAI-compatible endpoint. |
| Grok (xAI) | `https://api.x.ai/v1` | `XAI_API_KEY` | Yes | |
| Claude (Anthropic) | `https://api.anthropic.com/v1` | `ANTHROPIC_API_KEY` | No — LiteLLM adapter | Key is stored and validated in the panel; forwarding is OpenAI-compatible only, so Claude traffic goes through the LiteLLM callback adapter, not the gateway. |
| Kimi (Moonshot) | `https://api.moonshot.ai/v1` | `MOONSHOT_API_KEY` | Yes | |
| DeepSeek | `https://api.deepseek.com/v1` | `DEEPSEEK_API_KEY` | Yes | |
| OpenRouter | `https://openrouter.ai/api/v1` | `OPENROUTER_API_KEY` | Yes | One key, many models. |
| Ollama (local) | `http://localhost:11434/v1` | — (no key) | Yes | Runs on your own machine; nothing leaves it. Connect checks reachability instead of a key. |
| Mistral | `https://api.mistral.ai/v1` | `MISTRAL_API_KEY` | Yes | |
| Perplexity | `https://api.perplexity.ai` | `PERPLEXITY_API_KEY` | Yes | |
| Cohere | `https://api.cohere.com/compatibility/v1` | `COHERE_API_KEY` | Yes | Uses Cohere's OpenAI-compatibility endpoint. |
| Together | `https://api.together.xyz/v1` | `TOGETHER_API_KEY` | Yes | |
| Fireworks | `https://api.fireworks.ai/inference/v1` | `FIREWORKS_API_KEY` | Yes | |
| Groq | `https://api.groq.com/openai/v1` | `GROQ_API_KEY` | Yes | |
| Azure OpenAI | your endpoint (`https://<resource>.openai.azure.com`) | `AZURE_OPENAI_API_KEY` | Yes | Needs the endpoint URL as well as the key — the panel asks for both, plus the API version and deployment name. |

An environment variable, when set, always wins over a stored key — for every provider. The model comes from the request itself; the panel and the gateway never validate or rewrite it.

## Notifications — auto-notify toggle + test

Settings holds the notification switch and a Test button. Both reuse the existing notifiers (`notify()` in `reporting/notifiers.py`) — the panel adds no new delivery code:

- **Auto-notify toggle.** On: every Critical/High alert the gateway or a hunt produces is sent to the configured channels as it fires (the same as `hunt --notify`). Off: alerts are recorded and shown in the panel, but nothing is sent. The toggle is off by default.
- **Test button.** Sends one synthetic test alert (severity Critical, clearly marked as a test) through every configured channel, and reports per-channel success or failure. A channel that is not configured is skipped silently — never reported as a failure.
- **What is sent, always:** only **Critical and High** alerts, at most 10 per message (severity, detector, ATLAS/ASI, message). A Medium or Low alert never pages anyone, by design.
- **Channels:** Slack webhook (`notifications.slack_webhook` in `config.yaml`, or the `AGENT_HUNTER_SLACK_WEBHOOK` env var), Discord webhook (`notifications.discord_webhook` / `AGENT_HUNTER_DISCORD_WEBHOOK`), SMTP email (`notifications.smtp` + `notifications.email_to`; the SMTP password comes **only** from `AGENT_HUNTER_SMTP_PASSWORD` and is never written into a config file). For notifiers, a value in `config.yaml` takes precedence; the env var is the fallback. A failed post is logged and reported as failed, never raised.

## Login & encryption

### First run — create the login

The first `agent-hunter panel` start asks for a username and a password, twice. Choose a strong password: **it is the only key to the encrypted store.** The password itself is never stored. What is stored is a salted scrypt hash (`hashlib.scrypt`, standard library) plus the salt — verification re-hashes the entered password and compares.

### What is encrypted, and with what

Stored secrets are encrypted with **Fernet** (`cryptography` package, symmetric authenticated encryption). The Fernet key is derived from the login password with **PBKDF2** — so the encryption key exists only while you are logged in, and only in memory.

| Stored data | Protection |
|---|---|
| Provider API keys (the credentials store) | Fernet-encrypted |
| Webhook URLs / SMTP settings entered in the panel | Fernet-encrypted |
| Login password | Never stored — only a salted scrypt hash + salt |
| Provider presets (names, base URLs) in `config.yaml` | Not secret — plain text |
| Sessions log, traces, reports, learning log (JSONL on disk) | **Not encrypted** — same files the gateway writes; protect the machine |
| Keys from environment variables | Never touch disk through the panel — read at runtime only |

### Gateway unlock

The gateway needs provider keys to forward traffic, and the keys are encrypted. Two ways to run it:

- **Unlock at startup.** Starting `agent-hunter gateway` when an encrypted store exists prompts for the panel login password (hidden input). The store is unlocked in memory for that gateway process only.
- **Env-only fallback.** If you do not want a prompt, set the provider key as an environment variable instead — the gateway runs with env-provided keys and never touches the encrypted store.

Without an unlock and without an env key, the gateway starts but has no key configured: it reports the missing-key state and returns an error for completion requests until a key is available (see [Gateway troubleshooting](gateway.md#troubleshooting)).

### Forgot password — `setup --reset-login`

```bash
agent-hunter setup --reset-login
```

There is no password recovery, by design: the Fernet key came from the lost password, so the encrypted store **cannot be recovered**. Reset destroys the login credentials **and** the encrypted store with them — every stored provider key is gone and must be re-entered after you create a new login. The sessions log, baseline, and learning log are untouched (they were never encrypted). Re-entering keys is the price of the reset; write the password down somewhere safe the first time.

## Troubleshooting

- **Forgot password.** `agent-hunter setup --reset-login` (see above). There is no other way back in — that is the point of the encryption.
- **Wrong password.** The login is simply rejected; try again. **No lockout is specified in the current design** — repeated wrong passwords are not rate-limited or locked out. That is acceptable only because the panel binds loopback by default; if the panel is ever exposed beyond `127.0.0.1`, a lockout/rate-limit must be added first (see [Honest limits](#honest-limits)).
- **Port in use (`address already in use` on 8081).** Another panel (or another program) already holds the port. Stop it, or start this one on another port: `agent-hunter panel --port 8082` — and open that port in the browser.
- **Panel shows "gateway not running".** The panel and the gateway are separate processes. Start the gateway from the CLI (`agent-hunter gateway`) — the panel reads its status from the gateway's `GET /healthz` endpoint and shows the sessions it has logged.
- **Provider card stuck on "validating".** The validation call to the provider timed out or the network is down. Check the provider status page and your connection; the key was not saved — try Connect again.
- **Test notification says a channel failed.** The webhook URL or SMTP settings for that channel are wrong, or the channel is unreachable. The panel reports per-channel results; fix the failing channel's settings and test again. Unconfigured channels are skipped, not failed.
- **Login works but provider keys are gone after a reset.** Expected — see [Forgot password](#forgot-password--setup---reset-login). Re-enter the keys.

## Honest limits

- **Localhost only by default, login form as the only auth.** No HTTPS, no CSRF protection, no rate limiting, no lockout — the panel is a local operator UI, not a public service. Do not expose it to the internet as-is.
- **Password loss destroys the encrypted store.** Reset is the only recovery, and it deletes every stored key. There is no backdoor and no recovery key.
- **A stored key on disk is only as safe as the machine and the login password.** The credentials file is Fernet-encrypted, which is a real improvement over the mode-`0600` plain file — but anyone who can read the machine's memory while the panel is unlocked, or who knows the login password, can read the keys. The machine is the trust boundary.
- **Traces are not encrypted.** The sessions log, reports, and learning log sit on disk as JSONL, exactly as the gateway writes them. The panel encrypts secrets, not traffic.
- **`cryptography` is a new dependency for fresh installs.** It is already present in the dev environment (verified: 51.0.1 with Fernet), but a fresh `pip install` pulls it from the `dependencies` list — the code agent adds it there.
- **Live provider validation was not done in the sandbox.** There were no keys and no provider network there — each provider's one-click connect needs a real key on a real machine to verify end to end.
