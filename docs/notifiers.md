# Notifiers setup

> **Status: implemented in v0.4.0** — `reporting/notifiers.py` exists
> and is wired into `hunt --notify` (opt-in per run). The config keys
> below are the real interface.

## Why notifiers

A report nobody reads is a detector nobody hears. Notifiers push an
alert to the team the moment it fires, instead of waiting for someone
to open a report. Only **Critical and High** alerts are ever notified —
there is no per-notifier severity setting; a Medium or Low alert never
pages anyone, by design.

## Config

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

Webhook URLs may also come from the environment
(`AGENT_HUNTER_SLACK_WEBHOOK`, `AGENT_HUNTER_DISCORD_WEBHOOK`);
the SMTP password comes **only** from `AGENT_HUNTER_SMTP_PASSWORD`
and is never written into a config file. A notifier with nothing
configured is simply inactive — skipped silently, never reported as
a failure — and a failed post is logged and reported as `failed`,
never raised.

Notifications are sent only when the hunt is run with `--notify`
(opt-in, off by default):

```bash
agent-hunter hunt -i traces.jsonl -a jsonl -b model.json --notify
```

When notifications are sent, the rich output prints a
`Notifications: slack=ok, discord=failed, email=ok` line; the result
is also available to callers of `notify()` as a channel → success
mapping.

## Slack

1. In Slack, create an **Incoming Webhook** for the channel the SOC
   watches (Apps → Incoming Webhooks → Add to Slack).
2. Copy the webhook URL and put it in the `AGENT_HUNTER_SLACK_WEBHOOK`
   environment variable on the machine that runs the hunt — never in a
   committed file — or in `notifications.slack_webhook` in a local,
   gitignored config file.

A Slack notification is a short text summary: `agent-hunter: N
critical/high alert(s)`, then one line per alert —
`[SEVERITY] detector (ATLAS/ASI) — message` — up to 10 alerts per
message. That is enough to decide whether to open the full report.

## Discord

Same shape as Slack: create a **channel webhook** (Server Settings →
Integrations → Webhooks → New Webhook), put the URL in
`AGENT_HUNTER_DISCORD_WEBHOOK` (or `notifications.discord_webhook`).
Discord notifications carry the same summary text as Slack.

## SMTP email

1. Use a dedicated sending account (or an app password) — never a
   personal mailbox password.
2. `smtp.port` 587 with STARTTLS is the default expectation
   (`smtp.use_tls: true`); port 465 is SSL. If your server needs
   neither, set `smtp.use_tls: false` in the config — but prefer TLS.
3. Put the password in `AGENT_HUNTER_SMTP_PASSWORD`, never in the YAML.
4. `email_to` is a list of recipient addresses.

An email notification has the subject line
`agent-hunter: N critical/high alert(s)` and the same summary text as
Slack in the body.

## Secrets do not belong in the repo

Webhook URLs and SMTP passwords are credentials. Rules:

- Pass them through **environment variables** (`${VAR}` in the YAML),
  or a local config file that is gitignored.
- Never commit a real webhook URL or password to the repo, to an issue,
  or to a screenshot.
- If a secret ever lands in a commit, revoke it at the source (regenerate
  the Slack/Discord webhook, rotate the SMTP password) — deleting the
  commit does not un-leak it.

## Testing a notifier

After configuring, run a hunt against the malicious fixture — it always
fires a Critical alert — and confirm the notification arrives:

```bash
agent-hunter hunt -i tests/fixtures/malicious_trace.jsonl -a jsonl \
  -b model.json --config configs/default.yaml --notify
```

If nothing arrives: check that `--notify` was passed (notifications
are off unless the flag is given); check that the alert was Critical
or High (only those two severities are ever notified); check the
webhook URL / SMTP credentials and the `notifications` keys; then the
network path from the hunt machine to the webhook / SMTP host.
