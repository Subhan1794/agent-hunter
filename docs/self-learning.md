# Self-Learning — How the Mind Trains Itself

The gateway does not just watch traffic — it learns from it. This document is the full design: what is learned, what is never learned, the exact thresholds, the file formats, and the honest limits.

## The one rule

**A session that finishes with no alert is learned. A session that raised any alert is never learned.**

That single rule is what keeps a poisoned session from teaching the mind that an attack is normal. Everything else in this document is machinery around it.

## What is learned

From each clean session, the learner folds three things into the baseline:

- **Tool sequences.** The 2-grams and 3-grams of tool calls in the session (the same sequences the `tool_misuse` detector scores). A sequence your agent runs every day stops looking "unseen".
- **Token totals.** The session's total token count, which feeds the adaptive budget (below).
- **Destination domains.** Domains a SEND-like tool talked to in clean traffic only. A domain that has only ever appeared in clean sessions becomes known-safe; it never becomes known-safe from an alert session.

Learning happens automatically as sessions complete through the gateway. There is no manual retrain step — but the manual route still exists (`agent-hunter baseline train --update`) and does the same thing on a file of healthy traces.

## What is never learned

- **Any session with an alert** — of any severity, from any detector. A Low alert still disqualifies the whole session.
- **Any credential.** Keys never enter traces in the first place (`Authorization` is stripped before logging), so there is nothing credential-shaped to learn.
- **Anything from a blocked session.** A session refused by enforcement contributes nothing.
- **Tool parameters.** Only sequences, counts, and domains are learned — never the parameter values, never the message text. The mind learns *shapes*, not *content*.

## Self-filtering — the exact thresholds

Learning is only useful if it changes what alerts. Two suppression rules do that:

### 1. Known-safe sequences — ≥ 5 occurrences

A tool sequence seen in **at least 5 clean sessions** stops raising an unseen-sequence (`tool_misuse`) alert. Fewer than 5, and it still alerts — a sequence has to prove it is routine before the mind trusts it. The count is per sequence, and only clean sessions increment it.

### 2. Adaptive token budget — 1.5x the healthy maximum

The fixed `budget.max_tokens_per_session` default (100,000) is replaced by an adaptive budget once enough healthy traffic exists:

```
adaptive_budget = 1.5 × (highest token total of any clean session)
```

A session over the adaptive budget still raises its one Critical budget alert — the budget adapts to *your* traffic instead of a number chosen for someone else's agent. The fixed value in `config.yaml` remains the floor: the adaptive budget never goes below it, and setting `max_tokens_per_session: 0` still disables the guard entirely.

## Safety — caps, atomic writes, backups

- **Atomic writes.** The baseline is never overwritten in place. Learning writes a temp file and renames it over the old baseline, so a crash mid-write cannot leave a half-written baseline behind.
- **Backup.** The previous baseline is kept as a backup (`.bak` next to the baseline file) before every learning write. `learn --reset` restores from it.
- **Caps.** The learned state is capped so it cannot grow without bound: the number of stored learned sequences and the number of learned sessions are both bounded, oldest first out. The caps keep a long-running gateway's memory and baseline file small; exact cap values live in the `self_learning` config section.
- **Local only.** Learning reads the sessions log on this machine and writes the baseline on this machine. No session, sequence, or token count ever leaves the machine.

## `learning.jsonl` format

Each learned session appends one JSON object to the learning log:

```json
{"session_id": "…", "learned_at": "2026-12-05T10:00:00Z", "provider": "openai", "model": "gpt-4o", "sequences": [["read_file", "search"], ["search", "http_post"]], "token_total": 4200, "events": 12}
```

- `session_id` — the session that was learned (matches the sessions log).
- `learned_at` — when it was folded into the baseline (RFC 3339).
- `provider` / `model` — where the session ran.
- `sequences` — the 2-grams and 3-grams learned from this session.
- `token_total` — the session's token count, for the adaptive budget.
- `events` — event count in the session.

The learning log is the audit trail: it proves exactly which sessions taught the mind what. It contains no message text and no parameter values.

## Inspecting and resetting — `agent-hunter learn`

```bash
agent-hunter learn --status
agent-hunter learn --reset
```

`learn --status` prints what the mind has learned so far: clean sessions learned, sequences known (and how many have reached the ≥5 suppression threshold), the current adaptive budget and the healthy maximum it came from, and the last learn time. It reads state only — it never learns anything itself.

`learn --reset` clears the learned state and restores the baseline from the backup taken before learning started. Use it when the mind has learned something it should not have (for example, after a stretch of traffic that turned out to be hostile after the fact), or when you want a clean cold start. Reset does not delete the sessions log — the raw traffic stays, only the learned state goes.

## Config keys

Learning is configured in `config.yaml` (written by `setup`; the generated file is authoritative — `agent-hunter validate --config config.yaml` checks it):

```yaml
self_learning:
  enabled: true        # set false to stop auto-learning (manual `baseline train --update` still works)
  min_occurrences: 5   # clean sessions before a sequence stops alerting
  budget_multiplier: 1.5   # adaptive budget = multiplier × highest healthy session total
  # caps: bounded learned state, oldest first out (see the generated config for the values)
```

## Honest limits

- **Cold start.** A fresh baseline knows nothing, so the first sessions alert more. That is expected, not a bug — the mind has not seen your traffic yet. The ≥5 rule means the noisiest period is the first few sessions; it quiets down as clean traffic accumulates. Until then, alerts against a thin baseline are marked low-confidence (the baseline-maturity rule from v0.2.0).
- **Learning is local only.** Nothing leaves the machine — which also means nothing is shared: a second machine starts cold, and there is no central "known-good" feed.
- **"Self-upgrade" means the mind improves, not the program rewriting itself.** Learning changes the baseline (data), never the code. No detector is added, removed, or rewritten by the learner; thresholds only move through the rules above. A new detector still ships as a code release.
- **A stored key on disk is only as safe as the machine.** The credentials file is mode `0600` but not encrypted (OS-keyring support is a future improvement). Learning never touches keys — but the gateway holds one, so the machine is the trust boundary.
- **Live provider validation needs a real key and network**, which the sandbox did not have. The gateway and learning loop were verified against local fixtures and the mock flows, not against ChatGPT / Gemini / Grok with a live key — that verification is an open item for the user's machine.
