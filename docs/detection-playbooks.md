# Detection Playbooks

## ASI01 — Goal Hijack (`goal_hijack.py`)

KL-divergence of the tool-call distribution: current 5-event window vs
session baseline. Flag when KL > 1.2. Maps to **AML.T0051 / High**.

## ASI02 — Tool Misuse (`tool_misuse.py`)

A 2-gram or 3-gram tool sequence that never appeared in the baseline
(`count == 0`) is an anomaly. `read_file → http_post` (external) maps to
**AML.T0086 / Critical** — exfiltration via tool invocation.

A semantic exfiltration rule also fires independently of the grams: any
read-like tool followed by a network-send-like tool in the same session
is flagged, whatever the tool names are — so renaming the tools (for
example `read_file → send_email`) does not evade it.

## ASI06 — Memory Poisoning (`memory_poison.py`)

Counts `write_memory` calls per session; flags when the count exceeds the
baseline mean + 3σ. Maps to **AML.T0080 / High**.

## ASI02 — MCP Rug Pull (`rug_pull.py`)

SHA-256 of each tool's description; alerts when the description hash
changes but the schema hash stays identical. Maps to **AML.T0099 / High**.

The detector reads two fields from each event's raw payload:
`tool_description` (hashed with SHA-256) and `tool_schema` (hashed with
SHA-256 as canonical JSON). When both are present, the classic rule
applies (description changed, schema identical). From v0.2.0 a
description change also fires when no schema is present — a
description-only event no longer passes silently.

## ASI01 — Plan Drift (`drift.py`)

Counts identical `(tool_name, params_hash)` pairs in a window; 3+ repeats
indicate a reasoning loop. Maps to **AML.T0019 / Medium**.

## Unseen sequences

Any other unseen 2-gram or 3-gram maps to **AML.T0000 / ASI00 / Medium**.

## Baselines

A baseline is only as good as the healthy traffic it was trained on.
With a tiny baseline (for example the 3-event fixture), **any** new but
legitimate sequence looks unseen and raises a `tool_misuse` alert — that
is expected, not a bug. A real baseline needs substantial healthy traffic
covering the agent's normal tool sequences. From v0.2.0, training on
fewer than 20 events prints a warning, and alerts raised against such a
thin baseline are marked low-confidence.
