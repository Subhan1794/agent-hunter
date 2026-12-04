# Detection Playbooks

## ASI01 — Goal Hijack (`goal_hijack.py`)

KL-divergence of the tool-call distribution: current 5-event window vs
session baseline. Flag when KL > 1.2. Maps to **AML.T0051 / High**.

## ASI02 — Tool Misuse (`tool_misuse.py`)

A 3-gram tool sequence that never appeared in the baseline (`count == 0`)
is an anomaly. `read_file → http_post` (external) maps to **AML.T0086 /
Critical** — exfiltration via tool invocation.

## ASI06 — Memory Poisoning (`memory_poison.py`)

Counts `write_memory` calls per session; flags when the count exceeds the
baseline mean + 3σ. Maps to **AML.T0080 / High**.

## ASI02 — MCP Rug Pull (`rug_pull.py`)

SHA-256 of each tool's description; alerts when the description hash
changes but the schema hash stays identical. Maps to **AML.T0099 / High**.

## ASI01 — Plan Drift (`drift.py`)

Counts identical `(tool_name, params_hash)` pairs in a window; 3+ repeats
indicate a reasoning loop. Maps to **AML.T0019 / Medium**.

## Unseen sequences

Any other unseen 3-gram maps to **AML.T0000 / ASI00 / Medium**.
