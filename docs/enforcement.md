# Enforcement admin guide

> **Status: implemented in v0.4.0** — the enforcement engine
> (`engine/enforcement.py`), the proxy hook (`McpProxyEnforcer` in the
> MCP proxy adapter), and the config section below all exist and are
> wired into the pipeline. One honest limit: there is no standalone
> proxy-server command in the repo — the operator's proxy calls the
> enforcer hook before executing each tool call (see "How blocking
> works").

## What enforcement is

Detection alone reports an attack; enforcement stops it. When the MCP
proxy sits between the agent and its tools, the proxy asks the
`McpProxyEnforcer` gate before executing each tool call. Once a session
has raised a blocking-severity alert, the gate returns a JSON-RPC error
payload (code -32000) and the proxy returns it to the agent **instead
of** executing the call.

One honest limit: enforcement is **session-level and reactive**. The
first malicious call still goes through — the alert only exists after
detection — but the session's further calls are refused, so an attack
cannot keep running after it has been caught. Enforcement does not
pre-empt a call that has not been detected yet.

Enforcement only applies to traffic that flows through the MCP proxy
(the `mcp_proxy` adapter). Agents that call tools directly, or whose
telemetry is analyzed after the fact from a log file, are unaffected:
their alerts are still reported, nothing is refused.

## It is off by default

Blocking is a sharp tool — a false positive stops a legitimate agent
mid-task. So enforcement ships **disabled** and is enabled explicitly by
an admin in the YAML config:

```yaml
enforcement:
  enabled: true          # DEFAULT false — admin opt-in only
  block_on: ["critical", "high"]   # severities that block (default)
```

`block_on` is a plain list of severities (lower-cased; an empty or
missing list falls back to `["critical", "high"]`). Without
`enforcement.enabled: true`, nothing is ever refused, no matter what
the policy says. There is no way to turn enforcement on by accident:
no CLI flag, no environment variable, no default.

## What happens when a session is blocked

1. The proxy refuses the session's further tool calls and returns a
   JSON-RPC error (code -32000) naming the session, the detectors, and
   the severities — not a silent drop; the agent sees that the call
   was denied.
2. The alert that triggered the block is recorded with the block action,
   and the session is flagged for review in the report output, so the
   SOC can tell a blocked attack from a blocked legitimate task.

Which severities block is decided by the `enforcement.block_on` list
in the YAML config — the team that owns the config controls the
enforcement. The sentinel policy's `notify` field separately controls
who gets told about an alert; it does not decide blocking.

## How to test it without breaking a live agent

Do not enable enforcement on a production agent on day one. The safe
rollout is:

1. **Dry run first.** Run `hunt` over a week of real traffic with
   enforcement off and read the report: which alerts would have blocked,
   and were any of them legitimate? A rule that would have blocked a
   legitimate bulk export is a rule that needs an allowlist entry first
   (see the false-positive gate in `engine/gates.py`).
2. **Start narrow.** Enable blocking for Critical severity only, on one
   staging agent. Watch for a week: blocked calls should all be attacks
   you can explain.
3. **Widen slowly.** Add High severity or a second ATLAS technique only
   after the narrow rule has run clean.
4. **Keep an allowlist.** Known-good tool pairs (for example a read
   followed by a post to an internal system) belong in the
   false-positive gate's allowlist, not in a detector exception — the
   detector still sees them, the gate drops the alert before it can
   block.
5. **Monitor the block rate.** A sudden spike in blocked calls is a
   signal in itself: either an attack is underway, or a detector rule
   or a baseline has gone stale.

## Rolling back

Set `enforcement.enabled: false` (or delete the `enforcement` section)
and restart the proxy. Blocking stops immediately; detection and
reporting are unaffected — alerts keep flowing exactly as before.

## What enforcement is not

- It is not a sandbox: it refuses further tool calls from a flagged
  session, it does not isolate the agent or roll back what the agent
  already did — and it cannot refuse the very first call, which is
  what raised the alert in the first place.
- It is not a replacement for the baseline: a stale baseline raises
  false positives, and false positives become false blocks. Keep the
  baseline fresh (see [Incremental learning](../README.md#incremental-learning)).
- It does not apply to offline analysis: `hunt` over a log file can
  only report, never refuse — there is no live call to refuse. (The
  report does list which sessions *would* be blocked, via the
  `blocked_sessions` field, so an offline run still shows the
  enforcement outcome.)
