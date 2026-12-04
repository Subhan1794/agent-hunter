# Telemetry Schema

Canonical event: `AgentEvent`.

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `event_id` | str (UUID) | auto | Unique event id |
| `session_id` | str | yes | Groups events into one agent session |
| `timestamp` | datetime (RFC 3339) | yes | Event time |
| `action_type` | `tool_call` \| `tool_response` \| `decision` \| `error` \| `escalation` | yes | What happened |
| `actor_agent_id` | str | yes | Agent identity |
| `actor_user_id` | str | no | End-user identity |
| `actor_team_id` | str | no | Team identity |
| `tool_name` | str | no | Invoked tool |
| `tool_params_hash` | str | no | SHA-256 of tool parameters |
| `target_uri` | str | no | URI the tool touched |
| `trace_id` / `span_id` | str | no | OTel trace context |
| `raw` | dict | no | Original record, kept verbatim |

Alerts carry `alert_id`, `session_id`, `severity` (low/medium/high/critical),
`detector`, `atlas_technique`, `owasp_asi`, `score`, `evidence` (the events),
`message`, and `created_at`.
