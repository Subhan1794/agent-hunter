# Splunk integration

Ship agent-hunter JSON alerts into Splunk via the HTTP Event Collector
(HEC) and search them with the `agenthunter:json` sourcetype.

## Setup

1. In Splunk, create an HEC token (Settings → Data Inputs → HTTP Event
   Collector) and note the token + HEC URL (default port `8088`).
2. Copy `props.conf` (and optionally `transforms.conf`) into your
   Splunk app, e.g. `$SPLUNK_HOME/etc/apps/agent-hunter/local/`,
   then restart Splunk (or run `splunk btool props list --debug` to
   verify the stanza loads).
3. Ship a report file to HEC — one event per alert:

```bash
export SPLUNK_HEC_URL=https://splunk.example.com:8088/services/collector/event
export SPLUNK_HEC_TOKEN=<your-hec-token>

# report.json is the output of `agent-hunter hunt -f json -o report.json`
python3 - <<'EOF'
import json, os, urllib.request

url = os.environ["SPLUNK_HEC_URL"]
token = os.environ["SPLUNK_HEC_TOKEN"]
report = json.load(open("report.json"))
for alert in report["alerts"]:
    body = json.dumps(
        {"sourcetype": "agenthunter:json", "event": alert}
    ).encode()
    req = urllib.request.Request(
        url, data=body,
        headers={
            "Authorization": f"Splunk {token}",
            "Content-Type": "application/json",
        },
    )
    urllib.request.urlopen(req, timeout=30).read()
print(f"shipped {len(report['alerts'])} alerts")
EOF
```

## Field mapping

The JSON report's alert objects are indexed as-is (indexed JSON
extraction — see `props.conf`). The fields Splunk sees:

| agent-hunter JSON field | Splunk field | Notes |
|---|---|---|
| `alert_id` | `alert_id` | unique per alert |
| `session_id` | `session_id` | agent session |
| `severity` | `severity` | `low` / `medium` / `high` / `critical` |
| `detector` | `detector` | e.g. `tool_misuse`, `exfiltration`, `context_trap` |
| `atlas_technique` | `atlas_technique` | e.g. `AML.T0086` |
| `owasp_asi` | `owasp_asi` | e.g. `ASI02` |
| `score` | `score` | numeric detector score |
| `confidence` | `confidence` | `low` / `medium` / `high` |
| `message` | `message` | human-readable finding |
| `created_at` | `_time` | mapped from `created_at` (see `props.conf`) |
| `action` / `notify` | `action` / `notify` | policy outcome, when set |

## Example searches

```spl
# Critical alerts in the last 24h
sourcetype="agenthunter:json" severity=critical
| table _time session_id detector atlas_technique message

# Alerts by detector (last 7d)
sourcetype="agenthunter:json"
| stats count by detector | sort -count

# Exfiltration events with their sessions
sourcetype="agenthunter:json" detector=exfiltration
| stats count values(message) by session_id
```

## Files

- `props.conf` — sourcetype definition (JSON extraction, timestamp).
- `transforms.conf` — search-time field extractions for the nested
  `evidence` list (tool names seen in the alert), usable when indexed
  JSON extraction is disabled.
