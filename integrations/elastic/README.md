# Elastic integration

Index agent-hunter JSON alerts in Elasticsearch with a dedicated
ingest pipeline and field mapping.

## Setup

```bash
# 1. Create the ingest pipeline (Elasticsearch 8.x)
curl -X PUT "http://localhost:9200/_ingest/pipeline/agent-hunter-alerts" \
  -H "Content-Type: application/json" \
  --data-binary @integrations/elastic/ingest-pipeline.json

# 2. Create the index with the field mapping
curl -X PUT "http://localhost:9200/agent-hunter-alerts" \
  -H "Content-Type: application/json" \
  --data-binary @integrations/elastic/index-mapping.json

# 3. Ship a report (one doc per alert, through the pipeline)
python3 - <<'EOF'
import json, urllib.request

report = json.load(open("report.json"))  # agent-hunter hunt -f json -o report.json
for alert in report["alerts"]:
    body = json.dumps(alert).encode()
    req = urllib.request.Request(
        "http://localhost:9200/agent-hunter-alerts/_doc?pipeline=agent-hunter-alerts",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    urllib.request.urlopen(req, timeout=30).read()
print(f"indexed {len(report['alerts'])} alerts")
EOF
```

## Field mapping

The pipeline renames the report's fields to Elastic Common Schema
(ECS) shapes; the index mapping stores both the original and the
renamed forms where it matters:

| agent-hunter JSON field | Indexed as | Notes |
|---|---|---|
| `alert_id` | `alert_id` (keyword) | unique per alert |
| `session_id` | `session_id` + `agent.session.id` (keyword) | agent session |
| `severity` | `severity` (keyword) | `low` / `medium` / `high` / `critical` |
| `detector` | `detector` + `rule.name` (keyword) | e.g. `tool_misuse` |
| `atlas_technique` | `atlas_technique` + `threat.technique.id` | e.g. `AML.T0086` |
| `owasp_asi` | `owasp_asi` + `threat.technique.name` | e.g. `ASI02` |
| `score` | `score` (float) | detector score |
| `confidence` | `confidence` (keyword) | `low` / `medium` / `high` |
| `message` | `message` (text) + `rule.description` | human-readable finding |
| `created_at` | `@timestamp` (date) | event time |
| `evidence` | stored, not indexed | raw events behind the alert |
| `action` / `notify` | `action` / `notify` (keyword) | policy outcome, when set |

## Example queries (Kibana Discover / Dev Tools)

```json
GET agent-hunter-alerts/_search
{ "query": { "term": { "severity": "critical" } } }
```

```json
GET agent-hunter-alerts/_search
{ "query": { "term": { "detector": "exfiltration" } } }
```

## Files

- `ingest-pipeline.json` — ECS normalization pipeline.
- `index-mapping.json` — index mapping for the alert fields.
