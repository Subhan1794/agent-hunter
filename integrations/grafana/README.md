# Grafana dashboard

`dashboard.json` is a real, importable Grafana dashboard for
agent-hunter alerts indexed in Elasticsearch (see
`../elastic/` for the ingest pipeline + index mapping).

## Import

1. Grafana → Dashboards → New → Import → paste `dashboard.json`.
2. Select your Elasticsearch datasource when prompted
   (the dashboard references it as `${DS_ELASTICSEARCH}`).

## Panels

| Panel | Type | Query |
|---|---|---|
| Alerts by severity over time | timeseries | `severity:*`, date histogram on `@timestamp`, terms split on `severity` |
| Alerts by detector | table | `*:*`, terms aggregation on `detector` |
| Top sessions by alert count | table | `*:*`, terms aggregation on `session_id` |
| Exfiltration events over time | timeseries | `detector:exfiltration`, date histogram on `@timestamp` |

All queries use the alert fields from the JSON report
(`severity`, `detector`, `session_id`, `created_at` → `@timestamp`).
