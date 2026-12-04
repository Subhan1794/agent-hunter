# Integrations

Config files only — no code — for shipping agent-hunter alerts into
the tools teams already run.

| Directory | Target | Contents |
|---|---|---|
| `splunk/` | Splunk (HEC) | `props.conf`, `transforms.conf`, README with a HEC shipping snippet + example searches |
| `elastic/` | Elasticsearch / Kibana | `ingest-pipeline.json` (ECS normalization), `index-mapping.json`, README |
| `grafana/` | Grafana | `dashboard.json` — alerts by severity over time, alerts by detector, top sessions, exfiltration events |
| `k8s/` | Kubernetes | `deployment.yaml` + `service.yaml` — a Deployment running `agent-hunter hunt` on a mounted traces volume |

Notes:

- The Kubernetes manifests are a **deployment manifest, NOT a full
  Kubernetes operator** — there is no CRD or controller. See
  `k8s/README.md` for the CronJob shape recommended for scheduled runs.
- The Grafana dashboard queries the Elasticsearch index built by
  `elastic/` (datasource variable `${DS_ELASTICSEARCH}`).
- All JSON files validate with `python -m json.tool`; all YAML files
  validate with `python -c "import yaml; yaml.safe_load(...)"`.
