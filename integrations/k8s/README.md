# Kubernetes manifests

Deploy agent-hunter as a batch container in Kubernetes.

## What this is — and is not

**This is a deployment manifest, NOT a full Kubernetes operator.**
There is no CRD, no controller, and no operator binary. The
Deployment runs `agent-hunter hunt` once per pod start over a mounted
traces volume. For scheduled runs, wrap the Pod spec in a CronJob
(see below) — that is the intended production shape, not an operator.

## Files

- `deployment.yaml` — Deployment: runs `agent-hunter hunt` on
  `/traces/agent-trace.jsonl` with the baseline + config from a
  ConfigMap, writing the JSON report to `/reports/report.json`.
  Resource limits: 100m/128Mi requests, 500m/512Mi limits.
- `service.yaml` — headless Service (no exposed port; agent-hunter
  is a batch CLI, not a server).

## Setup

```bash
# 1. Baseline + config as a ConfigMap (edit paths to your files)
kubectl create configmap agent-hunter-config \
  --from-file=baseline.json=./model.json \
  --from-file=config.yaml=./configs/default.yaml

# 2. Traces volume (a PVC your log shipper fills, e.g. via Fluent Bit)
kubectl apply -f - <<'EOF'
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: agent-hunter-traces
spec:
  accessModes: [ReadWriteOnce]
  resources:
    requests:
      storage: 1Gi
EOF

# 3. Deploy (replace the placeholder image first: image: agent-hunter:0.3.0)
kubectl apply -f deployment.yaml -f service.yaml
```

## Scheduled runs (recommended)

For periodic hunts, use a CronJob with the same container spec:

```yaml
apiVersion: batch/v1
kind: CronJob
metadata:
  name: agent-hunter
spec:
  schedule: "0 * * * *"   # hourly
  jobTemplate:
    spec:
      template:
        spec:
          containers:
            - name: agent-hunter
              image: agent-hunter:0.3.0
              args: ["--input", "/traces/agent-trace.jsonl",
                     "--baseline", "/config/baseline.json",
                     "--format", "json", "--output", "/reports/report.json"]
              # ... same volumeMounts / volumes as deployment.yaml
          restartPolicy: OnFailure
```

## Image placeholder

`deployment.yaml` uses `image: agent-hunter:0.3.0` — a placeholder.
Build and publish your own image first (see the repo `Dockerfile`),
then substitute the real registry path.
