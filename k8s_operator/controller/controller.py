"""Agent Hunter Kubernetes operator controller.

Watches ``AgentHunterScan`` CRs (``agenthunter.io/v1alpha1``) and runs
the real in-process detection Pipeline for each one — no detection
logic is duplicated here; the trace, baseline and config are staged
into temp files and handed to :class:`agenthunter.engine.pipeline.Pipeline`
exactly as the ``agent-hunter hunt`` CLI does.

Stdlib ONLY (``urllib`` for the Kubernetes API — no kubernetes client
dependency). Two ways to reach the API server:

* in-cluster: ``KUBERNETES_SERVICE_HOST``/``KUBERNETES_SERVICE_PORT``
  plus the service-account token and CA mounted by Kubernetes;
* local dev: ``--kubeconfig`` (default ``~/.kube/config``) with a
  bearer token and optional CA data / insecure-skip-tls-verify.

Run modes: ``--once`` processes every due Scan once and exits (used
by the smoke test); the default mode lists, watches, and re-lists on
a resync interval so ``spec.schedule`` (cron) re-runs are honoured.

A Scan is (re-)processed when its ``metadata.generation`` differs
from ``status.observedGeneration``, when it has never run, or when
its cron schedule fired since ``status.lastRun``. API errors never
crash the loop: a failed Scan gets phase ``Failed`` with the error in
``status.message``, and watch disconnects re-list with backoff.
"""

from __future__ import annotations

import argparse
import base64
import json
import logging
import os
import ssl
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import urllib.response
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, cast

import yaml

from agenthunter.engine.pipeline import Pipeline
from agenthunter.reporting.notifiers import notify
from agenthunter.utils.config import load_config, validate_config
from k8s_operator.controller.cron import cron_due, parse_cron

logger = logging.getLogger("agent-hunter-operator")

GROUP = "agenthunter.io"
VERSION = "v1alpha1"
SCANS_PLURAL = "agenthunterscans"
POLICIES_PLURAL = "agenthunterpolicies"

# Mirrors SEVERITY_RANK in agenthunter.cli.commands.hunt (the CLI's
# --fail-on flag); kept local so the controller never imports the CLI.
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}

SA_TOKEN_PATH = "/var/run/secrets/kubernetes.io/serviceaccount/token"
SA_CA_PATH = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"

# ConfigMap keys the controller reads (documented on the CRDs).
TRACE_KEY = "trace.jsonl"
BASELINE_KEY = "baseline.json"
CONFIG_KEY = "config.yaml"

MAX_RETRIES = 5
MAX_BACKOFF_SECONDS = 30.0


class K8sApiError(Exception):
    """A Kubernetes API call failed (HTTP status + body, when known)."""

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


def _rfc3339_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_rfc3339(value: str) -> datetime | None:
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


class K8sClient:
    """Minimal Kubernetes API client (stdlib urllib only).

    Retries transient failures (connection errors, 429, 5xx) with
    exponential backoff; 4xx errors raise immediately.
    """

    def __init__(
        self,
        api_server: str | None = None,
        token: str | None = None,
        ca_cert: str | Path | None = None,
        insecure: bool = False,
        kubeconfig: str | Path | None = None,
        timeout: float = 10.0,
    ) -> None:
        self.timeout = timeout
        self._temp_files: list[str] = []
        if api_server is None:
            api_server, token, ca_cert, insecure = self._in_cluster_config()
        if api_server is None:
            api_server, token, ca_cert, insecure = self._kubeconfig_config(
                kubeconfig
            )
        if api_server is None:
            raise K8sApiError(
                "no Kubernetes API server found: not in-cluster "
                "(KUBERNETES_SERVICE_HOST unset) and no kubeconfig "
                "with a current context"
            )
        self.api_server = api_server.rstrip("/")
        self.token = token
        self.ssl_context = self._build_ssl_context(ca_cert, insecure)
        logger.info("Kubernetes API server: %s", self.api_server)

    # -- configuration -----------------------------------------------
    @staticmethod
    def _in_cluster_config() -> tuple[str | None, str | None, str | None, bool]:
        host = os.environ.get("KUBERNETES_SERVICE_HOST")
        port = os.environ.get("KUBERNETES_SERVICE_PORT")
        if not host or not port:
            return None, None, None, False
        token = None
        if Path(SA_TOKEN_PATH).exists():
            token = Path(SA_TOKEN_PATH).read_text(encoding="utf-8").strip()
        ca_cert = SA_CA_PATH if Path(SA_CA_PATH).exists() else None
        return f"https://{host}:{port}", token, ca_cert, False

    def _kubeconfig_config(
        self, kubeconfig: str | Path | None
    ) -> tuple[str | None, str | None, str | None, bool]:
        path = Path(kubeconfig) if kubeconfig else Path.home() / ".kube" / "config"
        if not path.exists():
            return None, None, None, False
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise K8sApiError(f"kubeconfig {path} is not a YAML mapping")
        current = data.get("current-context")
        contexts = {
            c["name"]: c.get("context", {})
            for c in data.get("contexts", [])
            if isinstance(c, dict)
        }
        clusters = {
            c["name"]: c.get("cluster", {})
            for c in data.get("clusters", [])
            if isinstance(c, dict)
        }
        users = {
            u["name"]: u.get("user", {})
            for u in data.get("users", [])
            if isinstance(u, dict)
        }
        context = contexts.get(str(current), {})
        cluster = clusters.get(str(context.get("cluster")), {})
        user = users.get(str(context.get("user")), {})
        server = cluster.get("server")
        if not isinstance(server, str):
            return None, None, None, False
        token = user.get("token")
        ca_cert: str | None = None
        ca_data = cluster.get("certificate-authority-data")
        if isinstance(ca_data, str):
            ca_cert = self._write_temp(
                base64.b64decode(ca_data), suffix="-ca.crt"
            )
        elif isinstance(cluster.get("certificate-authority"), str):
            ca_cert = cluster["certificate-authority"]
        cert_data = user.get("client-certificate-data")
        key_data = user.get("client-key-data")
        self._client_cert: tuple[str, str] | None = None
        if isinstance(cert_data, str) and isinstance(key_data, str):
            cert_file = self._write_temp(
                base64.b64decode(cert_data), suffix="-client.crt"
            )
            key_file = self._write_temp(
                base64.b64decode(key_data), suffix="-client.key"
            )
            self._client_cert = (cert_file, key_file)
        insecure = bool(cluster.get("insecure-skip-tls-verify", False))
        return server, token if isinstance(token, str) else None, ca_cert, insecure

    def _write_temp(self, data: bytes, suffix: str) -> str:
        handle = tempfile.NamedTemporaryFile(
            delete=False, suffix=suffix, prefix="agent-hunter-operator-"
        )
        handle.write(data)
        handle.close()
        self._temp_files.append(handle.name)
        return handle.name

    def _build_ssl_context(
        self, ca_cert: str | Path | None, insecure: bool
    ) -> ssl.SSLContext:
        if insecure:
            return ssl._create_unverified_context()
        if ca_cert is not None:
            return ssl.create_default_context(cafile=str(ca_cert))
        return ssl.create_default_context()

    # -- raw requests --------------------------------------------------
    def _request_raw(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        params: dict[str, str] | None = None,
        timeout: float | None = None,
    ) -> urllib.response.addinfourl:
        url = f"{self.api_server}{path}"
        if params:
            query = "&".join(
                f"{key}={urllib.parse.quote(value, safe='')}"
                for key, value in params.items()
            )
            url = f"{url}?{query}"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        request = urllib.request.Request(url, data=data, method=method)
        request.add_header("Accept", "application/json")
        if data is not None:
            request.add_header("Content-Type", "application/json")
        if self.token:
            request.add_header("Authorization", f"Bearer {self.token}")
        return cast(
            urllib.response.addinfourl,
            urllib.request.urlopen(
                request,
                timeout=self.timeout if timeout is None else timeout,
                context=self.ssl_context,
            ),
        )

    def request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        params: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """One API call with retries on transient failures."""
        delay = 1.0
        last_error: Exception | None = None
        for attempt in range(1, MAX_RETRIES + 1):
            try:
                with self._request_raw(method, path, body, params) as response:
                    return cast(
                        dict[str, Any],
                        json.loads(response.read().decode("utf-8")),
                    )
            except urllib.error.HTTPError as exc:
                payload = exc.read().decode("utf-8", "replace")
                if exc.code in (429,) or exc.code >= 500:
                    last_error = K8sApiError(
                        f"{method} {path} failed with HTTP {exc.code}: "
                        f"{payload[:500]}",
                        status=exc.code,
                    )
                else:
                    raise K8sApiError(
                        f"{method} {path} failed with HTTP {exc.code}: "
                        f"{payload[:500]}",
                        status=exc.code,
                    ) from exc
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                last_error = K8sApiError(f"{method} {path} failed: {exc}")
            if attempt == MAX_RETRIES:
                assert last_error is not None
                raise last_error
            logger.warning(
                "API call %s %s failed (attempt %d/%d), retrying in %.0fs: %s",
                method, path, attempt, MAX_RETRIES, delay, last_error,
            )
            time.sleep(delay)
            delay = min(delay * 2, MAX_BACKOFF_SECONDS)
        raise AssertionError("unreachable")

    def watch(
        self, path: str, resource_version: str, timeout_seconds: int
    ) -> Iterator[dict[str, Any]]:
        """Stream watch events; ends (StopIteration) on disconnect or
        on the read timeout so the caller can re-list (its resync)."""
        params = {
            "watch": "true",
            "resourceVersion": resource_version,
            "timeoutSeconds": str(timeout_seconds),
        }
        try:
            response = self._request_raw(
                "GET", path, params=params, timeout=timeout_seconds + 10
            )
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise K8sApiError(f"watch {path} failed: {exc}") from exc
        with response:
            while True:
                try:
                    line = response.readline()
                except (TimeoutError, OSError):
                    return  # read timeout = resync tick, not an error
                if not line:
                    return  # server closed the stream
                line = line.strip()
                if not line:
                    continue
                try:
                    yield json.loads(line.decode("utf-8"))
                except json.JSONDecodeError:
                    logger.warning("skipping unparsable watch line: %.120s", line)

    # -- resource helpers ----------------------------------------------
    def _scans_path(self, namespace: str) -> str:
        return f"/apis/{GROUP}/{VERSION}/namespaces/{namespace}/{SCANS_PLURAL}"

    def list_scans(self, namespace: str) -> tuple[list[dict[str, Any]], str]:
        payload = self.request("GET", self._scans_path(namespace))
        return payload.get("items", []), str(
            payload.get("metadata", {}).get("resourceVersion", "")
        )

    def get_scan(self, namespace: str, name: str) -> dict[str, Any]:
        return self.request("GET", f"{self._scans_path(namespace)}/{name}")

    def get_configmap(self, namespace: str, name: str) -> dict[str, Any]:
        return self.request(
            "GET", f"/api/v1/namespaces/{namespace}/configmaps/{name}"
        )

    def get_policy(self, namespace: str, name: str) -> dict[str, Any]:
        return self.request(
            "GET",
            f"/apis/{GROUP}/{VERSION}/namespaces/{namespace}"
            f"/{POLICIES_PLURAL}/{name}",
        )

    def update_scan_status(
        self, namespace: str, scan: dict[str, Any], status: dict[str, Any]
    ) -> dict[str, Any]:
        """PUT the status subresource; one retry on 409 conflict."""
        name = scan["metadata"]["name"]
        path = f"{self._scans_path(namespace)}/{name}/status"
        body = dict(scan)
        body["status"] = status
        try:
            return self.request("PUT", path, body=body)
        except K8sApiError as exc:
            if exc.status != 409:
                raise
            logger.warning("status conflict for %s, re-reading and retrying", name)
            fresh = self.get_scan(namespace, name)
            fresh["status"] = status
            return self.request("PUT", path, body=fresh)


class AgentHunterController:
    """Reconciles AgentHunterScan CRs in one namespace."""

    def __init__(
        self, client: K8sClient, namespace: str, resync_seconds: int = 60
    ) -> None:
        self.client = client
        self.namespace = namespace
        self.resync_seconds = resync_seconds

    # -- decision ------------------------------------------------------
    def should_process(self, scan: dict[str, Any], now: datetime) -> bool:
        metadata = scan.get("metadata", {})
        spec = scan.get("spec", {})
        status = scan.get("status", {})
        generation = metadata.get("generation", 1)
        if status.get("observedGeneration") != generation:
            return True  # new scan, or the spec changed
        if not status.get("phase"):
            return True
        schedule = spec.get("schedule")
        if isinstance(schedule, str) and schedule.strip():
            try:
                last_run = _parse_rfc3339(str(status.get("lastRun", "")))
            except (TypeError, ValueError):
                last_run = None
            try:
                due = cron_due(schedule, last_run, now)
            except ValueError:
                # Bad cron: process the scan so it fails loudly with its
                # own Failed status instead of crashing the loop.
                return True
            if due:
                return True
        return False

    # -- one scan --------------------------------------------------------
    def process_scan(self, scan: dict[str, Any]) -> dict[str, Any]:
        metadata = scan.get("metadata", {})
        name = str(metadata.get("name", "<unknown>"))
        namespace = str(metadata.get("namespace", self.namespace))
        spec = scan.get("spec", {})
        generation = metadata.get("generation", 1)
        logger.info("processing scan %s/%s", namespace, name)
        try:
            self._write_status(scan, namespace, "Running", 0, "run started")
        except K8sApiError as exc:
            logger.warning("could not set Running for %s: %s", name, exc)
        try:
            status = self._run_scan(scan, spec)
        except Exception as exc:  # noqa: BLE001 - a failed scan, not a crash
            logger.exception("scan %s failed", name)
            status = {
                "phase": "Failed",
                "alertsFound": 0,
                "lastRun": _rfc3339_now(),
                "message": f"run error: {exc}",
                "observedGeneration": generation,
                "blockedSessions": [],
            }
        try:
            self.client.update_scan_status(namespace, scan, status)
        except K8sApiError as exc:
            logger.error("could not write status for %s: %s", name, exc)
        return status

    def _write_status(
        self,
        scan: dict[str, Any],
        namespace: str,
        phase: str,
        alerts_found: int,
        message: str,
    ) -> None:
        metadata = scan.get("metadata", {})
        status = {
            "phase": phase,
            "alertsFound": alerts_found,
            "lastRun": _rfc3339_now(),
            "message": message,
            "observedGeneration": metadata.get("generation", 1),
            "blockedSessions": [],
        }
        self.client.update_scan_status(namespace, scan, status)

    def _run_scan(
        self, scan: dict[str, Any], spec: dict[str, Any]
    ) -> dict[str, Any]:
        metadata = scan.get("metadata", {})
        namespace = str(metadata.get("namespace", self.namespace))
        generation = metadata.get("generation", 1)
        schedule = spec.get("schedule")
        if isinstance(schedule, str) and schedule.strip():
            # Fail this scan loudly (phase Failed) instead of crashing
            # the loop: process_scan catches this ValueError.
            parse_cron(schedule)
        trace_text = self._load_trace(namespace, spec)
        baseline_text = self._load_configmap_key(
            namespace, spec.get("baselineConfigMap"), BASELINE_KEY
        )
        config_text = self._load_configmap_key(
            namespace, spec.get("configConfigMap"), CONFIG_KEY
        )
        policy = self._load_policy(namespace, spec.get("policyRef"))
        merged_config = load_config(None)
        with tempfile.TemporaryDirectory(prefix="agent-hunter-scan-") as tmp:
            tmp_path = Path(tmp)
            trace_path = tmp_path / "trace.jsonl"
            trace_path.write_text(trace_text, encoding="utf-8")
            baseline_path = None
            if baseline_text is not None:
                baseline_path = tmp_path / "baseline.json"
                baseline_path.write_text(baseline_text, encoding="utf-8")
            config_path = None
            if config_text is not None or policy:
                config = load_config(None)
                if config_text is not None:
                    file_config = yaml.safe_load(config_text)
                    if not isinstance(file_config, dict):
                        raise ValueError(
                            "config ConfigMap must hold a YAML mapping "
                            f"under key {CONFIG_KEY!r}"
                        )
                    config = _deep_merge(config, file_config)
                if policy:
                    config = _deep_merge(config, policy)
                problems = validate_config(config)
                if problems:
                    raise ValueError(
                        "invalid merged config: " + "; ".join(problems)
                    )
                merged_config = config
                config_path = tmp_path / "config.yaml"
                config_path.write_text(
                    yaml.safe_dump(config), encoding="utf-8"
                )
            adapter = str(spec.get("adapter", "jsonl"))
            pipeline = Pipeline(
                adapter=adapter,
                baseline_path=baseline_path,
                config_path=config_path,
            )
            result = pipeline.run(trace_path)
        alerts = result.alerts
        fail_on = str(spec.get("failOn", "critical")).lower()
        failed = False
        top_alert = None
        top_rank = 0
        counts: dict[str, int] = {}
        for alert in alerts:
            rank = SEVERITY_RANK.get(str(alert.severity).lower(), 0)
            counts[str(alert.severity).lower()] = (
                counts.get(str(alert.severity).lower(), 0) + 1
            )
            if rank > top_rank:
                top_rank = rank
                top_alert = alert
            if fail_on != "none" and rank >= SEVERITY_RANK.get(fail_on, 4):
                failed = True
        # Notifiers (best effort, never fail the scan): the merged
        # config carries the Policy's webhook/email settings, and
        # notify() only sends Critical/High alerts.
        try:
            notify(alerts, merged_config)
        except Exception as exc:  # noqa: BLE001 - notify never fails a scan
            logger.warning("notifiers failed for scan: %s", exc)
        breakdown = ", ".join(
            f"{count} {severity}"
            for severity, count in sorted(counts.items())
            if count
        ) or "0 alerts"
        message = f"{len(alerts)} alerts ({breakdown})"
        if top_alert is not None:
            message += (
                f"; top: [{top_alert.severity}] {top_alert.detector}: "
                f"{top_alert.message[:200]}"
            )
        if result.blocked_sessions:
            message += (
                "; blocked sessions: "
                + ", ".join(sorted(result.blocked_sessions))
            )
        return {
            "phase": "Failed" if failed else "Succeeded",
            "alertsFound": len(alerts),
            "lastRun": _rfc3339_now(),
            "message": message,
            "observedGeneration": generation,
            "blockedSessions": sorted(result.blocked_sessions),
        }

    def _load_trace(self, namespace: str, spec: dict[str, Any]) -> str:
        inline = spec.get("traceInline")
        if isinstance(inline, str) and inline.strip():
            return inline
        configmap_name = spec.get("traceConfigMap")
        if isinstance(configmap_name, str) and configmap_name:
            text = self._load_configmap_key(namespace, configmap_name, TRACE_KEY)
            if text is None:
                raise ValueError(
                    f"ConfigMap {configmap_name} has no key {TRACE_KEY!r}"
                )
            return text
        raise ValueError(
            "scan needs exactly one trace source: spec.traceConfigMap "
            "or spec.traceInline"
        )

    def _load_configmap_key(
        self, namespace: str, name: Any, key: str
    ) -> str | None:
        if not isinstance(name, str) or not name:
            return None
        configmap = self.client.get_configmap(namespace, name)
        data = configmap.get("data", {})
        if not isinstance(data, dict):
            return None
        value = data.get(key)
        return value if isinstance(value, str) else None

    def _load_policy(
        self, namespace: str, name: Any
    ) -> dict[str, Any] | None:
        """Fetch an AgentHunterPolicy and map it onto config sections.

        The Policy CRD mirrors the config file: enforcement, budget,
        notifiers. Only fields present in the CR are overlaid. The
        schedule is validated (a bad cron fails the scan loudly).
        """
        if not isinstance(name, str) or not name:
            return None
        policy = self.client.get_policy(namespace, name)
        spec = policy.get("spec", {})
        if not isinstance(spec, dict):
            return None
        overlay: dict[str, Any] = {}
        enforcement = spec.get("enforcement")
        if isinstance(enforcement, dict):
            overlay["enforcement"] = {
                key: value
                for key, value in enforcement.items()
                if key in ("enabled", "blockOn")
            }
        budget = spec.get("budget")
        if isinstance(budget, dict):
            max_tokens = budget.get("maxTokensPerSession")
            if isinstance(max_tokens, int):
                overlay["budget"] = {"max_tokens_per_session": max_tokens}
        notifiers = spec.get("notifiers")
        if isinstance(notifiers, dict):
            section: dict[str, Any] = {}
            for key in ("slackWebhook", "discordWebhook"):
                if isinstance(notifiers.get(key), str):
                    section[
                        "slack_webhook" if key == "slackWebhook" else "discord_webhook"
                    ] = notifiers[key]
            email_to = notifiers.get("emailTo")
            if isinstance(email_to, list):
                section["email_to"] = [
                    address for address in email_to if isinstance(address, str)
                ]
            if section:
                overlay["notifications"] = section
        return overlay or None

    # -- loops -----------------------------------------------------------
    def run_once(self) -> list[tuple[str, str]]:
        """Process every due Scan once; returns [(name, phase)]."""
        outcomes: list[tuple[str, str]] = []
        scans, _resource_version = self.client.list_scans(self.namespace)
        now = datetime.now(timezone.utc)
        for scan in scans:
            name = str(scan.get("metadata", {}).get("name", "<unknown>"))
            if not self.should_process(scan, now):
                logger.info("scan %s is up to date, skipping", name)
                continue
            try:
                status = self.process_scan(scan)
            except Exception:  # noqa: BLE001 - one bad scan, not a crash
                logger.exception("unexpected error processing scan %s", name)
                status = {"phase": "Failed"}
            outcomes.append((name, str(status.get("phase", "Failed"))))
        return outcomes

    def run(self) -> None:
        """List → watch → re-list forever (resync on watch timeout)."""
        backoff = 1.0
        while True:
            try:
                scans, resource_version = self.client.list_scans(self.namespace)
                now = datetime.now(timezone.utc)
                for scan in scans:
                    if self.should_process(scan, now):
                        try:
                            self.process_scan(scan)
                        except Exception:  # noqa: BLE001 - one bad scan
                            logger.exception("error processing scan")
                backoff = 1.0
                events = self.client.watch(
                    self.client._scans_path(self.namespace),
                    resource_version,
                    timeout_seconds=self.resync_seconds,
                )
                for event in events:
                    event_type = event.get("type")
                    obj = event.get("object", {})
                    if event_type == "ERROR":
                        raise K8sApiError(
                            f"watch error: {obj.get('message', event)}",
                            status=obj.get("code"),
                        )
                    if event_type not in ("ADDED", "MODIFIED"):
                        continue
                    if not isinstance(obj, dict):
                        continue
                    name = str(obj.get("metadata", {}).get("name", "<unknown>"))
                    if self.should_process(obj, datetime.now(timezone.utc)):
                        try:
                            self.process_scan(obj)
                        except Exception:  # noqa: BLE001 - one bad scan
                            logger.exception(
                                "error processing scan %s", name
                            )
            except K8sApiError as exc:
                logger.error("watch cycle failed: %s", exc)
                time.sleep(backoff)
                backoff = min(backoff * 2, MAX_BACKOFF_SECONDS)
            except KeyboardInterrupt:
                logger.info("shutting down")
                return


def build_client(args: argparse.Namespace) -> K8sClient:
    return K8sClient(
        api_server=args.api_server,
        token=args.token,
        kubeconfig=args.kubeconfig,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="agent-hunter-operator",
        description="Watch AgentHunterScan CRs and run agent-hunter hunts.",
    )
    parser.add_argument(
        "--namespace",
        default=os.environ.get("AGENT_HUNTER_NAMESPACE", "default"),
        help="Namespace to watch (env AGENT_HUNTER_NAMESPACE, default: default)",
    )
    parser.add_argument(
        "--kubeconfig",
        default=None,
        help="Path to kubeconfig (local dev; default ~/.kube/config). "
        "Ignored in-cluster.",
    )
    parser.add_argument("--api-server", default=None, help="API server URL")
    parser.add_argument("--token", default=None, help="Bearer token")
    parser.add_argument(
        "--once",
        action="store_true",
        help="Process every due Scan once, then exit.",
    )
    parser.add_argument(
        "--resync-seconds",
        type=int,
        default=60,
        help="Watch timeout / resync interval in seconds (default 60).",
    )
    parser.add_argument(
        "--log-level",
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="Log level (default INFO).",
    )
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    try:
        client = build_client(args)
    except K8sApiError as exc:
        logger.error("cannot connect to Kubernetes: %s", exc)
        return 2
    controller = AgentHunterController(
        client, args.namespace, resync_seconds=args.resync_seconds
    )
    if args.once:
        outcomes = controller.run_once()
        for name, phase in outcomes:
            logger.info("scan %s -> %s", name, phase)
        return 0
    controller.run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
