"""One-click cloud gateway (v0.6.0).

A local OpenAI-compatible HTTP proxy: the user's agent points at
``http://127.0.0.1:8787/v1`` once, and ALL of its LLM traffic then
flows through detection automatically.

- ``POST /v1/chat/completions`` (non-streaming and streaming SSE)
  forwards to the configured upstream provider with the gateway's
  own API key (env var first, then the encrypted credential store).
  The client's own Authorization header is NEVER forwarded and
  NEVER logged.
- Every completed session becomes trace events (same JSONL schema
  the jsonl adapter reads), written to one trace file per session,
  and the live Pipeline runs on them. With enforcement enabled, a
  blocking alert refuses a non-streaming response with HTTP 403
  (streaming responses cannot be un-sent — they are detected,
  logged, and never learned from; this is stated in the docs).
- ``GET /healthz`` answers without a key and without logging.
- ``/healthz`` and the gateway's own internal calls are never
  written to traces (self-telemetry exclusion).

Stdlib only (http.server + urllib). No API key ever appears in a
trace, a log line, or an error message.
"""

from __future__ import annotations

import json
import logging
import threading
import urllib.error
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

from agenthunter.adapters.jsonl_adapter import JsonlAdapter
from agenthunter.engine.pipeline import Pipeline
from agenthunter.gateway.credentials import load_notifications
from agenthunter.gateway.providers import (
    ProviderPreset,
    _auth_headers,
    chat_url,
)
from agenthunter.gateway.trace_events import chat_events, merge_stream_chunks
from agenthunter.gateway.traces import write_trace_file
from agenthunter.learning.auto_learn import auto_learn
from agenthunter.models.alerts import Alert
from agenthunter.reporting.notifiers import notify
from agenthunter.utils.logging import get_logger

logger: logging.Logger = get_logger(__name__)

UPSTREAM_TIMEOUT_SECONDS = 120.0


def _append_alerts_log(path: str | Path, session_id: str, alerts: list[Alert]) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a", encoding="utf-8") as handle:
        for alert in alerts:
            handle.write(
                json.dumps(
                    {
                        "session_id": session_id,
                        "detector": alert.detector,
                        "severity": alert.severity,
                        "atlas_technique": alert.atlas_technique,
                        "owasp_asi": alert.owasp_asi,
                        "message": alert.message,
                        "score": alert.score,
                        "confidence": alert.confidence,
                        "baseline_suppressed": alert.baseline_suppressed,
                        "created_at": alert.created_at.isoformat(),
                    },
                    default=str,
                )
                + "\n"
            )


class GatewayRuntime:
    """Per-process gateway state (one provider, one baseline)."""

    def __init__(
        self,
        *,
        provider: str,
        preset: ProviderPreset,
        api_key: str | None,
        config: dict[str, Any],
        baseline_path: str | Path,
        traces_dir: str | Path,
        learning_log: str | Path,
        alerts_log: str | Path,
        fernet: Any | None = None,
        base_url: str | None = None,
        endpoint: str | None = None,
        deployment: str | None = None,
        verbose: bool = False,
    ) -> None:
        self.provider = provider
        self.preset = preset
        self.api_key = api_key
        self.config = config
        self.baseline_path = Path(baseline_path)
        self.traces_dir = Path(traces_dir)
        self.learning_log = Path(learning_log)
        self.alerts_log = Path(alerts_log)
        self.fernet = fernet
        self.base_url = base_url
        self.endpoint = endpoint
        self.deployment = deployment
        self.verbose = verbose
        self._lock = threading.Lock()
        self.sessions_seen = 0
        self.sessions_blocked = 0

    # -- upstream ------------------------------------------------------
    def chat_endpoint(self) -> str:
        return chat_url(
            self.preset,
            base_url=self.base_url,
            endpoint=self.endpoint,
            deployment=self.deployment,
        )

    def upstream_headers(self) -> dict[str, str]:
        headers = _auth_headers(self.preset, self.api_key)
        headers["Content-Type"] = "application/json"
        headers["Accept"] = "application/json"
        return headers

    def forward_non_streaming(
        self, body: dict[str, Any]
    ) -> tuple[int, bytes]:
        """POST the body upstream; returns (status, raw response)."""
        url = self.chat_endpoint()
        request = urllib.request.Request(
            url,
            data=json.dumps(body).encode("utf-8"),
            headers=self.upstream_headers(),
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=UPSTREAM_TIMEOUT_SECONDS) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read()

    def forward_streaming(
        self, body: dict[str, Any], emit: Callable[[bytes], None]
    ) -> dict[str, Any]:
        """POST with stream=true, emitting each raw line as it arrives.

        Returns the merged response object (rebuilt from the SSE
        chunks) for detection. Raises OSError/HTTPError on failure.
        """
        url = self.chat_endpoint()
        request = urllib.request.Request(
            url,
            data=json.dumps(body).encode("utf-8"),
            headers=self.upstream_headers(),
            method="POST",
        )
        chunks: list[dict[str, Any]] = []
        with urllib.request.urlopen(request, timeout=UPSTREAM_TIMEOUT_SECONDS) as resp:
            for raw_line in resp:
                emit(raw_line)
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line.startswith("data:"):
                    continue
                payload = line[len("data:") :].strip()
                if payload == "[DONE]":
                    break
                try:
                    chunk = json.loads(payload)
                except json.JSONDecodeError:
                    continue
                if isinstance(chunk, dict):
                    chunks.append(chunk)
        return merge_stream_chunks(chunks)

    # -- session processing --------------------------------------------
    def _build_pipeline(self) -> Pipeline:
        baseline_arg = (
            str(self.baseline_path) if self.baseline_path.exists() else None
        )
        try:
            return Pipeline(
                adapter="jsonl",
                baseline_path=baseline_arg,
                config=self.config,
                baseline_key=self.fernet,
                verbose=self.verbose,
            )
        except (ValueError, FileNotFoundError) as exc:
            # Encrypted baseline with no/wrong key (or a corrupt one):
            # run with an empty baseline rather than refusing traffic.
            logger.warning("baseline unavailable (%s) — running without one", exc)
            return Pipeline(
                adapter="jsonl",
                baseline_path=None,
                config=self.config,
                verbose=self.verbose,
            )

    def process_session(
        self,
        session_id: str,
        request_body: dict[str, Any],
        response_body: dict[str, Any],
    ) -> dict[str, Any]:
        """Trace, detect, log, learn, notify for one completed session.

        Returns {"events": n, "alerts": [...], "blocked": bool,
        "learned": record|None, "notified": {...}}.
        """
        upstream_url = self.chat_endpoint()
        events = chat_events(session_id, request_body, response_body, upstream_url)
        self.traces_dir.mkdir(parents=True, exist_ok=True)
        write_trace_file(
            self.traces_dir / f"{session_id}.jsonl", events, self.fernet
        )
        with self._lock:
            self.sessions_seen += 1
            pipeline = self._build_pipeline()
            parsed = list(JsonlAdapter().parse({"lines": [json.dumps(e) for e in events]}))
            result = pipeline.run_events(parsed)
            alerts = list(result.alerts)
            # Suppressed alerts are known-safe behavior: they never
            # block and never stop a session from being learned from.
            effective_alerts = [a for a in alerts if not a.baseline_suppressed]
            if alerts:
                _append_alerts_log(self.alerts_log, session_id, alerts)
            blocked = session_id in result.blocked_sessions
            if blocked:
                self.sessions_blocked += 1
            learned: dict[str, Any] | None = None
            learning_cfg = self.config.get("learning", {})
            if learning_cfg.get("auto") is True and not effective_alerts:
                # Zero alerts (suppressed ones count as clean too —
                # they are known-safe) → fold into the baseline.
                try:
                    learned = auto_learn(
                        self.baseline_path,
                        parsed,
                        session_id=session_id,
                        key=self.fernet,
                        max_events_per_session=int(
                            learning_cfg.get("max_events_per_session", 200)
                        ),
                        max_baseline_bytes=int(
                            learning_cfg.get("max_baseline_bytes", 5_242_880)
                        ),
                        learning_log=self.learning_log,
                    )
                except (ValueError, OSError) as exc:
                    logger.warning("auto-learn failed for %s: %s", session_id, exc)
            notified: dict[str, bool] = {}
            try:
                store = load_notifications(self.fernet)
            except ValueError:
                store = {}
            if store.get("auto_notify") is True and alerts:
                notify_config = dict(self.config)
                merged_notifications = dict(
                    self.config.get("notifications", {}) or {}
                )
                merged_notifications.update(
                    {k: v for k, v in store.items() if k != "auto_notify"}
                )
                notify_config["notifications"] = merged_notifications
                notified = notify(alerts, notify_config)
        logger.info(
            "gateway session %s provider=%s alerts=%d blocked=%s learned=%s",
            session_id,
            self.provider,
            len(alerts),
            blocked,
            bool(learned),
        )
        return {
            "events": len(events),
            "alerts": alerts,
            "blocked": blocked,
            "learned": learned,
            "notified": notified,
        }


def _block_body(session_id: str, alerts: list[Alert]) -> bytes:
    reasons = "; ".join(
        f"[{a.severity}] {a.detector}: {a.message}" for a in alerts[:5]
    )
    return json.dumps(
        {
            "error": {
                "message": f"blocked by agent-hunter: {reasons}",
                "type": "agent_hunter_block",
                "code": "blocked",
                "session_id": session_id,
            }
        }
    ).encode("utf-8")


class _GatewayHandler(BaseHTTPRequestHandler):
    runtime: GatewayRuntime
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: object) -> None:
        logger.debug("%s - %s", self.address_string(), fmt % args)

    # -- helpers ---------------------------------------------------------
    def _send_json(self, status: int, payload: bytes, extra: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        if extra:
            for key, value in extra.items():
                self.send_header(key, value)
        self.end_headers()
        self.wfile.write(payload)

    def _read_json_body(self) -> dict[str, Any] | None:
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            data = json.loads(raw.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            return None
        return data if isinstance(data, dict) else None

    # -- routes ----------------------------------------------------------
    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler naming
        if self.path == "/healthz":
            # Health check: no key, no logging to traces.
            body = json.dumps(
                {
                    "status": "ok",
                    "provider": self.runtime.provider,
                    "sessions_seen": self.runtime.sessions_seen,
                    "sessions_blocked": self.runtime.sessions_blocked,
                }
            ).encode("utf-8")
            self._send_json(200, body)
            return
        self._send_json(404, b'{"error": "not found"}')

    def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler naming
        if self.path != "/v1/chat/completions":
            self._send_json(404, b'{"error": "not found"}')
            return
        body = self._read_json_body()
        if body is None:
            self._send_json(400, b'{"error": "invalid JSON body"}')
            return
        session_id = uuid.uuid4().hex
        try:
            if body.get("stream") is True:
                self._handle_streaming(session_id, body)
            else:
                self._handle_plain(session_id, body)
        except urllib.error.HTTPError as exc:
            self._send_json(
                exc.code,
                json.dumps(
                    {"error": {"message": str(exc), "type": "agent_hunter_upstream_error"}}
                ).encode("utf-8"),
            )
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            self._send_json(
                502,
                json.dumps(
                    {
                        "error": {
                            "message": f"upstream unreachable: {exc}",
                            "type": "agent_hunter_upstream_error",
                        }
                    }
                ).encode("utf-8"),
            )

    def _handle_plain(self, session_id: str, body: dict[str, Any]) -> None:
        status, raw = self.runtime.forward_non_streaming(body)
        if status != 200:
            # Upstream error — pass it through untouched (no detection
            # on an error, no trace of a failed call).
            self._send_json(status, raw, {"X-Agent-Hunter-Session": session_id})
            return
        try:
            response_body = json.loads(raw.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            self._send_json(status, raw, {"X-Agent-Hunter-Session": session_id})
            return
        outcome = self.runtime.process_session(session_id, body, response_body)
        if outcome["blocked"]:
            self._send_json(
                403,
                _block_body(session_id, outcome["alerts"]),
                {"X-Agent-Hunter-Session": session_id},
            )
            return
        self._send_json(status, raw, {"X-Agent-Hunter-Session": session_id})

    def _handle_streaming(self, session_id: str, body: dict[str, Any]) -> None:
        # Headers first so the client starts receiving immediately.
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("X-Agent-Hunter-Session", session_id)
        self.end_headers()

        def emit(line: bytes) -> None:
            self.wfile.write(line)
            self.wfile.flush()

        # forward_streaming already emits the upstream's own
        # "data: [DONE]" line, so nothing more is written here.
        response_body = self.runtime.forward_streaming(body, emit)
        # Detection runs after the stream finished. A blocking alert
        # here cannot un-send the response — it is logged, the
        # session is recorded as blocked, and the session is never
        # learned from. (Stated in the docs; non-streaming is the
        # path that can actually refuse a response.)
        outcome = self.runtime.process_session(session_id, body, response_body)
        if outcome["blocked"]:
            logger.warning(
                "streaming session %s had a blocking alert after the "
                "response was already sent (alerts=%d)",
                session_id,
                len(outcome["alerts"]),
            )


def serve_gateway(
    runtime: GatewayRuntime, host: str, port: int
) -> ThreadingHTTPServer:
    """Build (but do not yet run) the gateway server."""
    handler = type(
        "BoundGatewayHandler", (_GatewayHandler,), {"runtime": runtime}
    )
    server = ThreadingHTTPServer((host, port), handler)
    server.daemon_threads = True
    return server
