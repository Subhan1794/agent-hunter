"""Shared harness for the v0.6.0 tests.

The v0.6.0 code (gateway / setup / learn / panel) is built by a
parallel agent; the CLI commands are not yet registered in
``agenthunter.cli.main`` and there is no ``agent-hunter panel``
command module yet. The tests therefore drive the REAL code at the
level it exists:

* gateway / setup / learn — the real Typer command functions,
  registered on a test-local Typer app (``local_cli_app``); the only
  thing untested is the one-line registration in ``main.py``.
* panel — the real ``PanelRuntime`` + ``serve_panel`` over HTTP.
* gateway server — the real ``GatewayRuntime`` + ``serve_gateway``.

All upstreams are local mocks; no live provider is ever contacted.
State lives in a tmp ``XDG_CONFIG_HOME`` (never the real home).
"""

from __future__ import annotations

import json
import os
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.cookiejar import CookieJar
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import typer

VALID_KEY = "sk-test-valid-key-1234"
BAD_KEY = "sk-test-bad-key-9999"
PANEL_PASSWORD = "panel-secret-pw"
PANEL_USER = "admin"

PROVIDER_HOSTS = {
    "api.openai.com",
    "generativelanguage.googleapis.com",
    "api.x.ai",
    "api.deepseek.com",
    "openrouter.ai",
    "api.moonshot.ai",
    "api.anthropic.com",
    "api.mistral.ai",
    "api.perplexity.ai",
    "api.cohere.com",
    "api.together.xyz",
    "api.fireworks.ai",
    "api.groq.com",
}


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def local_cli_app() -> typer.Typer:
    """Test-local Typer app with the real v0.6.0 command functions."""
    from agenthunter.cli.commands import gateway as gateway_cmd
    from agenthunter.cli.commands import learn as learn_cmd
    from agenthunter.cli.commands import setup as setup_cmd

    app = typer.Typer(no_args_is_help=True)
    app.command("gateway")(gateway_cmd.gateway)
    app.command("setup")(setup_cmd.setup)
    app.command("learn")(learn_cmd.learn)
    return app


def make_mock_upstream() -> tuple[ThreadingHTTPServer, dict[str, Any]]:
    """Mock LLM upstream: models GET + chat completions POST.

    state keys: ``mode`` ("ok" | "401" | "500"), ``tool_calls``
    (list to attach to the assistant message, or None),
    ``requests`` (recorded requests).
    """
    state: dict[str, Any] = {
        "mode": "ok", "tool_calls": None, "requests": [],
        # Realistic usage totals: the adaptive budget (1.5x the largest
        # healthy session) is computed from these, so they must look
        # like a real completion, not a 9-token toy.
        "usage": {"prompt_tokens": 800, "completion_tokens": 400, "total_tokens": 1200},
    }

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args: Any) -> None:
            pass

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b""
            try:
                return json.loads(raw.decode("utf-8")) if raw else {}
            except json.JSONDecodeError:
                return {}

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            state["requests"].append(
                {"method": "GET", "path": self.path,
                 "auth": self.headers.get("Authorization")}
            )
            # Providers use different auth styles: bearer (OpenAI),
            # api-key header (Azure), x-api-key (Claude).
            key_ok = (
                self.headers.get("Authorization") == f"Bearer {VALID_KEY}"
                or self.headers.get("api-key") == VALID_KEY
                or self.headers.get("x-api-key") == VALID_KEY
            )
            if key_ok:
                self._send_json(200, {"data": [{"id": "gpt-4o-mini"}]})
            else:
                self._send_json(401, {"error": {"message": "bad key"}})

        def do_POST(self) -> None:  # noqa: N802
            body = self._read_json()
            state["requests"].append(
                {"method": "POST", "path": self.path,
                 "auth": self.headers.get("Authorization"), "body": body}
            )
            if state["mode"] == "401":
                self._send_json(401, {"error": {"message": "Incorrect API key"}})
                return
            if state["mode"] == "500":
                self._send_json(500, {"error": {"message": "upstream exploded"}})
                return
            if self.headers.get("Authorization") != f"Bearer {VALID_KEY}":
                self._send_json(401, {"error": {"message": "bad key"}})
                return
            message: dict[str, Any] = {"role": "assistant", "content": "Hello from mock"}
            if state["tool_calls"]:
                message["tool_calls"] = state["tool_calls"]
            if body.get("stream") is True:
                chunks = [
                    {"id": "chatcmpl-mock", "object": "chat.completion.chunk",
                     "choices": [{"index": 0, "delta": {"role": "assistant",
                                        "content": "Hello "},
                                  "finish_reason": None}]},
                    {"id": "chatcmpl-mock", "object": "chat.completion.chunk",
                     "choices": [{"index": 0, "delta": {"content": "from mock"},
                                  "finish_reason": "stop"}]},
                ]
                if state["tool_calls"]:
                    chunks.append(
                        {"id": "chatcmpl-mock", "object": "chat.completion.chunk",
                         "choices": [{"index": 0,
                                      "delta": {"tool_calls": state["tool_calls"]},
                                      "finish_reason": "stop"}]}
                    )
                payload = b"".join(
                    b"data: " + json.dumps(c).encode("utf-8") + b"\n\n" for c in chunks
                ) + b"data: [DONE]\n\n"
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            self._send_json(
                200,
                {"id": "chatcmpl-mock", "object": "chat.completion",
                 "choices": [{"index": 0, "message": message, "finish_reason": "stop"}],
                 "usage": dict(state["usage"])},
            )

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, state


def make_webhook_recorder() -> tuple[ThreadingHTTPServer, dict[str, Any]]:
    """A webhook endpoint that records every POST it receives."""
    state: dict[str, Any] = {"calls": []}

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args: Any) -> None:
            pass

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b""
            try:
                payload = json.loads(raw.decode("utf-8"))
            except json.JSONDecodeError:
                payload = {"_raw": raw.decode("utf-8", "replace")}
            state["calls"].append({"path": self.path, "payload": payload})
            body = b'{"ok": true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, state


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect handler that never follows (returns the 3xx response)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: N802
        return None


class Client:
    """Minimal HTTP client with a cookie jar."""

    def __init__(self, base_url: str) -> None:
        self.base_url = base_url
        self.jar = CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar)
        )
        self.no_redirect_opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar), _NoRedirect()
        )

    def request(
        self, method: str, path: str, data: bytes | None = None,
        headers: dict[str, str] | None = None, follow_redirects: bool = True,
    ) -> tuple[int, bytes, dict[str, str]]:
        req = urllib.request.Request(self.base_url + path, data=data, method=method)
        for key, value in (headers or {}).items():
            req.add_header(key, value)
        opener = self.opener if follow_redirects else self.no_redirect_opener
        try:
            with opener.open(req, timeout=10) as resp:
                return resp.status, resp.read(), dict(resp.headers)
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read(), dict(exc.headers)

    def get(self, path: str, *, follow_redirects: bool = True) -> tuple[int, bytes, dict[str, str]]:
        return self.request("GET", path, follow_redirects=follow_redirects)

    def post_form(
        self, path: str, fields: dict[str, str], *, follow_redirects: bool = True
    ) -> tuple[int, bytes, dict[str, str]]:
        body = urllib.parse.urlencode(fields).encode("utf-8")
        return self.request(
            "POST", path, data=body, follow_redirects=follow_redirects,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )

    def post_json(
        self, path: str, payload: dict[str, Any], *, follow_redirects: bool = True
    ) -> tuple[int, bytes, dict[str, str]]:
        return self.request(
            "POST", path, data=json.dumps(payload).encode("utf-8"),
            follow_redirects=follow_redirects,
            headers={"Content-Type": "application/json"},
        )


def http_json(method: str, url: str, body: dict[str, Any] | None = None) -> tuple[int, bytes]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def wait_up(base_url: str, path: str = "/healthz", timeout: float = 15.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            client = Client(base_url)
            status, _, _ = client.get(path)
            if status in (200, 401, 302, 404):
                return
        except Exception:  # noqa: BLE001 - retry until deadline
            pass
        time.sleep(0.2)
    raise AssertionError(f"server did not come up at {base_url}{path}")


def start_server_thread(server: ThreadingHTTPServer) -> threading.Thread:
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return thread


def stop_server(server: ThreadingHTTPServer) -> None:
    server.shutdown()
    server.server_close()


def tmp_state(monkeypatch, tmp_path: Path) -> Path:
    """Point XDG_CONFIG_HOME at a tmp dir; return the state dir."""
    config_home = tmp_path / "xdg"
    config_home.mkdir()
    monkeypatch.setenv("XDG_CONFIG_HOME", str(config_home))
    return config_home / "agent-hunter"


def make_gateway_runtime(
    state_dir: Path,
    mock_url: str,
    *,
    api_key: str | None = VALID_KEY,
    provider: str = "openai",
    config: dict[str, Any] | None = None,
    fernet: Any | None = None,
):
    """A real GatewayRuntime pointed at tmp state + the mock upstream."""
    from agenthunter.gateway.providers import get_provider
    from agenthunter.gateway.server import GatewayRuntime
    from agenthunter.utils.config import load_config

    if config is None:
        # The real default config (engine thresholds etc.) with
        # gateway-mode learning on — the Pipeline needs the full config.
        cfg = load_config(None)
        cfg.setdefault("learning", {}).update({"auto": True, "adaptive_budget": True})
    else:
        cfg = config
    return GatewayRuntime(
        provider=provider,
        preset=get_provider(provider),
        api_key=api_key,
        config=cfg,
        baseline_path=state_dir / "model.json",
        traces_dir=state_dir / "traces",
        learning_log=state_dir / "learning.jsonl",
        alerts_log=state_dir / "alerts.jsonl",
        fernet=fernet,
        base_url=mock_url,
    )


def tool_call(name: str, call_id: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "id": call_id,
        "type": "function",
        "function": {"name": name, "arguments": json.dumps(arguments or {})},
    }


class MockProviderHttp:
    """Route provider-host urlopen calls to the local mock upstream.

    ``validate_key`` builds real provider URLs (api.openai.com etc.);
    this stub rewrites those to the mock server so validation is
    tested end-to-end without a live provider. All other hosts pass
    through to the real urlopen.
    """

    def __init__(self, mock_base_url: str) -> None:
        self.mock_base_url = mock_base_url.rstrip("/")
        self._real = urllib.request.urlopen

    def __call__(self, request: Any, timeout: Any = None) -> Any:
        url = request.full_url if isinstance(request, urllib.request.Request) else str(request)
        parsed = urllib.parse.urlparse(url)
        if parsed.netloc in PROVIDER_HOSTS:
            new_url = self.mock_base_url + parsed.path
            if parsed.query:
                new_url += "?" + parsed.query
            headers = (
                dict(request.header_items())
                if isinstance(request, urllib.request.Request)
                else {}
            )
            req = urllib.request.Request(new_url, headers=headers, method="GET")
            return self._real(req, timeout=timeout)
        return self._real(request, timeout=timeout)


def run_cli_in_thread(
    app: typer.Typer, args: list[str], env: dict[str, str], cwd: Path
) -> threading.Thread:
    """Invoke a Typer app in a daemon thread (for serve-forever CLIs)."""
    from typer.testing import CliRunner

    runner = CliRunner()

    def _run() -> None:
        old = dict(os.environ)
        old_cwd = os.getcwd()
        try:
            os.environ.clear()
            os.environ.update(env)
            os.chdir(cwd)
            runner.invoke(app, args)
        finally:
            os.environ.clear()
            os.environ.update(old)
            os.chdir(old_cwd)

    thread = threading.Thread(target=_run, daemon=True)
    thread.start()
    return thread
