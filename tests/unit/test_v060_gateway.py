"""v0.6.0 gateway unit tests — forwarding, SSE, errors, /healthz.

Real v0.6.0 interface (``agenthunter.gateway.server``):

* ``GatewayRuntime(provider, preset, api_key, config, baseline_path,
  traces_dir, learning_log, alerts_log, fernet, base_url, ...)`` +
  ``serve_gateway(runtime, host, port)`` — a stdlib-only
  OpenAI-compatible gateway on 127.0.0.1 (``--listen`` default).
* ``POST /v1/chat/completions`` forwards upstream (streaming SSE
  and non-streaming); upstream errors pass through untouched with
  the same status and no trace; ``GET /healthz`` is 200 and writes
  nothing.
* Every completed session is logged as JSONL trace events under
  ``traces/`` with the live Pipeline running; secrets are stripped
  before logging — the Authorization header / API key never appears
  in any trace event.

All upstreams are local mocks; no live provider is ever contacted.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agenthunter.gateway.server import serve_gateway
from tests.v060_helpers import (
    VALID_KEY,
    Client,
    free_port,
    http_json,
    make_gateway_runtime,
    make_mock_upstream,
    start_server_thread,
    stop_server,
    tmp_state,
    wait_up,
)


@pytest.fixture()
def gateway(tmp_path, monkeypatch):
    """Real gateway server against the mock upstream (tmp state dir)."""
    state_dir = tmp_state(monkeypatch, tmp_path)
    mock_server, mock_state = make_mock_upstream()
    mock_url = f"http://127.0.0.1:{mock_server.server_address[1]}/v1"
    runtime = make_gateway_runtime(state_dir, mock_url)
    port = free_port()
    server = serve_gateway(runtime, "127.0.0.1", port)
    start_server_thread(server)
    base_url = f"http://127.0.0.1:{port}"
    wait_up(base_url)
    yield {
        "base_url": base_url, "mock": mock_state, "mock_server": mock_server,
        "state_dir": state_dir, "server": server, "runtime": runtime,
    }
    stop_server(server)
    stop_server(mock_server)


def _chat(base_url: str, stream: bool = False) -> tuple[int, bytes]:
    return http_json(
        "POST",
        base_url + "/v1/chat/completions",
        body={
            "model": "gpt-4o-mini",
            "messages": [{"role": "user", "content": "hi"}],
            "stream": stream,
        },
    )


def _trace_text(state_dir: Path) -> str:
    files = sorted((state_dir / "traces").glob("*.jsonl"))
    assert files, "gateway wrote no JSONL trace file"
    return "\n".join(path.read_text(encoding="utf-8") for path in files)


def test_gateway_non_streaming_passthrough_and_trace(gateway) -> None:
    """A non-streaming completion passes through and is logged."""
    status, body = _chat(gateway["base_url"])
    assert status == 200, body
    doc = json.loads(body)
    assert doc["choices"][0]["message"]["content"] == "Hello from mock"
    # The upstream saw the key (forwarded) …
    forwarded = gateway["mock"]["requests"][-1]
    assert forwarded["auth"] == f"Bearer {VALID_KEY}"
    # … but the trace never carries the Authorization header or the key.
    text = _trace_text(gateway["state_dir"])
    assert "Hello from mock" in text
    assert "authorization" not in text.lower()
    assert VALID_KEY not in text


def test_gateway_streaming_sse_reassembled_and_logged(gateway) -> None:
    """A streaming SSE reply is reassembled for the client and logged."""
    status, body = _chat(gateway["base_url"], stream=True)
    assert status == 200, body
    text = body.decode("utf-8")
    assert "Hello " in text and "from mock" in text
    assert "data: [DONE]" in text
    logged = _trace_text(gateway["state_dir"])
    assert "Hello from mock" in logged
    assert VALID_KEY not in logged


def test_gateway_upstream_401_passed_through(gateway) -> None:
    """An upstream 401 is passed through with the same status, untraced."""
    gateway["mock"]["mode"] = "401"
    before = list((gateway["state_dir"] / "traces").glob("*.jsonl"))
    status, body = _chat(gateway["base_url"])
    assert status == 401, body
    assert "Incorrect API key" in body.decode("utf-8")
    after = list((gateway["state_dir"] / "traces").glob("*.jsonl"))
    assert after == before, "a failed upstream call must not be traced"


def test_gateway_upstream_500_passed_through(gateway) -> None:
    """An upstream 500 is passed through with the same status."""
    gateway["mock"]["mode"] = "500"
    status, body = _chat(gateway["base_url"])
    assert status == 500, body


def test_gateway_healthz_200_and_writes_nothing(gateway) -> None:
    """GET /healthz is 200 and writes nothing to any trace file."""
    state_dir: Path = gateway["state_dir"]
    traces = state_dir / "traces"
    before = {p: p.stat().st_size for p in traces.glob("*.jsonl")} if traces.exists() else {}
    status, body, _ = Client(gateway["base_url"]).get("/healthz")
    assert status == 200
    doc = json.loads(body)
    assert doc["status"] == "ok"
    after = {p: p.stat().st_size for p in traces.glob("*.jsonl")} if traces.exists() else {}
    assert before == after, "healthz must not write trace data"


def test_gateway_binds_loopback_by_default(gateway) -> None:
    """The gateway binds 127.0.0.1 (and the CLI default is 127.0.0.1)."""
    server = gateway["server"]
    assert server.server_address[0] == "127.0.0.1"
    from typer.testing import CliRunner

    from tests.v060_helpers import local_cli_app

    out = CliRunner().invoke(local_cli_app(), ["gateway", "--help"])
    assert out.exit_code == 0
    assert "127.0.0.1" in out.output, (
        "gateway help should show the 127.0.0.1 default bind address"
    )


def test_gateway_unknown_route_404(gateway) -> None:
    """Anything other than /v1/chat/completions and /healthz is 404."""
    status, _, _ = Client(gateway["base_url"]).get("/v1/models")
    assert status == 404
