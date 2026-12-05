"""v0.6.0 provider preset tests (gateway/providers.py)."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from agenthunter.gateway.providers import (
    PRESETS,
    chat_url,
    get_provider,
    models_url,
    provider_names,
    resolve_api_key,
    validate_key,
)


class _MockModelsHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args: object) -> None:
        pass

    def do_GET(self) -> None:  # noqa: N802
        if self.path != "/models":
            body = b'{"error": "not found"}'
            self.send_response(404)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        auth = self.headers.get("Authorization") or ""
        if auth != "Bearer good-key":
            body = b'{"error": "invalid key"}'
            self.send_response(401)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = json.dumps({"data": [{"id": "model-a"}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture()
def mock_models_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _MockModelsHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def test_fifteen_presets() -> None:
    assert len(PRESETS) == 15
    for name in (
        "openai", "gemini", "grok", "claude", "kimi", "deepseek",
        "openrouter", "ollama", "mistral", "perplexity", "cohere",
        "together", "fireworks", "groq", "azure",
    ):
        assert name in provider_names()


def test_claude_is_not_gateway_forwarded() -> None:
    assert get_provider("claude").gateway_supported is False
    assert get_provider("openai").gateway_supported is True


def test_ollama_needs_no_key() -> None:
    assert get_provider("ollama").needs_key is False


def test_unknown_provider_errors() -> None:
    with pytest.raises(ValueError, match="unknown provider"):
        get_provider("not-a-provider")


def test_azure_needs_endpoint() -> None:
    preset = get_provider("azure")
    with pytest.raises(ValueError, match="needs an endpoint"):
        models_url(preset)
    url = chat_url(
        preset,
        endpoint="https://example.openai.azure.com",
        deployment="gpt-4o",
    )
    assert url == (
        "https://example.openai.azure.com"
        "/openai/deployments/gpt-4o/chat/completions?api-version=2024-02-01"
    )


def test_validate_key_ok(mock_models_server: str) -> None:
    ok, reason = validate_key("openai", "good-key", base_url=mock_models_server)
    assert ok is True
    assert reason == "ok"


def test_validate_key_rejected(mock_models_server: str) -> None:
    ok, reason = validate_key("openai", "bad-key", base_url=mock_models_server)
    assert ok is False
    assert "401" in reason


def test_validate_key_unreachable() -> None:
    ok, reason = validate_key("openai", "good-key", base_url="http://127.0.0.1:1")
    assert ok is False
    assert "could not reach" in reason


def test_resolve_api_key_env_wins(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setenv("OPENAI_API_KEY", "env-key")
    from agenthunter.gateway.credentials import save_key

    save_key("openai", "stored-key")
    assert resolve_api_key("openai") == "env-key"
    monkeypatch.delenv("OPENAI_API_KEY")
    assert resolve_api_key("openai") == "stored-key"
