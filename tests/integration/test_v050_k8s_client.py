"""v0.5.0 K8sClient tests (k8s_operator/controller/controller.py).

The client talks to the Kubernetes API over stdlib urllib only, so
every test here runs against a mocked urlopen — no real API server is
ever contacted. Covers: list/get ConfigMaps, status PUT with a 409
retry, 429/5xx retry with backoff, and 4xx raising immediately.
"""

from __future__ import annotations

import io
import json
import urllib.error
import urllib.request
from typing import Any

import pytest

from k8s_operator.controller.controller import K8sApiError, K8sClient

API = "http://127.0.0.1:18080"


class FakeResponse:
    """Minimal urlopen response: JSON body + readline for watch."""

    def __init__(
        self,
        payload: dict[str, Any] | list[Any],
        lines: list[bytes] | None = None,
    ) -> None:
        self._body = json.dumps(payload).encode("utf-8")
        self.status = 200
        self._lines = list(lines or [])

    def read(self, *args: Any) -> bytes:
        return self._body

    def readline(self) -> bytes:
        if self._lines:
            return self._lines.pop(0)
        return b""

    def __enter__(self) -> "FakeResponse":
        return self

    def __exit__(self, *exc: Any) -> bool:
        return False


def http_error(url: str, code: int, message: str = "boom") -> urllib.error.HTTPError:
    body = io.BytesIO(json.dumps({"message": message}).encode("utf-8"))
    return urllib.error.HTTPError(url, code, f"HTTP {code}", {}, body)


class FakeUrlopen:
    """Scriptable urlopen: handler(method, url, body, headers) -> response."""

    def __init__(self, handler: Any) -> None:
        self.handler = handler
        self.calls: list[tuple[str, str]] = []

    def __call__(
        self, request: Any, timeout: float | None = None, context: Any = None
    ) -> FakeResponse:
        if isinstance(request, str):
            method, url, data = "GET", request, None
            headers: dict[str, str] = {}
        else:
            method = request.get_method()
            url = request.full_url
            data = request.data
            headers = dict(request.header_items())
        self.calls.append((method, url))
        return self.handler(method, url, data, headers)


@pytest.fixture
def client() -> K8sClient:
    return K8sClient(api_server=API, token="test-token")


@pytest.fixture
def no_sleep(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    delays: list[float] = []
    monkeypatch.setattr("time.sleep", lambda seconds: delays.append(seconds))
    return delays


def test_init_stores_server_and_strips_trailing_slash() -> None:
    client = K8sClient(api_server="http://127.0.0.1:18080/", token="tok")
    assert client.api_server == "http://127.0.0.1:18080"
    assert client.token == "tok"


def test_init_with_no_server_raises(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    monkeypatch.delenv("KUBERNETES_SERVICE_HOST", raising=False)
    monkeypatch.delenv("KUBERNETES_SERVICE_PORT", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))  # no ~/.kube/config there
    with pytest.raises(K8sApiError, match="no Kubernetes API server found"):
        K8sClient()


def test_list_scans_returns_items_and_resource_version(
    client: K8sClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    def handler(method: str, url: str, data: Any, headers: Any) -> FakeResponse:
        assert method == "GET"
        assert url == f"{API}/apis/agenthunter.io/v1alpha1/namespaces/default/agenthunterscans"
        return FakeResponse(
            {"items": [{"metadata": {"name": "a"}}], "metadata": {"resourceVersion": "42"}}
        )

    fake = FakeUrlopen(handler)
    monkeypatch.setattr("urllib.request.urlopen", fake)
    items, resource_version = client.list_scans("default")
    assert items == [{"metadata": {"name": "a"}}]
    assert resource_version == "42"
    assert fake.calls == [
        (
            "GET",
            f"{API}/apis/agenthunter.io/v1alpha1/namespaces/default/agenthunterscans",
        )
    ]


def test_get_scan_and_configmap_and_policy(
    client: K8sClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[str] = []

    def handler(method: str, url: str, data: Any, headers: Any) -> FakeResponse:
        seen.append(url)
        if url.endswith("/agenthunterscans/demo-scan"):
            return FakeResponse({"metadata": {"name": "demo-scan"}})
        if url.endswith("/configmaps/demo-trace"):
            return FakeResponse({"data": {"trace.jsonl": "{}\n"}})
        if url.endswith("/agenthunterpolicies/strict-policy"):
            return FakeResponse({"spec": {"enforcement": {"enabled": True}}})
        raise AssertionError(f"unexpected url {url}")

    monkeypatch.setattr("urllib.request.urlopen", FakeUrlopen(handler))
    assert client.get_scan("default", "demo-scan") == {"metadata": {"name": "demo-scan"}}
    assert client.get_configmap("default", "demo-trace") == {
        "data": {"trace.jsonl": "{}\n"}
    }
    assert client.get_policy("default", "strict-policy") == {
        "spec": {"enforcement": {"enabled": True}}
    }
    assert seen == [
        f"{API}/apis/agenthunter.io/v1alpha1/namespaces/default/agenthunterscans/demo-scan",
        f"{API}/api/v1/namespaces/default/configmaps/demo-trace",
        f"{API}/apis/agenthunter.io/v1alpha1/namespaces/default/agenthunterpolicies/strict-policy",
    ]


def test_request_sends_bearer_token_and_json_body(
    client: K8sClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured: dict[str, Any] = {}

    def handler(method: str, url: str, data: Any, headers: Any) -> FakeResponse:
        captured["method"] = method
        captured["headers"] = headers
        captured["body"] = json.loads(data.decode("utf-8"))
        return FakeResponse({"ok": True})

    monkeypatch.setattr("urllib.request.urlopen", FakeUrlopen(handler))
    result = client.request("PUT", "/some/path", body={"status": {"phase": "Failed"}})
    assert result == {"ok": True}
    assert captured["method"] == "PUT"
    assert captured["headers"]["Authorization"] == "Bearer test-token"
    assert captured["headers"]["Content-type"] == "application/json"
    assert captured["body"] == {"status": {"phase": "Failed"}}


def test_404_raises_immediately_without_retry(
    client: K8sClient,
    monkeypatch: pytest.MonkeyPatch,
    no_sleep: list[float],
) -> None:
    calls = {"n": 0}

    def handler(method: str, url: str, data: Any, headers: Any) -> FakeResponse:
        calls["n"] += 1
        raise http_error(url, 404, "not found")

    monkeypatch.setattr("urllib.request.urlopen", FakeUrlopen(handler))
    with pytest.raises(K8sApiError) as excinfo:
        client.get_scan("default", "missing")
    assert excinfo.value.status == 404
    assert calls["n"] == 1
    assert no_sleep == []


def test_400_raises_immediately_without_retry(
    client: K8sClient,
    monkeypatch: pytest.MonkeyPatch,
    no_sleep: list[float],
) -> None:
    calls = {"n": 0}

    def handler(method: str, url: str, data: Any, headers: Any) -> FakeResponse:
        calls["n"] += 1
        raise http_error(url, 400, "bad request")

    monkeypatch.setattr("urllib.request.urlopen", FakeUrlopen(handler))
    with pytest.raises(K8sApiError) as excinfo:
        client.list_scans("default")
    assert excinfo.value.status == 400
    assert calls["n"] == 1
    assert no_sleep == []


def test_429_retries_with_backoff_then_succeeds(
    client: K8sClient,
    monkeypatch: pytest.MonkeyPatch,
    no_sleep: list[float],
) -> None:
    calls = {"n": 0}

    def handler(method: str, url: str, data: Any, headers: Any) -> FakeResponse:
        calls["n"] += 1
        if calls["n"] <= 2:
            raise http_error(url, 429, "too many requests")
        return FakeResponse({"items": [], "metadata": {"resourceVersion": "7"}})

    monkeypatch.setattr("urllib.request.urlopen", FakeUrlopen(handler))
    items, resource_version = client.list_scans("default")
    assert items == []
    assert resource_version == "7"
    assert calls["n"] == 3
    assert no_sleep == [1.0, 2.0]


def test_500_retries_five_times_then_raises(
    client: K8sClient,
    monkeypatch: pytest.MonkeyPatch,
    no_sleep: list[float],
) -> None:
    calls = {"n": 0}

    def handler(method: str, url: str, data: Any, headers: Any) -> FakeResponse:
        calls["n"] += 1
        raise http_error(url, 500, "internal error")

    monkeypatch.setattr("urllib.request.urlopen", FakeUrlopen(handler))
    with pytest.raises(K8sApiError) as excinfo:
        client.list_scans("default")
    assert excinfo.value.status == 500
    assert calls["n"] == 5
    assert no_sleep == [1.0, 2.0, 4.0, 8.0]


def test_connection_error_retries_then_raises(
    client: K8sClient,
    monkeypatch: pytest.MonkeyPatch,
    no_sleep: list[float],
) -> None:
    calls = {"n": 0}

    def handler(method: str, url: str, data: Any, headers: Any) -> FakeResponse:
        calls["n"] += 1
        raise urllib.error.URLError("connection refused")

    monkeypatch.setattr("urllib.request.urlopen", FakeUrlopen(handler))
    with pytest.raises(K8sApiError) as excinfo:
        client.list_scans("default")
    assert excinfo.value.status is None
    assert "connection refused" in str(excinfo.value)
    assert calls["n"] == 5
    assert no_sleep == [1.0, 2.0, 4.0, 8.0]


def test_status_put_409_re_reads_and_retries_once(
    client: K8sClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    scan = {
        "apiVersion": "agenthunter.io/v1alpha1",
        "kind": "AgentHunterScan",
        "metadata": {"name": "demo-scan", "namespace": "default", "generation": 1},
    }
    scan_url = (
        f"{API}/apis/agenthunter.io/v1alpha1/namespaces/default"
        "/agenthunterscans/demo-scan"
    )
    status_url = f"{scan_url}/status"
    fresh_scan = dict(scan, status={"phase": "Running"})
    puts: list[dict[str, Any]] = []
    calls: list[str] = []

    def handler(method: str, url: str, data: Any, headers: Any) -> FakeResponse:
        calls.append(f"{method} {url}")
        if method == "PUT":
            puts.append(json.loads(data.decode("utf-8")))
            if len(puts) == 1:
                raise http_error(url, 409, "conflict")
            return FakeResponse(puts[-1])
        if method == "GET":
            return FakeResponse(fresh_scan)
        raise AssertionError(f"unexpected {method} {url}")

    monkeypatch.setattr("urllib.request.urlopen", FakeUrlopen(handler))
    status = {"phase": "Failed", "alertsFound": 1}
    result = client.update_scan_status("default", scan, status)
    assert result["status"] == status
    # The retry PUT carries the freshly-read scan, not the stale one.
    assert puts[1]["status"] == status
    assert puts[1]["metadata"]["name"] == "demo-scan"
    assert calls == [
        "PUT " + status_url,
        "GET " + scan_url,
        "PUT " + status_url,
    ]


def test_status_put_404_raises_without_retry(
    client: K8sClient,
    monkeypatch: pytest.MonkeyPatch,
    no_sleep: list[float],
) -> None:
    scan = {"metadata": {"name": "gone", "namespace": "default"}}

    def handler(method: str, url: str, data: Any, headers: Any) -> FakeResponse:
        raise http_error(url, 404, "not found")

    monkeypatch.setattr("urllib.request.urlopen", FakeUrlopen(handler))
    with pytest.raises(K8sApiError) as excinfo:
        client.update_scan_status("default", scan, {"phase": "Failed"})
    assert excinfo.value.status == 404
    assert no_sleep == []


def test_watch_yields_events_and_skips_bad_lines(
    client: K8sClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    lines = [
        b'{"type": "ADDED", "object": {"metadata": {"name": "a"}}}\n',
        b"\n",
        b"not-json\n",
        b'{"type": "MODIFIED", "object": {"metadata": {"name": "b"}}}\n',
    ]
    captured: dict[str, Any] = {}

    def handler(method: str, url: str, data: Any, headers: Any) -> FakeResponse:
        captured["url"] = url
        assert method == "GET"
        return FakeResponse({}, lines=lines)

    monkeypatch.setattr("urllib.request.urlopen", FakeUrlopen(handler))
    events = list(
        client.watch(
            "/apis/agenthunter.io/v1alpha1/namespaces/default/agenthunterscans",
            "3",
            timeout_seconds=30,
        )
    )
    assert events == [
        {"type": "ADDED", "object": {"metadata": {"name": "a"}}},
        {"type": "MODIFIED", "object": {"metadata": {"name": "b"}}},
    ]
    assert "watch=true" in captured["url"]
    assert "resourceVersion=3" in captured["url"]
