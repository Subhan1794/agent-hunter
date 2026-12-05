"""LLM provider presets (v0.6.0).

One preset per provider the gateway / panel can talk to. Every
provider except Claude speaks the OpenAI-compatible
``/v1/chat/completions`` shape (Claude uses the Anthropic Messages
API, so the gateway stores and validates its key but does NOT
forward for it — see ``gateway_supported``).

API keys are NEVER read from code or files by this module: they come
from the provider's standard environment variable (first set wins)
or from the encrypted credential store (see
``gateway.credentials``). Environment variables always win over
stored keys at runtime.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any

from agenthunter.gateway.credentials import load_key


@dataclass(frozen=True)
class ProviderPreset:
    """One provider: where it lives, how to auth, how to validate."""

    name: str
    label: str
    base_url: str | None  # None = per-user endpoint (Azure)
    env_vars: list[str] = field(default_factory=list)
    needs_key: bool = True
    auth_style: str = "bearer"  # bearer | api-key-header | x-api-key
    models_path: str = "/models"
    chat_path: str = "/chat/completions"
    gateway_supported: bool = True
    notes: str = ""


PRESETS: dict[str, ProviderPreset] = {
    "openai": ProviderPreset(
        name="openai",
        label="OpenAI / ChatGPT",
        base_url="https://api.openai.com/v1",
        env_vars=["OPENAI_API_KEY"],
    ),
    "gemini": ProviderPreset(
        name="gemini",
        label="Gemini",
        base_url="https://generativelanguage.googleapis.com/v1beta/openai",
        env_vars=["GEMINI_API_KEY", "GOOGLE_API_KEY"],
    ),
    "grok": ProviderPreset(
        name="grok",
        label="Grok (xAI)",
        base_url="https://api.x.ai/v1",
        env_vars=["GROK_API_KEY", "XAI_API_KEY"],
    ),
    "claude": ProviderPreset(
        name="claude",
        label="Claude (Anthropic)",
        base_url="https://api.anthropic.com",
        env_vars=["ANTHROPIC_API_KEY"],
        auth_style="x-api-key",
        models_path="/v1/models",
        gateway_supported=False,
        notes=(
            "Claude uses the Anthropic Messages API, not the "
            "OpenAI-compatible shape — the gateway stores and validates "
            "this key but does not forward for it. Use the LiteLLM "
            "callback path (docs/integrations) to hunt Claude traffic."
        ),
    ),
    "kimi": ProviderPreset(
        name="kimi",
        label="Kimi (Moonshot)",
        base_url="https://api.moonshot.ai/v1",
        env_vars=["MOONSHOT_API_KEY"],
    ),
    "deepseek": ProviderPreset(
        name="deepseek",
        label="DeepSeek",
        base_url="https://api.deepseek.com/v1",
        env_vars=["DEEPSEEK_API_KEY"],
    ),
    "openrouter": ProviderPreset(
        name="openrouter",
        label="OpenRouter",
        base_url="https://openrouter.ai/api/v1",
        env_vars=["OPENROUTER_API_KEY"],
    ),
    "ollama": ProviderPreset(
        name="ollama",
        label="Ollama (local)",
        base_url="http://localhost:11434/v1",
        env_vars=[],
        needs_key=False,
        notes="Local models — no API key needed.",
    ),
    "mistral": ProviderPreset(
        name="mistral",
        label="Mistral",
        base_url="https://api.mistral.ai/v1",
        env_vars=["MISTRAL_API_KEY"],
    ),
    "perplexity": ProviderPreset(
        name="perplexity",
        label="Perplexity",
        base_url="https://api.perplexity.ai",
        env_vars=["PERPLEXITY_API_KEY"],
    ),
    "cohere": ProviderPreset(
        name="cohere",
        label="Cohere",
        base_url="https://api.cohere.com/compatibility/v1",
        env_vars=["COHERE_API_KEY"],
    ),
    "together": ProviderPreset(
        name="together",
        label="Together",
        base_url="https://api.together.xyz/v1",
        env_vars=["TOGETHER_API_KEY"],
    ),
    "fireworks": ProviderPreset(
        name="fireworks",
        label="Fireworks",
        base_url="https://api.fireworks.ai/inference/v1",
        env_vars=["FIREWORKS_API_KEY"],
    ),
    "groq": ProviderPreset(
        name="groq",
        label="Groq",
        base_url="https://api.groq.com/openai/v1",
        env_vars=["GROQ_API_KEY"],
    ),
    "azure": ProviderPreset(
        name="azure",
        label="Azure OpenAI",
        base_url=None,  # per-user endpoint, stored with the key
        env_vars=["AZURE_OPENAI_API_KEY"],
        auth_style="api-key-header",
        models_path="/openai/deployments?api-version=2024-02-01",
        chat_path="/openai/deployments/{deployment}/chat/completions?api-version=2024-02-01",
        notes="Needs your Azure endpoint + deployment name (stored encrypted with the key).",
    ),
}


def provider_names() -> list[str]:
    """Preset names in display order."""
    return list(PRESETS)


def get_provider(name: str) -> ProviderPreset:
    """Preset for ``name`` (ValueError on an unknown provider)."""
    preset = PRESETS.get(name.lower())
    if preset is None:
        raise ValueError(f"unknown provider: {name!r} (choices: {sorted(PRESETS)})")
    return preset


def _auth_headers(preset: ProviderPreset, key: str | None) -> dict[str, str]:
    """Auth headers for one provider (empty when no key is needed)."""
    if not preset.needs_key or not key:
        return {}
    if preset.auth_style == "api-key-header":
        return {"api-key": key}
    if preset.auth_style == "x-api-key":
        return {"x-api-key": key, "anthropic-version": "2023-06-01"}
    return {"Authorization": f"Bearer {key}"}


def resolve_api_key(
    provider: str, *, fernet: Any | None = None, stored: dict[str, Any] | None = None
) -> str | None:
    """API key for ``provider``: env var first, then the stored key.

    ``stored`` may be a pre-loaded credential-store dict (avoids
    re-reading the file per request); when None the store is read
    from disk. Returns None when no key exists anywhere (Ollama
    returns None by design — it needs no key).
    """
    preset = get_provider(provider)
    for env_var in preset.env_vars:
        value = os.environ.get(env_var)
        if value:
            return value
    if not preset.needs_key:
        return None
    record = None
    if stored is not None:
        record = stored.get("providers", {}).get(provider)
    else:
        try:
            record = load_key(provider, fernet=fernet)
        except ValueError:
            # Locked store (encrypted, no key): no stored key
            # available — env vars (checked above) are the only
            # source. Never crash the gateway on a locked store.
            record = None
    if isinstance(record, dict):
        key = record.get("key")
        return str(key) if key else None
    if isinstance(record, str):
        return record
    return None


def resolve_endpoint(provider: str, *, stored: dict[str, Any] | None = None) -> str | None:
    """Stored endpoint for a per-endpoint provider (Azure)."""
    preset = get_provider(provider)
    if preset.base_url is not None:
        return preset.base_url
    record = None
    if stored is not None:
        record = stored.get("providers", {}).get(provider)
    else:
        try:
            record = load_key(provider)
        except ValueError:
            # Locked store: no stored endpoint available.
            record = None
    if isinstance(record, dict):
        endpoint = record.get("endpoint")
        return str(endpoint) if endpoint else None
    return None


def env_base_url(provider: str) -> str | None:
    """Base-URL override from the environment (``<PROVIDER>_BASE_URL``).

    Lets a user (or a test) point a provider at a local mock or a
    compatible endpoint without touching code. The CLI ``--base-url``
    flag wins over this; both win over the preset URL.
    """
    return os.environ.get(f"{provider.upper()}_BASE_URL") or None


def models_url(
    preset: ProviderPreset,
    *,
    base_url: str | None = None,
    endpoint: str | None = None,
) -> str:
    """Validation URL for a provider (base_url overrides for tests)."""
    base = base_url or env_base_url(preset.name) or endpoint or preset.base_url
    if not base:
        raise ValueError(f"provider {preset.name} needs an endpoint (Azure: set one first)")
    return base.rstrip("/") + preset.models_path


def chat_url(
    preset: ProviderPreset,
    *,
    base_url: str | None = None,
    endpoint: str | None = None,
    deployment: str | None = None,
) -> str:
    """Chat-completions URL for a provider."""
    base = base_url or env_base_url(preset.name) or endpoint or preset.base_url
    if not base:
        raise ValueError(f"provider {preset.name} needs an endpoint (Azure: set one first)")
    path = preset.chat_path
    if "{deployment}" in path:
        if not deployment:
            raise ValueError("Azure OpenAI needs a deployment name (stored with the key)")
        path = path.replace("{deployment}", deployment)
    return base.rstrip("/") + path


def validate_key(
    provider: str,
    key: str | None,
    *,
    base_url: str | None = None,
    endpoint: str | None = None,
    deployment: str | None = None,
    timeout: float = 10.0,
) -> tuple[bool, str]:
    """Cheap key check: GET the provider's models list (10s timeout).

    Returns (True, "ok") on HTTP 200, else (False, reason). Never
    raises for network/HTTP failures — the caller reports the reason
    and asks whether to save anyway. ``base_url`` overrides the
    preset URL (tests point it at a local mock server).
    """
    preset = get_provider(provider)
    try:
        url = models_url(preset, base_url=base_url, endpoint=endpoint)
    except ValueError as exc:
        return False, str(exc)
    headers = _auth_headers(preset, key)
    headers["Accept"] = "application/json"
    request = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read(4096)
            try:
                json.loads(body.decode("utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError):
                pass  # a 200 with a non-JSON body still proves the key works
            return True, "ok"
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            return False, f"key rejected by {preset.label} (HTTP {exc.code})"
        return False, f"{preset.label} returned HTTP {exc.code}"
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return False, f"could not reach {preset.label}: {exc}"
