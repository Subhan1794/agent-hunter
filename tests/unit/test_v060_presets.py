"""v0.6.0 provider presets tests.

Real v0.6.0 interface (``agenthunter.gateway.providers``):

* ``PRESETS`` maps provider names to ``ProviderPreset`` dataclasses
  with ``base_url`` (None for Azure — a per-user endpoint) and
  ``env_vars`` (the env vars that may carry the key, first set wins).
* ``agent-hunter gateway --provider NAME`` with no key anywhere
  (no env var, no stored credential) fails BEFORE serving with a
  clear error naming the env var that carries the key (exit code 2).
* Claude is key-stored + validated but NOT gateway-forwarded
  (``gateway_supported=False``); Ollama needs no key.
"""

from __future__ import annotations

import pytest
from typer.testing import CliRunner

from agenthunter.gateway.providers import PRESETS, get_provider
from tests.v060_helpers import local_cli_app, tmp_state

runner = CliRunner()

# (provider, expected base URL, env var that must be accepted)
EXPECTED_PRESETS: dict[str, tuple[str | None, str | None]] = {
    "openai": ("https://api.openai.com/v1", "OPENAI_API_KEY"),
    "gemini": ("https://generativelanguage.googleapis.com/v1beta/openai", "GEMINI_API_KEY"),
    "grok": ("https://api.x.ai/v1", "XAI_API_KEY"),
    "deepseek": ("https://api.deepseek.com/v1", "DEEPSEEK_API_KEY"),
    "openrouter": ("https://openrouter.ai/api/v1", "OPENROUTER_API_KEY"),
    "ollama": ("http://localhost:11434/v1", None),
    "azure": (None, "AZURE_OPENAI_API_KEY"),
    "claude": ("https://api.anthropic.com", "ANTHROPIC_API_KEY"),
}


@pytest.mark.parametrize("provider", sorted(EXPECTED_PRESETS))
def test_preset_resolves_to_expected_base_url(provider: str) -> None:
    """Each preset resolves to its provider's OpenAI-compatible URL."""
    expected, _ = EXPECTED_PRESETS[provider]
    preset = PRESETS[provider]
    assert preset.base_url == expected, (
        f"{provider} base URL {preset.base_url!r} != {expected!r}"
    )


@pytest.mark.parametrize("provider", sorted(EXPECTED_PRESETS))
def test_preset_names_key_env_var(provider: str) -> None:
    """Each keyed preset accepts the env var that carries its API key."""
    _, expected_env = EXPECTED_PRESETS[provider]
    preset = PRESETS[provider]
    if expected_env is None:
        assert preset.env_vars == [] and preset.needs_key is False, (
            f"{provider} needs no key, but preset says {preset.env_vars!r}"
        )
    else:
        assert expected_env in preset.env_vars, (
            f"{provider} must accept {expected_env}; env_vars={preset.env_vars!r}"
        )


def test_preset_claude_not_gateway_forwarded() -> None:
    """Claude keys are stored + validated, but the gateway never forwards for it."""
    preset = get_provider("claude")
    assert preset.gateway_supported is False
    assert preset.auth_style == "x-api-key"


def test_preset_unknown_provider_raises() -> None:
    """An unknown provider name is rejected with the choices listed."""
    with pytest.raises(ValueError, match="unknown provider"):
        get_provider("not-a-provider")


@pytest.mark.parametrize("provider", ["openai", "gemini", "grok", "deepseek", "openrouter"])
def test_gateway_missing_key_errors_before_serving(
    provider: str, tmp_path, monkeypatch
) -> None:
    """No key anywhere → exit 2 with an error naming the env var, no server."""
    tmp_state(monkeypatch, tmp_path)
    _, env_var = EXPECTED_PRESETS[provider]
    assert env_var is not None
    for var in ("OPENAI_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY", "GROK_API_KEY",
                "XAI_API_KEY", "DEEPSEEK_API_KEY", "OPENROUTER_API_KEY"):
        monkeypatch.delenv(var, raising=False)
    out = runner.invoke(local_cli_app(), ["gateway", "--provider", provider, "--port", "18790"])
    assert out.exit_code == 2, f"gateway should exit 2 on a missing key: {out.output!r}"
    # The error names the first accepted env var for the provider.
    from agenthunter.gateway.providers import PRESETS as _PRESETS

    assert any(var in out.output for var in _PRESETS[provider].env_vars), (
        f"missing-key error should name one of {_PRESETS[provider].env_vars}; "
        f"got: {out.output!r}"
    )
    assert "listening on" not in out.output


def test_gateway_unknown_provider_errors(tmp_path, monkeypatch) -> None:
    """An unknown --provider is rejected with a clear error."""
    tmp_state(monkeypatch, tmp_path)
    out = runner.invoke(
        local_cli_app(), ["gateway", "--provider", "not-a-provider", "--port", "18791"]
    )
    assert out.exit_code == 2
    assert "not-a-provider" in out.output


def test_gateway_claude_refused(tmp_path, monkeypatch) -> None:
    """Claude cannot be a gateway provider (Anthropic Messages API)."""
    tmp_state(monkeypatch, tmp_path)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")
    out = runner.invoke(
        local_cli_app(), ["gateway", "--provider", "claude", "--port", "18792"]
    )
    assert out.exit_code == 2
    assert "does not speak the OpenAI-compatible API" in out.output
