"""`agent-hunter gateway` — one-click cloud gateway (v0.6.0).

Starts the local OpenAI-compatible proxy on 127.0.0.1:8787. The
user's agent points at ``http://127.0.0.1:8787/v1`` once, and all
its LLM traffic then flows through detection, trace logging, and
auto-learning.

Startup unlocks the encrypted credential store with one panel
password prompt (interactive terminals only); without unlocking,
stored keys are unavailable and the gateway falls back to env vars
only — it says so plainly instead of failing silently.
"""

from __future__ import annotations

import sys
from typing import Annotated, Any

import typer

from agenthunter.gateway.credentials import (
    alerts_log_path,
    config_path,
    learning_log_path,
    model_path,
    state_dir,
    traces_dir,
    try_unlock_fernet,
)
from agenthunter.gateway.crypto import CRYPTO_AVAILABLE
from agenthunter.gateway.providers import get_provider, resolve_api_key
from agenthunter.gateway.server import GatewayRuntime, serve_gateway
from agenthunter.utils.config import load_config


def gateway(
    provider: Annotated[
        str | None,
        typer.Option("--provider", "-p", help="Upstream provider (default: from config)."),
    ] = None,
    port: Annotated[
        int | None,
        typer.Option("--port", help="Local port to listen on (default: 8787)."),
    ] = None,
    listen: Annotated[
        str | None,
        typer.Option(
            "--listen",
            help="Bind address (default 127.0.0.1). 0.0.0.0 exposes the gateway on your network.",
        ),
    ] = None,
    upstream_url: Annotated[
        str | None,
        typer.Option(
            "--upstream-url",
            help="Override the upstream base URL (testing against a mock server).",
        ),
    ] = None,
    verbose: Annotated[
        bool,
        typer.Option("--verbose", "-v", help="Show baseline-suppressed alerts in logs."),
    ] = False,
) -> None:
    """Run the one-click gateway (local OpenAI-compatible proxy)."""
    config = load_config(config_path() if config_path().exists() else None)
    gateway_cfg = config.get("gateway", {}) or {}
    chosen = provider or str(gateway_cfg.get("provider") or "openai")
    try:
        preset = get_provider(chosen)
    except ValueError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=2) from exc
    if not preset.gateway_supported:
        typer.echo(
            f"error: {preset.label} does not speak the OpenAI-compatible API — "
            "the gateway stores and validates its key but cannot forward for it. "
            "Use the LiteLLM callback path (docs/integrations) to hunt its traffic.",
            err=True,
        )
        raise typer.Exit(code=2)
    host = listen or str(gateway_cfg.get("host") or "127.0.0.1")
    if host == "0.0.0.0":
        typer.echo(
            "WARNING: binding 0.0.0.0 exposes the gateway on your local network — "
            "anyone on the network can send requests through your API key.",
            err=True,
        )
    if not CRYPTO_AVAILABLE:
        typer.echo(
            "note: 'cryptography' is not installed — stored keys and traces are "
            "kept as 0600 plaintext files, not encrypted. "
            "Run: pip install cryptography",
            err=True,
        )
    fernet = try_unlock_fernet()
    stored: dict[str, Any] = {}
    if fernet is not None:
        try:
            from agenthunter.gateway.credentials import load_store

            stored = load_store(fernet)
        except ValueError:
            stored = {}
    api_key = resolve_api_key(chosen, fernet=fernet, stored=stored or None)
    endpoint = None
    deployment = None
    record = (stored.get("providers", {}) or {}).get(chosen)
    if isinstance(record, dict):
        endpoint = record.get("endpoint")
        deployment = record.get("deployment")
    if preset.needs_key and not api_key:
        typer.echo(
            f"error: no API key for {preset.label} — set "
            f"{preset.env_vars[0] if preset.env_vars else 'the provider env var'} "
            "or run `agent-hunter setup` to store one.",
            err=True,
        )
        raise typer.Exit(code=2)
    if preset.base_url is None and not endpoint and upstream_url is None:
        typer.echo(
            "error: Azure OpenAI needs an endpoint — run `agent-hunter setup` "
            "and enter your Azure endpoint + deployment name.",
            err=True,
        )
        raise typer.Exit(code=2)
    # Gateway mode enables auto-learning + adaptive budget unless the
    # user turned them off in config (plain `hunt` stays deterministic).
    learning_cfg = config.setdefault("learning", {})
    learning_cfg.setdefault("auto", True)
    learning_cfg.setdefault("adaptive_budget", True)
    runtime = GatewayRuntime(
        provider=chosen,
        preset=preset,
        api_key=api_key,
        config=config,
        baseline_path=model_path(),
        traces_dir=traces_dir(),
        learning_log=learning_log_path(),
        alerts_log=alerts_log_path(),
        fernet=fernet,
        base_url=upstream_url,
        endpoint=endpoint,
        deployment=deployment,
        verbose=verbose,
    )
    chosen_port = port or int(gateway_cfg.get("port") or 8787)
    server = serve_gateway(runtime, host, chosen_port)
    typer.echo(f"agent-hunter gateway  provider={preset.label}  listening on http://{host}:{chosen_port}")
    typer.echo(f"  point your agent at:  {host}:{chosen_port}  (base URL http://{host}:{chosen_port}/v1)")
    typer.echo(f"  health: http://{host}:{chosen_port}/healthz   traces: {traces_dir()}")
    typer.echo(f"  state dir: {state_dir()}   (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        typer.echo("\ngateway stopped.")
        sys.exit(0)
