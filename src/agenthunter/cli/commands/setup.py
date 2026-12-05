"""`agent-hunter setup` — interactive first-run wizard (v0.6.0).

One integration, then all traffic flows through the gateway:

1. pick a provider (15 presets);
2. enter the API key (getpass, never echoed, never a CLI argument
   — a key on the command line leaks into shell history and the
   process list) — or use the provider's standard env var when it
   is already set;
3. the key is VALIDATED with a cheap GET <base>/models call (10s)
   and the result is reported BEFORE saving; a failed validation
   asks whether to save anyway or re-enter — a dead key is never
   silently saved as good;
4. the key is stored encrypted in ``~/.config/agent-hunter/
   credentials.json`` (mode 0600; Fernet once a panel login
   exists). Env vars always win over the stored key at runtime.

Also: ``setup --list`` (stored providers, names + last 4 chars
only), ``setup --remove-provider X``, ``setup --reset-login``
(redo the panel login), and baseline seeding from the bundled
healthy fixtures when no baseline exists yet.
"""

from __future__ import annotations

import getpass
import importlib.resources
import os
from pathlib import Path
from typing import Annotated, Any

import typer
import yaml

from agenthunter.gateway.credentials import (
    PANEL_PASSWORD_ENV_VAR,
    auth_path,
    config_path,
    credentials_path,
    list_keys,
    load_store,
    migrate_store_to_encrypted,
    model_path,
    remove_key,
    save_key,
    try_unlock_fernet,
)
from agenthunter.gateway.crypto import CRYPTO_AVAILABLE
from agenthunter.gateway.providers import (
    PRESETS,
    get_provider,
    provider_names,
    validate_key,
)
from agenthunter.panel.auth import (
    MIN_PASSWORD_LENGTH,
    create_auth_record,
    load_auth_record,
    save_auth_record,
    unlock_data_key,
)

FRAMEWORKS = ("generic", "litellm", "mcp", "langchain", "other")

_INTEGRATION_LINES = {
    "generic": (
        'OpenAI SDK:  OpenAI(base_url="http://127.0.0.1:{port}/v1", api_key="not-needed")\n'
        "  (the gateway uses YOUR stored key — the client key value is ignored)"
    ),
    "litellm": (
        'litellm.completion(model="openai/<model>", api_base="http://127.0.0.1:{port}/v1", '
        'api_key="not-needed")\n'
        "  (or set OPENAI_API_BASE=http://127.0.0.1:{port}/v1 once and keep your code unchanged)"
    ),
    "mcp": (
        "Point your agent's model config at the gateway base URL "
        "http://127.0.0.1:{port}/v1 (api key: any non-empty value — the gateway "
        "uses your stored key). MCP traffic still flows through the MCP proxy adapter."
    ),
    "langchain": (
        'ChatOpenAI(base_url="http://127.0.0.1:{port}/v1", api_key="not-needed")\n'
        "  (or set OPENAI_API_BASE=http://127.0.0.1:{port}/v1 in the environment)"
    ),
    "other": (
        'Generic HTTP:  curl http://127.0.0.1:{port}/v1/chat/completions '
        '-H "Content-Type: application/json" '
        '-H "Authorization: Bearer not-needed" '
        "-d '{\"model\": \"<model>\", "
        "\"messages\": [{\"role\": \"user\", \"content\": \"hello\"}]}'"
    ),
}


def _choose(prompt: str, choices: list[str], default: int) -> str:
    for index, choice in enumerate(choices, start=1):
        typer.echo(f"  {index}. {choice}")
    answer = input(f"{prompt} [{default}]: ").strip()
    if not answer:
        return choices[default - 1]
    try:
        picked = int(answer)
        if 1 <= picked <= len(choices):
            return choices[picked - 1]
    except ValueError:
        lowered = answer.lower()
        for choice in choices:
            if choice.lower() == lowered:
                return choice
    typer.echo("  (invalid choice — using the default)")
    return choices[default - 1]


def _ask_yes_no(prompt: str, default: bool) -> bool:
    hint = "Y/n" if default else "y/N"
    answer = input(f"{prompt} [{hint}]: ").strip().lower()
    if not answer:
        return default
    return answer in ("y", "yes")


def _write_config(provider: str, port: int) -> Path:
    target = config_path()
    existing: dict[str, Any] = {}
    if target.exists():
        try:
            loaded = yaml.safe_load(target.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                existing = loaded
        except yaml.YAMLError:
            existing = {}
    existing.setdefault("gateway", {})["provider"] = provider
    existing["gateway"]["port"] = port
    existing.setdefault("learning", {})["auto"] = True
    existing["learning"]["adaptive_budget"] = True
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(yaml.safe_dump(existing, sort_keys=False), encoding="utf-8")
    return target


def _seed_baseline(fernet: Any | None, *, yes: bool) -> None:
    if model_path().exists():
        return
    if not yes and not _ask_yes_no(
        "No baseline yet — seed one from the bundled healthy fixtures?", True
    ):
        typer.echo("  (no baseline seeded — the gateway will learn one as clean traffic flows)")
        return
    try:
        seed = importlib.resources.files("agenthunter.data").joinpath("seed_healthy.jsonl")
        from agenthunter.adapters.jsonl_adapter import JsonlAdapter
        from agenthunter.engine.baseline import Baseline

        lines = seed.read_text(encoding="utf-8").splitlines()
        events = list(JsonlAdapter().parse({"lines": lines}))
        baseline = Baseline().update(events)
        baseline.save(model_path(), key=fernet)
        typer.echo(f"  seeded baseline from bundled healthy fixtures ({len(events)} events)")
    except (OSError, ValueError) as exc:
        typer.echo(f"  (could not seed a baseline: {exc} — the gateway will learn one instead)")


def _create_panel_login(fernet: Any | None, *, yes: bool) -> Any | None:
    """Offer to create the panel login (first run); returns the Fernet or None."""
    if load_auth_record() is not None:
        return fernet
    if not CRYPTO_AVAILABLE:
        typer.echo(
            "  (panel login needs the 'cryptography' package — "
            "run: pip install cryptography, then `agent-hunter panel`)"
        )
        return fernet
    if yes:
        # Non-interactive: the panel password in the environment
        # creates the login up front (username "admin"), so a key
        # saved later in this run is stored ENCRYPTED. Without the
        # env var there is nothing to create from — the panel asks
        # on first run instead.
        env_password = os.environ.get(PANEL_PASSWORD_ENV_VAR)
        if env_password:
            if len(env_password) < MIN_PASSWORD_LENGTH:
                typer.echo(
                    f"  (AGENT_HUNTER_PANEL_PASSWORD is shorter than "
                    f"{MIN_PASSWORD_LENGTH} chars — no panel login created)"
                )
            else:
                record = create_auth_record("admin", env_password)
                save_auth_record(record)
                typer.echo(
                    "  panel login created for admin from "
                    "AGENT_HUNTER_PANEL_PASSWORD (scrypt hash in auth.json)"
                )
                new_fernet = unlock_data_key(env_password, record)
                if new_fernet is not None:
                    try:
                        migrated = migrate_store_to_encrypted(new_fernet)
                        if migrated:
                            typer.echo(
                                f"  existing plaintext stores encrypted: {', '.join(migrated)}"
                            )
                    except OSError as exc:
                        typer.echo(
                            f"  (could not encrypt existing stores: {exc} — "
                            "they stay 0600 plaintext)"
                        )
                return new_fernet
        typer.echo(
            "  (non-interactive run — no panel login created; `agent-hunter panel` will ask)"
        )
        return fernet
    if not _ask_yes_no("Create a panel login (username + password) now?", True):
        typer.echo("  (no panel login created — `agent-hunter panel` will ask on first run)")
        return fernet
    username = input("Panel username: ").strip() or "admin"
    while True:
        password = getpass.getpass("Panel password (min 8 chars, hidden): ")
        if len(password) < MIN_PASSWORD_LENGTH:
            typer.echo(f"  password must be at least {MIN_PASSWORD_LENGTH} characters")
            continue
        confirm = getpass.getpass("Panel password again: ")
        if password != confirm:
            typer.echo("  passwords do not match — try again")
            continue
        break
    record = create_auth_record(username, password)
    save_auth_record(record)
    typer.echo(f"  panel login created for {username} (scrypt hash stored in auth.json)")
    new_fernet = unlock_data_key(password, record)
    if new_fernet is not None:
        try:
            migrated = migrate_store_to_encrypted(new_fernet)
            if migrated:
                typer.echo(f"  existing plaintext stores encrypted: {', '.join(migrated)}")
        except OSError as exc:
            typer.echo(f"  (could not encrypt existing stores: {exc} — they stay 0600 plaintext)")
    return new_fernet


def _prompt_key(
    provider: str, *, yes: bool
) -> tuple[str | None, str | None, str | None]:
    """Get + validate the key. Returns (key, endpoint, deployment)."""
    preset = get_provider(provider)
    if not preset.needs_key:
        ok, reason = validate_key(provider, None)
        typer.echo(f"  {preset.label}: {reason if not ok else 'reachable (no key needed)'}")
        return None, None, None
    env_value = None
    env_name = None
    for candidate in preset.env_vars:
        if os.environ.get(candidate):
            env_value = os.environ[candidate]
            env_name = candidate
            break
    endpoint = None
    deployment = None
    if preset.base_url is None:
        # Azure: per-user endpoint + deployment name.
        endpoint = input("Azure endpoint (e.g. https://<name>.openai.azure.com): ").strip()
        deployment = input("Azure deployment name: ").strip()
    if env_value is not None:
        typer.echo(f"  using {env_name} from the environment")
        key = env_value
    elif yes:
        typer.echo(
            "  (non-interactive run and no key in the environment — "
            "run setup interactively to store a key, or set "
            f"{preset.env_vars[0]})"
        )
        return None, endpoint, deployment
    else:
        key = getpass.getpass(f"API key for {preset.label} (hidden, never stored in plain text): ")
        if not key:
            typer.echo("  (no key entered — skipping key storage)")
            return None, endpoint, deployment
    ok, reason = validate_key(
        provider, key, endpoint=endpoint, deployment=deployment
    )
    if ok:
        typer.echo(f"  key validated OK against {preset.label}")
        return key, endpoint, deployment
    typer.echo(f"  key validation FAILED: {reason}")
    if yes:
        typer.echo("  (non-interactive run — saving the key anyway; re-run setup to replace it)")
        return key, endpoint, deployment
    while True:
        choice = input("  [s]ave anyway / [r]e-enter / [a]bort: ").strip().lower()
        if choice == "s":
            return key, endpoint, deployment
        if choice == "r":
            key = getpass.getpass(f"API key for {preset.label} (hidden): ")
            if not key:
                return None, endpoint, deployment
            ok, reason = validate_key(
                provider, key, endpoint=endpoint, deployment=deployment
            )
            if ok:
                typer.echo(f"  key validated OK against {preset.label}")
                return key, endpoint, deployment
            typer.echo(f"  key validation FAILED: {reason}")
            continue
        typer.echo("  (aborted — nothing saved)")
        return None, endpoint, deployment


def setup(
    provider: Annotated[
        str | None,
        typer.Option("--provider", "-p", help="Provider to set up."),
    ] = None,
    port: Annotated[
        int | None,
        typer.Option("--port", help="Gateway port (default 8787)."),
    ] = None,
    framework: Annotated[
        str | None,
        typer.Option("--framework", help="Your agent framework (affects printed instructions)."),
    ] = None,
    yes: Annotated[
        bool,
        typer.Option("--yes", "-y", help="Non-interactive: accept defaults, never prompt."),
    ] = False,
    list_providers: Annotated[
        bool,
        typer.Option("--list", help="Show which providers have a stored key (names only)."),
    ] = False,
    remove_provider: Annotated[
        str | None,
        typer.Option("--remove-provider", help="Delete a stored provider key."),
    ] = None,
    reset_login: Annotated[
        bool,
        typer.Option("--reset-login", help="Delete the panel login (redo credentials)."),
    ] = False,
) -> None:
    """First-run wizard: provider + key + gateway config in one go."""
    # -- subcommands ------------------------------------------------------
    if list_providers:
        fernet = try_unlock_fernet()
        try:
            stored = list_keys(fernet)
        except ValueError:
            typer.echo("credential store is locked (encrypted) — wrong panel password?", err=True)
            raise typer.Exit(code=2)
        if not stored:
            typer.echo("no provider keys stored yet — run `agent-hunter setup` to add one")
        else:
            typer.echo("stored provider keys (names only — values are never shown):")
            for name, last4 in sorted(stored.items()):
                typer.echo(f"  {name}: …{last4}")
        return
    if remove_provider is not None:
        fernet = try_unlock_fernet()
        try:
            present = load_store(fernet).get("providers", {})
        except ValueError:
            typer.echo("credential store is locked (encrypted) — wrong panel password?", err=True)
            raise typer.Exit(code=2)
        if remove_provider not in present:
            typer.echo(f"no stored key for {remove_provider!r}")
            return
        if not yes and not _ask_yes_no(f"Delete the stored key for {remove_provider}?", False):
            typer.echo("  (kept)")
            return
        remove_key(remove_provider, fernet=fernet)
        typer.echo(f"deleted the stored key for {remove_provider}")
        return
    if reset_login:
        auth_file = auth_path()
        if not auth_file.exists():
            typer.echo("no panel login exists yet — nothing to reset")
            return
        if not yes and not _ask_yes_no("Delete the panel login (username + password)?", False):
            typer.echo("  (kept)")
            return
        auth_file.unlink()
        typer.echo("panel login deleted — the next `agent-hunter panel` run will create a new one")
        return

    # -- wizard -----------------------------------------------------------
    typer.echo("agent-hunter setup — one integration, then all traffic flows through detection")
    if provider is None:
        if yes:
            provider = "openai"
        else:
            typer.echo("Provider:")
            labels = [f"{name} — {PRESETS[name].label}" for name in provider_names()]
            picked = _choose("Provider", labels, 1)
            provider = picked.split(" — ")[0]
    try:
        preset = get_provider(provider)
    except ValueError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=2) from exc
    if not preset.gateway_supported:
        typer.echo(
            f"note: {preset.label} uses the Anthropic Messages API — the gateway "
            "stores and validates this key but cannot forward for it. "
            "Use the LiteLLM callback path (docs/integrations) to hunt its traffic."
        )
    chosen_port = port or 8787
    if framework is None:
        framework = "generic" if yes else _choose("Agent framework", list(FRAMEWORKS), 1)
    if framework not in FRAMEWORKS:
        typer.echo(f"error: unknown framework {framework!r} (choices: {FRAMEWORKS})", err=True)
        raise typer.Exit(code=2)

    fernet = try_unlock_fernet()
    if yes:
        # --yes: create the panel login from the env var FIRST, so
        # the key below is stored encrypted (interactive keeps the
        # key → seed → login order).
        fernet = _create_panel_login(fernet, yes=yes)
    key, endpoint, deployment = _prompt_key(provider, yes=yes)
    if key is not None:
        try:
            save_key(provider, key, endpoint=endpoint, deployment=deployment, fernet=fernet)
        except ValueError:
            typer.echo(
                "  credential store is locked (encrypted) and the panel password "
                "was not entered — the key was NOT saved. Re-run setup and "
                "enter the panel password to unlock it."
            )
            key = None
        else:
            typer.echo(
                f"  key stored encrypted for {preset.label} "
                f"({credentials_path()})"
                if fernet is not None
                else f"  key stored (0600) for {preset.label} ({credentials_path()})"
            )
    config_file = _write_config(provider, chosen_port)
    typer.echo(f"  config written: {config_file} (provider={provider}, port={chosen_port})")
    _seed_baseline(fernet, yes=yes)
    if not yes:
        # Interactive: the login question comes last (key → seed →
        # login). In --yes mode the login was already created up
        # front from the env var (or skipped) — no second ask.
        fernet = _create_panel_login(fernet, yes=yes)

    typer.echo()
    typer.echo("Done — 3 steps to use it:")
    key_status = (
        "stored encrypted for " + preset.label
        if key
        else "NOT stored — set "
        + (preset.env_vars[0] if preset.env_vars else "the provider env var")
        + " or re-run setup"
    )
    typer.echo(f"  1. Key: {key_status}")
    typer.echo(f"  2. Start:  agent-hunter gateway --provider {provider} --port {chosen_port}")
    typer.echo(
        "  3. Test:   curl "
        f"http://127.0.0.1:{chosen_port}/v1/chat/completions "
        '-H "Content-Type: application/json" '
        "-d '{\"model\": \"<model>\", "
        "\"messages\": [{\"role\": \"user\", \"content\": \"hello\"}]}'"
    )
    typer.echo()
    typer.echo("One-line integration for your framework:")
    typer.echo("  " + _INTEGRATION_LINES[framework].format(port=chosen_port))
    typer.echo()
    typer.echo("Control panel: agent-hunter panel   (http://127.0.0.1:8081, login required)")
    typer.echo("Mind status:   agent-hunter learn --status")
