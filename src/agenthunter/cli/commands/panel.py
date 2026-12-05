"""`agent-hunter panel` — live control panel (v0.6.0).

Serves the graphical panel on 127.0.0.1:8081 (every page behind a
scrypt login; /login is the only public route).

First run creates the login: username + password (getpass, typed
twice, min 8 chars). The password also unlocks the encrypted data
stores for the process; when run non-interactively the panel still
serves, but encrypted data shows as locked.
"""

from __future__ import annotations

import getpass
import sys
from typing import Annotated, Any

import typer

from agenthunter.gateway.credentials import (
    auth_path,
    migrate_store_to_encrypted,
)
from agenthunter.gateway.crypto import CRYPTO_AVAILABLE
from agenthunter.panel.auth import (
    MIN_PASSWORD_LENGTH,
    create_auth_record,
    load_auth_record,
    save_auth_record,
    unlock_data_key,
)
from agenthunter.panel.server import PanelRuntime, serve_panel
from agenthunter.utils.config import load_config


def _create_login_interactive() -> Any | None:
    """First-run login creation at the terminal.

    Returns the unlocked data-key Fernet (or None when no login
    was created / the terminal is not interactive).
    """
    if not sys.stdin.isatty():
        typer.echo(
            "no panel login exists yet — run `agent-hunter panel` in a terminal "
            "to create one, or open http://127.0.0.1:8081/login in a browser.",
            err=True,
        )
        return None
    typer.echo("First run — create the panel login (username + password, min 8 chars).")
    username = input("Panel username: ").strip() or "admin"
    while True:
        try:
            password = getpass.getpass("Panel password (hidden): ")
        except (EOFError, KeyboardInterrupt):
            typer.echo("aborted — no login created", err=True)
            return None
        if len(password) < MIN_PASSWORD_LENGTH:
            typer.echo(f"password must be at least {MIN_PASSWORD_LENGTH} characters", err=True)
            continue
        confirm = getpass.getpass("Panel password again: ")
        if password != confirm:
            typer.echo("passwords do not match — try again", err=True)
            continue
        break
    record = create_auth_record(username, password)
    save_auth_record(record)
    typer.echo(f"panel login created for {username} (scrypt hash in {auth_path()})")
    fernet = unlock_data_key(password, record)
    if fernet is not None:
        try:
            migrated = migrate_store_to_encrypted(fernet)
            if migrated:
                typer.echo(f"encrypted plaintext stores: {', '.join(migrated)}")
        except OSError as exc:
            typer.echo(f"note: could not encrypt existing stores: {exc}", err=True)
    return fernet


def panel(
    port: Annotated[
        int | None,
        typer.Option("--port", help="Local port to listen on (default: 8081)."),
    ] = None,
    listen: Annotated[
        str | None,
        typer.Option("--listen", help="Bind address (default 127.0.0.1)."),
    ] = None,
    gateway_port: Annotated[
        int,
        typer.Option("--gateway-port", help="Gateway port shown on the overview page."),
    ] = 8787,
) -> None:
    """Serve the live control panel (login required)."""
    config = load_config()
    panel_cfg = config.get("panel", {}) or {}
    host = listen or str(panel_cfg.get("host") or "127.0.0.1")
    chosen_port = port or int(panel_cfg.get("port") or 8081)
    if host == "0.0.0.0":
        typer.echo(
            "WARNING: binding 0.0.0.0 exposes the panel on your local network — "
            "anyone on the network can reach the login page.",
            err=True,
        )
    if not CRYPTO_AVAILABLE:
        typer.echo(
            "note: 'cryptography' is not installed — the panel login cannot be "
            "created and stored keys/traces are kept as 0600 plaintext files. "
            "Run: pip install cryptography",
            err=True,
        )
        raise typer.Exit(code=2)
    try:
        record = load_auth_record()
    except ValueError as exc:
        typer.echo(f"error: auth file is corrupt: {exc}", err=True)
        raise typer.Exit(code=2) from exc
    fernet = None
    if record is None:
        fernet = _create_login_interactive()
        record = load_auth_record()
    elif sys.stdin.isatty():
        try:
            password = getpass.getpass(
                "Panel password to unlock encrypted stores (Enter to run locked): "
            )
        except (EOFError, KeyboardInterrupt):
            password = ""
        if password:
            fernet = unlock_data_key(password, record)
            if fernet is None:
                typer.echo("wrong password — panel runs LOCKED (encrypted data hidden)", err=True)
            else:
                try:
                    migrated = migrate_store_to_encrypted(fernet)
                    if migrated:
                        typer.echo(f"encrypted plaintext stores: {', '.join(migrated)}")
                except OSError as exc:
                    typer.echo(f"note: could not encrypt existing stores: {exc}", err=True)
    else:
        typer.echo("non-interactive run — panel runs LOCKED (encrypted data hidden)", err=True)
    runtime = PanelRuntime(
        host=host,
        port=chosen_port,
        gateway_host="127.0.0.1",
        gateway_port=gateway_port,
        fernet=fernet,
    )
    runtime.auth_record = record
    server = serve_panel(runtime, host, chosen_port)
    typer.echo(f"agent-hunter panel  listening on http://{host}:{chosen_port}")
    typer.echo("  all pages require login — /login is the only public route")
    typer.echo("  (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        typer.echo("\npanel stopped.")
        sys.exit(0)
