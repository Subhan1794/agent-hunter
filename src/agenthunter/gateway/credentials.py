"""Local state + credential store (v0.6.0).

Everything the gateway/panel/setup commands keep on disk lives
under the state directory (``~/.config/agent-hunter/``, or
``$XDG_CONFIG_HOME/agent-hunter`` — mode 0700):

- ``credentials.json`` — one entry per provider plus the
  notification settings::

      {"providers": {"openai": {"key": ..., "endpoint": ..., "deployment": ...}},
       "notifications": {"enabled": true, "webhook_url": ..., ...}}

  The file itself is always plain JSON (so a provider list stays
  readable), but every SECRET VALUE (API keys, webhook URLs) is a
  Fernet token once a panel login exists — ciphertext, never the
  plaintext value. Before a login exists the values are plaintext
  JSON with the file at mode 0600. Environment variables always win
  over stored keys at runtime (see ``gateway.providers``).
- ``auth.json`` — panel login (scrypt hash; see ``panel.auth``).
- ``config.yaml``, ``model.json``, ``traces/``, ``learning.jsonl``,
  ``alerts.jsonl`` — gateway/panel state.

No key value is ever logged, printed, or written into config.yaml,
traces, or learning logs. Listing shows only the last 4 chars.
"""

from __future__ import annotations

import getpass
import json
import os
from pathlib import Path
from typing import Any

from agenthunter.gateway.crypto import decrypt_bytes, encrypt_bytes

# Values that look like Fernet tokens (base64url of a 0x80 version
# byte + timestamp — every token starts with "gAAAAA").
_FERNET_TOKEN_PREFIX = "gAAAAA"

# Notification fields whose values are secrets (Fernet tokens when
# a login exists, plaintext before that).
_SECRET_NOTIFICATION_FIELDS = {"webhook_url", "slack_webhook", "discord_webhook"}

PANEL_PASSWORD_ENV_VAR = "AGENT_HUNTER_PANEL_PASSWORD"


def state_dir() -> Path:
    """State directory (XDG-aware, ``~/.config/agent-hunter``)."""
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg) if xdg else Path.home() / ".config"
    return base / "agent-hunter"


def ensure_state_dir() -> Path:
    """Create the state directory with mode 0700 (chmod if needed)."""
    target = state_dir()
    target.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(target, 0o700)
    except OSError:
        pass
    return target


def credentials_path() -> Path:
    return state_dir() / "credentials.json"


def auth_path() -> Path:
    return state_dir() / "auth.json"


def config_path() -> Path:
    return state_dir() / "config.yaml"


def model_path() -> Path:
    return state_dir() / "model.json"


def resolve_model_path() -> Path:
    """Baseline file: ``./model.json`` in the working directory wins.

    The classic agent-hunter layout keeps the baseline next to the
    command (``hunt --baseline model.json``); the gateway writes
    its learned baseline to the state dir. ``learn --status`` /
    ``learn --reset`` look in the CWD first, then the state dir.
    """
    cwd_model = Path.cwd() / "model.json"
    return cwd_model if cwd_model.exists() else model_path()


def traces_dir() -> Path:
    return state_dir() / "traces"


def learning_log_path() -> Path:
    return state_dir() / "learning.jsonl"


def alerts_log_path() -> Path:
    return state_dir() / "alerts.jsonl"


# ----------------------------------------------------------------------
# Per-field encryption helpers
# ----------------------------------------------------------------------
def _is_token(value: Any) -> bool:
    return isinstance(value, str) and value.startswith(_FERNET_TOKEN_PREFIX)


def _encrypt_value(value: str, fernet: Any | None) -> str:
    if fernet is None:
        return value
    return encrypt_bytes(value.encode("utf-8"), fernet)


def _decrypt_value(value: Any, fernet: Any | None) -> str | None:
    """Plaintext value for a stored field, or None when absent.

    A Fernet token with no key reads as None (locked, NOT raised)
    — callers treat that as "unavailable", never as the token
    itself. A WRONG key raises ValueError (from ``decrypt_bytes``).
    """
    if value is None:
        return None
    if not _is_token(value):
        return str(value)
    if fernet is None:
        return None
    return decrypt_bytes(str(value), fernet).decode("utf-8")


# ----------------------------------------------------------------------
# Credential store (providers + notifications, one file)
# ----------------------------------------------------------------------
def _load_store_raw() -> dict[str, Any]:
    path = credentials_path()
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ValueError(f"{path} is not valid JSON") from exc
    if not isinstance(data, dict):
        raise ValueError(f"{path} must contain a JSON object")
    return data


def _save_store_raw(data: dict[str, Any]) -> Path:
    ensure_state_dir()
    target = credentials_path()
    tmp = target.with_name(target.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, target)
    return target


def load_store(fernet: Any | None = None) -> dict[str, Any]:
    """Whole credential store, with secret values DECRYPTED.

    Returns {"providers": {name: {"key": ..., ...}}, "notifications":
    {...}}. A locked (encrypted) value reads as None when no fernet
    is given — the entry stays visible, the secret stays hidden. A
    wrong key raises ValueError.
    """
    raw = _load_store_raw()
    store: dict[str, Any] = {"providers": {}, "notifications": {}}
    for name, record in (raw.get("providers") or {}).items():
        if not isinstance(record, dict):
            continue
        entry: dict[str, Any] = {}
        entry["key"] = _decrypt_value(record.get("key"), fernet)
        for field in ("endpoint", "deployment"):
            if record.get(field) is not None:
                entry[field] = record[field]
        store["providers"][str(name)] = entry
    notifications = raw.get("notifications")
    if isinstance(notifications, dict):
        store["notifications"] = dict(notifications)
        for field in _SECRET_NOTIFICATION_FIELDS:
            if field in store["notifications"]:
                store["notifications"][field] = _decrypt_value(
                    store["notifications"][field], fernet
                )
    return store


def save_key(
    provider: str,
    key: str,
    *,
    endpoint: str | None = None,
    deployment: str | None = None,
    fernet: Any | None = None,
) -> Path:
    """Store (or replace) one provider's key. Never logs the key."""
    raw = _load_store_raw()
    providers = raw.setdefault("providers", {})
    entry: dict[str, Any] = {"key": _encrypt_value(key, fernet)}
    if endpoint:
        entry["endpoint"] = endpoint
    if deployment:
        entry["deployment"] = deployment
    providers[provider] = entry
    return _save_store_raw(raw)


def load_key(provider: str, *, fernet: Any | None = None) -> dict[str, Any] | None:
    """One provider's stored record, key DECRYPTED (None when absent).

    A locked record (encrypted value, no fernet) returns
    {"key": None} — present but unavailable — so callers can tell
    "stored but locked" apart from "never stored" (None). A wrong
    key raises ValueError.
    """
    store = load_store(fernet)
    record = store.get("providers", {}).get(provider)
    return record if isinstance(record, dict) else None


def list_keys(fernet: Any | None = None) -> dict[str, str]:
    """Stored providers → last 4 chars of each key (never the key).

    A locked entry shows "…(locked)" — the value cannot be read
    without the panel password.
    """
    store = load_store(fernet)
    out: dict[str, str] = {}
    for name, record in store.get("providers", {}).items():
        if isinstance(record, dict):
            key = record.get("key")
            if key is None:
                out[str(name)] = "…(locked)"
            elif len(str(key)) >= 4:
                out[str(name)] = "…" + str(key)[-4:]
            else:
                out[str(name)] = "…"
    return out


def remove_key(provider: str, *, fernet: Any | None = None) -> bool:
    """Delete one provider's stored key (False when it was absent)."""
    raw = _load_store_raw()
    providers = raw.get("providers", {})
    if provider not in providers:
        return False
    del providers[provider]
    _save_store_raw(raw)
    return True


def load_notifications(fernet: Any | None = None) -> dict[str, Any]:
    """Notification settings ({} when nothing is stored yet)."""
    return load_store(fernet).get("notifications", {}) or {}


def save_notifications(data: dict[str, Any], *, fernet: Any | None = None) -> Path:
    """Write the notification settings (secret URLs are encrypted)."""
    raw = _load_store_raw()
    stored: dict[str, Any] = {}
    for key, value in data.items():
        if key in _SECRET_NOTIFICATION_FIELDS and isinstance(value, str) and value:
            stored[key] = _encrypt_value(value, fernet)
        else:
            stored[key] = value
    raw["notifications"] = stored
    return _save_store_raw(raw)


def migrate_store_to_encrypted(fernet: Any) -> list[str]:
    """Re-save plaintext secret values as Fernet tokens (login creation).

    Returns the names of the sections migrated ("credentials",
    "notifications"). A value that is already a token is left
    alone; failures raise — the caller prints them and keeps the
    plaintext file.
    """
    raw = _load_store_raw()
    migrated: list[str] = []
    for name, record in (raw.get("providers") or {}).items():
        if isinstance(record, dict) and isinstance(record.get("key"), str):
            if not _is_token(record["key"]):
                record["key"] = _encrypt_value(record["key"], fernet)
                migrated.append("credentials")
    notifications = raw.get("notifications")
    if isinstance(notifications, dict):
        for field in _SECRET_NOTIFICATION_FIELDS:
            value = notifications.get(field)
            if isinstance(value, str) and value and not _is_token(value):
                notifications[field] = _encrypt_value(value, fernet)
                if "notifications" not in migrated:
                    migrated.append("notifications")
    if migrated:
        _save_store_raw(raw)
    return migrated


def try_unlock_fernet() -> Any | None:
    """Unlock the data key for this process (Fernet or None).

    Sources, in order: the ``AGENT_HUNTER_PANEL_PASSWORD``
    environment variable (non-interactive runs, tests), then one
    getpass prompt at the terminal. Returns None when there is no
    panel login yet, the password is wrong, or no password could be
    read (non-interactive stdin) — every None case prints a plain
    one-line explanation; callers then fall back to env vars /
    plaintext stores.
    """
    from agenthunter.gateway.crypto import CRYPTO_AVAILABLE
    from agenthunter.panel.auth import load_auth_record, unlock_data_key

    if not CRYPTO_AVAILABLE:
        print("encryption unavailable (cryptography not installed) — using 0600 files")
        return None
    try:
        record = load_auth_record()
    except ValueError as exc:
        print(f"auth file problem: {exc} — stored keys unavailable")
        return None
    if record is None:
        return None
    password = os.environ.get(PANEL_PASSWORD_ENV_VAR)
    if password:
        fernet = unlock_data_key(password, record)
        if fernet is None:
            print(
                f"wrong panel password in {PANEL_PASSWORD_ENV_VAR} — "
                "stored keys unavailable, using env vars only"
            )
        return fernet
    try:
        password = getpass.getpass("Panel password to unlock stored keys (Enter to skip): ")
    except (EOFError, KeyboardInterrupt, OSError):
        print("unlock skipped — stored keys unavailable, using env vars only")
        return None
    if not password:
        print("unlock skipped — stored keys unavailable, using env vars only")
        return None
    fernet = unlock_data_key(password, record)
    if fernet is None:
        print("wrong panel password — stored keys unavailable, using env vars only")
        return None
    return fernet
