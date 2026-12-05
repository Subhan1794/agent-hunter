"""Panel login: scrypt password hashing + session cookies (v0.6.0).

The login password does two jobs, kept separate so a password
change does not re-encrypt every data file:

- **authentication**: ``hashlib.scrypt`` (stdlib) over the password
  + a per-user salt, stored in ``auth.json`` (mode 0600). Only the
  hash is stored — never the password.
- **encryption**: a random 32-byte **data key** encrypts all data
  files (see ``gateway.crypto``). The data key is stored in
  ``auth.json`` encrypted with a password-derived key
  (PBKDF2-HMAC-SHA256 + a stored salt). Changing the password
  re-encrypts only the data key; the data files are untouched.

Sessions are server-side: a random token in an HttpOnly,
SameSite=Lax cookie (12h expiry), mapped in memory to the
username. A wrong password yields one generic error — no user
enumeration (the panel has a single user; the error never says
whether the username or the password was wrong).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from pathlib import Path
from typing import Any

from agenthunter.gateway.credentials import auth_path
from agenthunter.gateway.crypto import (
    CRYPTO_AVAILABLE,
    decrypt_bytes,
    derive_password_key,
    encrypt_bytes,
    make_fernet,
    new_data_key,
)

MIN_PASSWORD_LENGTH = 8
SESSION_TTL_SECONDS = 12 * 60 * 60


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("utf-8")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text.encode("utf-8"))


def hash_password(password: str, salt: bytes) -> bytes:
    """scrypt hash of ``password`` under ``salt`` (stdlib only)."""
    return hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32
    )


def create_auth_record(username: str, password: str) -> dict[str, Any]:
    """New auth record for a first-run login (password >= 8 chars).

    Generates the random data key and stores it encrypted under the
    password-derived key. Raises ValueError on a short password.
    """
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(
            f"password must be at least {MIN_PASSWORD_LENGTH} characters"
        )
    if not CRYPTO_AVAILABLE:
        raise RuntimeError(
            "cryptography is not installed — cannot create an encrypted login "
            "(install the cryptography package first)"
        )
    scrypt_salt = os.urandom(16)
    kdf_salt = os.urandom(16)
    data_key = new_data_key()
    password_key = derive_password_key(password, kdf_salt)
    fernet = make_fernet(password_key)
    return {
        "username": username,
        "scrypt_salt": _b64(scrypt_salt),
        "scrypt_hash": _b64(hash_password(password, scrypt_salt)),
        "kdf_salt": _b64(kdf_salt),
        "data_key_enc": encrypt_bytes(data_key, fernet),
    }


def verify_password(password: str, record: dict[str, Any]) -> bool:
    """True when ``password`` matches the stored scrypt hash."""
    try:
        salt = _unb64(str(record["scrypt_salt"]))
        expected = _unb64(str(record["scrypt_hash"]))
    except (KeyError, ValueError, TypeError):
        return False
    return hmac.compare_digest(hash_password(password, salt), expected)


def unlock_data_key(password: str, record: dict[str, Any]) -> Any | None:
    """Fernet instance for the data key, or None on a bad password.

    Returns None (never raises) when the password is wrong, the
    record is malformed, or cryptography is unavailable.
    """
    if not CRYPTO_AVAILABLE:
        return None
    try:
        kdf_salt = _unb64(str(record["kdf_salt"]))
        token = str(record["data_key_enc"])
    except (KeyError, ValueError, TypeError):
        return None
    try:
        password_key = derive_password_key(password, kdf_salt)
        data_key = decrypt_bytes(token, make_fernet(password_key))
        return make_fernet(data_key)
    except (ValueError, RuntimeError):
        return None


def change_password(
    record: dict[str, Any], old_password: str, new_password: str
) -> dict[str, Any]:
    """Re-encrypt the SAME data key under a new password.

    Verifies the old password first; raises ValueError on a wrong
    old password or a short new password. Data files are untouched.
    """
    if not verify_password(old_password, record):
        raise ValueError("current password is incorrect")
    if len(new_password) < MIN_PASSWORD_LENGTH:
        raise ValueError(
            f"new password must be at least {MIN_PASSWORD_LENGTH} characters"
        )
    if not CRYPTO_AVAILABLE:
        raise RuntimeError("cryptography is not installed — cannot re-encrypt")
    # Recover the raw data key bytes with the old password, then wrap
    # them under the new password key (fresh kdf salt). The data key
    # itself never changes, so the data files are untouched.
    password_key = derive_password_key(old_password, _unb64(str(record["kdf_salt"])))
    data_key = decrypt_bytes(str(record["data_key_enc"]), make_fernet(password_key))
    new_record = dict(record)
    new_scrypt_salt = os.urandom(16)
    new_record["scrypt_salt"] = _b64(new_scrypt_salt)
    new_record["scrypt_hash"] = _b64(hash_password(new_password, new_scrypt_salt))
    new_kdf_salt = os.urandom(16)
    new_record["kdf_salt"] = _b64(new_kdf_salt)
    new_record["data_key_enc"] = encrypt_bytes(
        data_key, make_fernet(derive_password_key(new_password, new_kdf_salt))
    )
    return new_record


def load_auth_record(path: str | Path | None = None) -> dict[str, Any] | None:
    """Auth record from disk (None when no login exists yet)."""
    target = Path(path) if path is not None else auth_path()
    if not target.exists():
        return None
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ValueError(f"auth file {target} is corrupt") from exc
    if not isinstance(data, dict) or "username" not in data:
        raise ValueError(f"auth file {target} is corrupt")
    return data


def save_auth_record(record: dict[str, Any], path: str | Path | None = None) -> Path:
    """Write the auth record (mode 0600, atomic)."""
    target = Path(path) if path is not None else auth_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(target.name + ".tmp")
    tmp.write_text(json.dumps(record, indent=2, sort_keys=True), encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, target)
    return target


class SessionStore:
    """In-memory session tokens (one panel process, 12h expiry)."""

    def __init__(self) -> None:
        self._sessions: dict[str, tuple[str, float]] = {}

    def create(self, username: str) -> str:
        token = secrets.token_urlsafe(32)
        self._sessions[token] = (username, time.time() + SESSION_TTL_SECONDS)
        return token

    def lookup(self, token: str | None) -> str | None:
        if not token:
            return None
        entry = self._sessions.get(token)
        if entry is None:
            return None
        username, expires = entry
        if time.time() > expires:
            del self._sessions[token]
            return None
        return username

    def revoke(self, token: str | None) -> None:
        if token:
            self._sessions.pop(token, None)
