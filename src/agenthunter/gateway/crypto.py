"""Encryption at rest for Agent Hunter state (v0.6.0).

All secrets and sensitive state live under the state directory
(``~/.config/agent-hunter/``) and are encrypted with Fernet
(AES-128-CBC + HMAC-SHA256, from the ``cryptography`` package —
a well-tested library; nothing here home-rolls a cipher).

Key hierarchy (so a password change does not re-encrypt every file):

- a random 32-byte **data key** is generated once and encrypts all
  data files (credentials, notifications, traces, baselines);
- the data key itself is stored in ``auth.json``, encrypted with a
  **password key** derived from the login password via
  PBKDF2-HMAC-SHA256 (600k iterations) + a stored salt.

Files are stored as envelopes: ``{"format":
"agent-hunter-encrypted", "data": "<fernet token>"}``. A file
without the envelope is plaintext (the pre-encryption layout, and
the layout used when ``cryptography`` is unavailable — in that case
files stay 0600 and the gap is reported honestly, never faked).

Nothing in this module ever logs a key, a password, or plaintext
secrets.
"""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
from typing import Any, cast

try:
    from cryptography.fernet import Fernet, InvalidToken
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
except ImportError:  # cryptography not installed — encryption unavailable
    Fernet = None  # type: ignore[assignment,misc]
    InvalidToken = Exception  # type: ignore[assignment,misc]
    PBKDF2HMAC = None  # type: ignore[assignment,misc]
    hashes = None  # type: ignore[assignment]

CRYPTO_AVAILABLE = Fernet is not None

ENVELOPE_FORMAT = "agent-hunter-encrypted"
PBKDF2_ITERATIONS = 600_000


def derive_password_key(password: str, salt: bytes) -> bytes:
    """PBKDF2-HMAC-SHA256 password key (Fernet-ready, base64)."""
    if not CRYPTO_AVAILABLE or PBKDF2HMAC is None or hashes is None:
        raise RuntimeError("cryptography is not installed — encryption unavailable")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))


def make_fernet(password_key: bytes) -> Any:
    """Build a Fernet instance from a derived password key."""
    if not CRYPTO_AVAILABLE or Fernet is None:
        raise RuntimeError("cryptography is not installed — encryption unavailable")
    return Fernet(password_key)


def new_data_key() -> bytes:
    """A fresh random 32-byte data key (Fernet-ready, base64)."""
    return base64.urlsafe_b64encode(os.urandom(32))


def encrypt_bytes(data: bytes, fernet: Any) -> str:
    """Fernet-encrypt ``data``; returns the token as a string."""
    return cast(str, fernet.encrypt(data).decode("utf-8"))


def decrypt_bytes(token: str, fernet: Any) -> bytes:
    """Fernet-decrypt ``token``; raises ValueError on a bad token/key."""
    try:
        return cast(bytes, fernet.decrypt(token.encode("utf-8")))
    except InvalidToken as exc:
        raise ValueError("decryption failed (wrong key or corrupt data)") from exc


def _chmod_private(path: Path) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def write_envelope(path: str | Path, data: bytes, fernet: Any | None) -> Path:
    """Write ``data`` to ``path``, encrypted when ``fernet`` is given.

    Encrypted files are a JSON envelope; plaintext files are written
    raw. Writes atomically (temp file + rename) and chmods the file
    0600. Returns the target path.
    """
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    if fernet is None:
        payload = data
    else:
        payload = json.dumps(
            {"format": ENVELOPE_FORMAT, "data": encrypt_bytes(data, fernet)}
        ).encode("utf-8")
    tmp = target.with_name(target.name + ".tmp")
    tmp.write_bytes(payload)
    _chmod_private(tmp)
    os.replace(tmp, target)
    return target


def read_envelope(path: str | Path, fernet: Any | None) -> bytes:
    """Read ``path`` (envelope or plaintext) and return raw bytes.

    Raises ValueError when the file is encrypted and no (or a wrong)
    ``fernet`` is supplied; raises FileNotFoundError when missing.
    """
    raw = Path(path).read_bytes()
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        return raw
    if not isinstance(parsed, dict) or parsed.get("format") != ENVELOPE_FORMAT:
        return raw
    if fernet is None:
        raise ValueError(f"{path} is encrypted — unlock with the panel password")
    token = parsed.get("data")
    if not isinstance(token, str):
        raise ValueError(f"{path} has a corrupt encryption envelope")
    return decrypt_bytes(token, fernet)


def is_encrypted_file(path: str | Path) -> bool:
    """True when ``path`` holds an encryption envelope."""
    try:
        parsed = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return False
    return isinstance(parsed, dict) and parsed.get("format") == ENVELOPE_FORMAT
