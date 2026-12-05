"""v0.6.0 credentials + crypto + auth tests.

Covers: Fernet envelope round-trip (ciphertext != plaintext,
decrypt == original, wrong password fails), the credential store
(save/list/remove, last-4-only listing, 0600 mode), the panel
login (scrypt verify, password change re-wraps the same data key
so stored data stays decryptable), and session cookies.
"""

from __future__ import annotations

import os
import stat

import pytest

from agenthunter.gateway.crypto import (
    CRYPTO_AVAILABLE,
    decrypt_bytes,
    derive_password_key,
    encrypt_bytes,
    is_encrypted_file,
    make_fernet,
    new_data_key,
    read_envelope,
    write_envelope,
)
from agenthunter.panel.auth import (
    SessionStore,
    change_password,
    create_auth_record,
    unlock_data_key,
    verify_password,
)

pytestmark = pytest.mark.skipif(
    not CRYPTO_AVAILABLE, reason="cryptography package not installed"
)


@pytest.fixture(autouse=True)
def _state_home(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))


def test_fernet_round_trip() -> None:
    key = derive_password_key("correct-horse-battery", b"0" * 16)
    fernet = make_fernet(key)
    token = encrypt_bytes(b"sk-secret-value", fernet)
    assert token != "sk-secret-value"
    assert decrypt_bytes(token, fernet) == b"sk-secret-value"


def test_fernet_wrong_password_fails() -> None:
    fernet = make_fernet(derive_password_key("one-password", b"0" * 16))
    token = encrypt_bytes(b"secret", fernet)
    other = make_fernet(derive_password_key("another-password", b"0" * 16))
    with pytest.raises(ValueError, match="decryption failed"):
        decrypt_bytes(token, other)


def test_envelope_round_trip(tmp_path) -> None:
    path = tmp_path / "store.json"
    fernet = make_fernet(new_data_key())
    write_envelope(path, b'{"providers": {}}', fernet)
    assert is_encrypted_file(path) is True
    assert b"providers" not in path.read_bytes()
    assert read_envelope(path, fernet) == b'{"providers": {}}'
    with pytest.raises(ValueError, match="unlock"):
        read_envelope(path, None)


def test_envelope_plaintext_passthrough(tmp_path) -> None:
    path = tmp_path / "plain.json"
    write_envelope(path, b'{"a": 1}', None)
    assert is_encrypted_file(path) is False
    assert read_envelope(path, None) == b'{"a": 1}'


def test_credential_store_round_trip() -> None:
    from agenthunter.gateway.credentials import (
        credentials_path,
        list_keys,
        load_key,
        remove_key,
        save_key,
    )

    save_key("openai", "sk-test-key-1234")
    assert load_key("openai") == {"key": "sk-test-key-1234"}
    listed = list_keys()
    assert listed == {"openai": "…1234"}
    assert "sk-test-key-1234" not in str(listed)
    mode = stat.S_IMODE(os.stat(credentials_path()).st_mode)
    assert mode == 0o600
    assert remove_key("openai") is True
    assert load_key("openai") is None
    assert remove_key("openai") is False


def test_credential_store_encrypted() -> None:
    from agenthunter.gateway.credentials import load_key, save_key

    fernet = make_fernet(new_data_key())
    save_key("deepseek", "sk-deep-9999", fernet=fernet)
    from agenthunter.gateway.credentials import credentials_path

    assert b"sk-deep-9999" not in credentials_path().read_bytes()
    assert load_key("deepseek", fernet=fernet) == {"key": "sk-deep-9999"}
    # Per-value encryption: with no key the stored secret reads as
    # None (locked, not raised); a WRONG key raises ValueError.
    assert load_key("deepseek", fernet=None) == {"key": None}
    wrong_fernet = make_fernet(new_data_key())
    with pytest.raises(ValueError):
        load_key("deepseek", fernet=wrong_fernet)


def test_auth_record_verify_and_unlock() -> None:
    record = create_auth_record("admin", "correct-horse-battery")
    assert record["username"] == "admin"
    assert "correct-horse-battery" not in str(record)
    assert verify_password("correct-horse-battery", record) is True
    assert verify_password("wrong-password", record) is False
    assert unlock_data_key("correct-horse-battery", record) is not None
    assert unlock_data_key("wrong-password", record) is None


def test_auth_record_short_password_rejected() -> None:
    with pytest.raises(ValueError, match="at least 8"):
        create_auth_record("admin", "short")


def test_change_password_keeps_data_key() -> None:
    record = create_auth_record("admin", "old-password-123")
    fernet = unlock_data_key("old-password-123", record)
    assert fernet is not None
    token = encrypt_bytes(b"provider-key-data", fernet)
    new_record = change_password(record, "old-password-123", "new-password-456")
    assert verify_password("new-password-456", new_record) is True
    assert verify_password("old-password-123", new_record) is False
    new_fernet = unlock_data_key("new-password-456", new_record)
    assert new_fernet is not None
    # Same data key: data encrypted before the change still decrypts.
    assert decrypt_bytes(token, new_fernet) == b"provider-key-data"
    with pytest.raises(ValueError, match="incorrect"):
        change_password(record, "wrong-old", "new-password-456")


def test_session_store_expiry() -> None:
    store = SessionStore()
    token = store.create("admin")
    assert store.lookup(token) == "admin"
    assert store.lookup("nope") is None
    store.revoke(token)
    assert store.lookup(token) is None
