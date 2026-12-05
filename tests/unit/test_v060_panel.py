"""v0.6.0 control-panel unit tests — auth + encryption.

Real v0.6.0 interface (``agenthunter.panel.server`` +
``agenthunter.panel.auth`` + ``agenthunter.gateway.credentials``):

* ``PanelRuntime(host, port, fernet=...)`` + ``serve_panel(runtime,
  host, port)`` — the panel is a stdlib HTTP server. There is no
  ``agent-hunter panel`` CLI command module yet; these tests drive
  the real server directly (the only untested piece is the CLI
  wiring).
* Auth: ``auth.json`` holds a scrypt hash (``scrypt_hash`` +
  ``scrypt_salt``) — never the password. Two identical passwords
  produce different hashes (fresh random salts). Sessions are
  server-side tokens in an HttpOnly, SameSite=Lax cookie (12h).
* ``GET /`` with no session redirects (302) to ``/login``;
  ``POST /login`` with form fields ``action=login``,
  ``username``, ``password`` sets the session cookie on success
  (302 to ``/``) and returns 401 on a wrong password.
* Keys live in ``credentials.json`` as a Fernet envelope once a
  login exists (ciphertext != plaintext; decrypt == original);
  a wrong password yields no Fernet (``unlock_data_key`` → None).
  Webhook URLs in ``notifications.json`` are encrypted the same way.

State lives in a tmp ``XDG_CONFIG_HOME`` (never the real home).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agenthunter.gateway.credentials import (
    auth_path,
    credentials_path,
    load_key,
    load_notifications,
    load_store,
    save_key,
    save_notifications,
)
from agenthunter.panel.auth import (
    create_auth_record,
    save_auth_record,
    unlock_data_key,
    verify_password,
)
from agenthunter.panel.server import PanelRuntime, serve_panel
from tests.v060_helpers import (
    PANEL_PASSWORD,
    PANEL_USER,
    VALID_KEY,
    Client,
    free_port,
    start_server_thread,
    stop_server,
    tmp_state,
    wait_up,
)


@pytest.fixture()
def panel(tmp_path, monkeypatch):
    """Panel server with a login created (tmp state dir)."""
    state_dir = tmp_state(monkeypatch, tmp_path)
    record = create_auth_record(PANEL_USER, PANEL_PASSWORD)
    save_auth_record(record)
    fernet = unlock_data_key(PANEL_PASSWORD, record)
    assert fernet is not None
    runtime = PanelRuntime(host="127.0.0.1", port=free_port(), fernet=fernet)
    port = free_port()
    server = serve_panel(runtime, "127.0.0.1", port)
    start_server_thread(server)
    base_url = f"http://127.0.0.1:{port}"
    wait_up(base_url, path="/login")
    yield {
        "base_url": base_url, "client": Client(base_url), "state_dir": state_dir,
        "server": server, "runtime": runtime, "record": record, "fernet": fernet,
    }
    stop_server(server)


# ----------------------------------------------------------------------
# Auth (HTTP)
# ----------------------------------------------------------------------
def test_panel_protected_page_requires_session(panel) -> None:
    """No session → the protected page redirects to /login."""
    client: Client = panel["client"]
    status, _, headers = client.get("/", follow_redirects=False)
    assert status in (301, 302, 303), f"expected a redirect, got {status}"
    assert "/login" in headers.get("Location", ""), (
        f"redirect should go to /login, got {headers.get('Location')!r}"
    )


def test_panel_login_wrong_password_rejected(panel) -> None:
    """A wrong password is rejected (401) and sets no session."""
    client: Client = panel["client"]
    status, body, _ = client.post_form(
        "/login", {"action": "login", "username": PANEL_USER, "password": "wrong-password"}
    )
    assert status == 401, f"wrong password should be 401, got {status}"
    assert b"Invalid username or password" in body
    assert PANEL_PASSWORD.encode() not in body
    status, _, _ = client.get("/", follow_redirects=False)
    assert status in (301, 302, 303), "no session may exist after a rejected login"


def test_panel_login_correct_password_sets_session(panel) -> None:
    """The correct password sets a session cookie; the page is then 200."""
    client: Client = panel["client"]
    status, _, headers = client.post_form(
        "/login", {"action": "login", "username": PANEL_USER, "password": PANEL_PASSWORD},
        follow_redirects=False,
    )
    assert status in (200, 301, 302, 303), f"login should succeed, got {status}"
    cookies = headers.get("Set-Cookie", "")
    assert cookies, "login must set a session cookie"
    assert "httponly" in cookies.lower(), "session cookie must be HttpOnly"
    assert "samesite=lax" in cookies.lower(), "session cookie must be SameSite=Lax"
    status, body, _ = client.get("/")
    assert status == 200, f"protected page should be 200 after login, got {status}"
    assert body, "protected page should render content"


def test_panel_session_cookie_is_httponly(panel) -> None:
    """The session cookie carries the HttpOnly flag (no JS access)."""
    client: Client = panel["client"]
    _, _, headers = client.post_form(
        "/login", {"action": "login", "username": PANEL_USER, "password": PANEL_PASSWORD},
        follow_redirects=False,
    )
    assert "httponly" in headers.get("Set-Cookie", "").lower()


# ----------------------------------------------------------------------
# Auth storage (scrypt hash only, salted)
# ----------------------------------------------------------------------
def test_panel_password_stored_as_salted_hash_only(panel) -> None:
    """The auth file holds a salted hash only; plaintext appears nowhere."""
    state_dir: Path = panel["state_dir"]
    auth = auth_path()
    assert auth.exists(), "auth.json must exist after creating the login"
    text = auth.read_text(encoding="utf-8")
    assert PANEL_PASSWORD not in text, "plaintext panel password must not be stored"
    doc = json.loads(text)
    assert doc["scrypt_hash"] and doc["scrypt_salt"], "auth file must hold hash + salt"
    assert verify_password(PANEL_PASSWORD, doc) is True
    assert verify_password("wrong-password", doc) is False
    for path in state_dir.rglob("*"):
        if path.is_file() and path != auth:
            assert PANEL_PASSWORD.encode("utf-8") not in path.read_bytes(), (
                f"plaintext panel password leaked into {path}"
            )


def test_panel_identical_passwords_produce_different_hashes() -> None:
    """Two logins with the same password produce different hashes (salted)."""
    first = create_auth_record("admin", PANEL_PASSWORD)
    second = create_auth_record("admin", PANEL_PASSWORD)
    assert first["scrypt_salt"] != second["scrypt_salt"], "salts must differ"
    assert first["scrypt_hash"] != second["scrypt_hash"], (
        "identical passwords must produce different hashes"
    )
    assert first["data_key_enc"] != second["data_key_enc"], "data keys must differ"


# ----------------------------------------------------------------------
# Encryption (credential store)
# ----------------------------------------------------------------------
def test_credentials_round_trip_through_encrypted_store(panel) -> None:
    """Round-trip: ciphertext != plaintext, decrypt == original."""
    fernet = panel["fernet"]
    save_key("openai", VALID_KEY, fernet=fernet)
    creds = credentials_path()
    assert creds.exists()
    assert VALID_KEY not in creds.read_text(encoding="utf-8"), (
        "the stored key must be ciphertext, not plaintext"
    )
    record = load_key("openai", fernet=fernet)
    assert isinstance(record, dict) and record.get("key") == VALID_KEY


def test_credentials_decrypt_with_wrong_password_fails(panel) -> None:
    """Decryption with a wrong password fails (no Fernet, no key).

    Per-value encryption: with no key the store loads but the secret
    reads as None (locked, not raised); with a WRONG key it raises.
    """
    record = panel["record"]
    assert unlock_data_key("wrong-password", record) is None
    save_key("openai", VALID_KEY, fernet=panel["fernet"])
    locked = load_store(fernet=None)
    assert locked["providers"]["openai"]["key"] is None, (
        "locked key must read as None, not as the ciphertext"
    )
    wrong_record = create_auth_record("admin", "different-password-123")
    wrong_fernet = unlock_data_key("different-password-123", wrong_record)
    assert wrong_fernet is not None
    with pytest.raises(ValueError):
        load_store(fernet=wrong_fernet)  # wrong data key → ValueError


def test_credentials_file_has_no_plaintext_key(panel) -> None:
    """The credentials file on disk contains no plaintext key."""
    save_key("openai", VALID_KEY, fernet=panel["fernet"])
    save_key("deepseek", "sk-test-other-key-0000", fernet=panel["fernet"])
    state_dir: Path = panel["state_dir"]
    for path in state_dir.rglob("*"):
        if path.is_file():
            assert VALID_KEY.encode("utf-8") not in path.read_bytes(), (
                f"plaintext API key leaked into {path}"
            )
            assert b"sk-test-other-key-0000" not in path.read_bytes()


def test_webhook_urls_stored_encrypted(panel) -> None:
    """Webhook URLs are stored encrypted too."""
    hook_url = "https://hooks.slack.com/services/T000/B000/secret-token"
    save_notifications(
        {"slack_webhook": hook_url, "auto_notify": True}, fernet=panel["fernet"]
    )
    store_file = credentials_path()
    assert store_file.exists()
    assert hook_url not in store_file.read_text(encoding="utf-8"), (
        "plaintext webhook URL must not appear in credentials.json "
        "(notifications live in the same store now)"
    )
    loaded = load_notifications(panel["fernet"])
    assert loaded.get("slack_webhook") == hook_url
