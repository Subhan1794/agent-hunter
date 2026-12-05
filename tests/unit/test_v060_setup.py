"""v0.6.0 setup wizard tests — key handling (corrected design).

Real v0.6.0 interface (``agenthunter.cli.commands.setup``):

* ``agent-hunter setup`` accepts a provider key via getpass (no
  echo) or from the provider env var when set. The key is NEVER a
  CLI argument (no ``--api-key`` option exists).
* Before saving, the wizard validates the key with
  ``GET <provider-base>/models`` (``validate_key``). Tests route
  provider hosts to a local mock via a ``urllib.request.urlopen``
  stub (``MockProviderHttp``) — no live provider is ever contacted.
* Keys are stored in ``<state>/credentials.json`` (mode 0600, dir
  0700). Before a panel login exists the store is plaintext JSON
  0600; once a login exists it is a Fernet envelope and the key
  value appears nowhere on disk.
* ``--yes`` is non-interactive: an invalid key is SAVED ANYWAY
  (documented: "non-interactive run — saving the key anyway").
  The save-anyway / re-enter / abort choice only exists in
  interactive mode.
* ``setup --list`` shows provider names + last 4 key chars only.
* ``setup --remove-provider NAME`` deletes that provider's entry.
* ``setup --yes`` seeds a baseline from the bundled
  ``agenthunter.data:seed_healthy.jsonl`` (28 events) and does NOT
  create a panel login in non-interactive mode.

State lives in a tmp ``XDG_CONFIG_HOME`` (never the real home).
"""

from __future__ import annotations

import hashlib
import importlib.resources
import json
import stat
import urllib.request
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from agenthunter.engine.baseline import Baseline
from tests.v060_helpers import (
    BAD_KEY,
    PANEL_PASSWORD,
    VALID_KEY,
    MockProviderHttp,
    local_cli_app,
    make_mock_upstream,
    stop_server,
    tmp_state,
)

runner = CliRunner()
APP = local_cli_app()


@pytest.fixture()
def env(tmp_path, monkeypatch):
    """Isolated state dir + mock upstream + urlopen stub for validation."""
    state_dir = tmp_state(monkeypatch, tmp_path)
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    mock_server, mock_state = make_mock_upstream()
    mock_url = f"http://127.0.0.1:{mock_server.server_address[1]}/v1"
    monkeypatch.setattr(
        urllib.request, "urlopen", MockProviderHttp(mock_url)
    )
    yield {"state_dir": state_dir, "work": work, "mock": mock_state,
           "mock_server": mock_server, "mock_url": mock_url}
    stop_server(mock_server)


def _credentials(state_dir: Path) -> Path:
    return state_dir / "credentials.json"


def _grep_key(root: Path, key: str, *, exclude: set[Path] | None = None) -> list[Path]:
    """Files under root whose bytes contain the key value."""
    hits: list[Path] = []
    for path in root.rglob("*"):
        if path.is_file() and path not in (exclude or set()):
            try:
                if key.encode("utf-8") in path.read_bytes():
                    hits.append(path)
            except OSError:
                continue
    return hits


def _setup_yes(env, monkeypatch, *, key: str = VALID_KEY) -> Any:
    monkeypatch.setenv("OPENAI_API_KEY", key)
    return runner.invoke(APP, ["setup", "--yes", "--provider", "openai"])


# ----------------------------------------------------------------------
# Tests
# ----------------------------------------------------------------------
def test_setup_has_no_api_key_cli_option() -> None:
    """The key is never a CLI argument: no --api-key option exists."""
    out = runner.invoke(APP, ["setup", "--help"])
    assert "--api-key" not in out.output
    assert "--api_key" not in out.output
    out = runner.invoke(APP, ["setup", "--yes", "--api-key", VALID_KEY])
    assert out.exit_code != 0, "passing --api-key must be rejected"


def test_setup_yes_valid_key_saved_and_config_written(env, monkeypatch) -> None:
    """--yes with a valid env key saves it and writes a parseable config."""
    out = _setup_yes(env, monkeypatch)
    assert out.exit_code == 0, out.output
    assert "key validated OK" in out.output
    config = env["state_dir"] / "config.yaml"
    assert config.exists(), "setup --yes must write config.yaml"
    doc = yaml.safe_load(config.read_text(encoding="utf-8"))
    assert isinstance(doc, dict)
    assert doc["gateway"]["provider"] == "openai"
    assert doc["gateway"]["port"] == 8787
    assert VALID_KEY not in config.read_text(encoding="utf-8"), (
        "the key value must never appear in config.yaml"
    )


def test_setup_key_appears_nowhere_except_credentials_store(env, monkeypatch) -> None:
    """Before a panel login exists, the key lives ONLY in the 0600 store."""
    out = _setup_yes(env, monkeypatch)
    assert out.exit_code == 0, out.output
    creds = _credentials(env["state_dir"])
    assert creds.exists()
    hits = _grep_key(env["state_dir"], VALID_KEY, exclude={creds})
    hits += _grep_key(env["work"], VALID_KEY)
    assert not hits, f"plaintext key leaked outside the credential store: {hits}"


def test_setup_credentials_file_permissions(env, monkeypatch) -> None:
    """credentials.json is 0600; its directory is not other-accessible."""
    out = _setup_yes(env, monkeypatch)
    assert out.exit_code == 0, out.output
    creds = _credentials(env["state_dir"])
    assert creds.exists(), "credentials.json must exist after setup"
    assert stat.S_IMODE(creds.stat().st_mode) == 0o600
    assert stat.S_IMODE(creds.parent.stat().st_mode) & 0o007 == 0, (
        "the state dir must not be accessible to other users"
    )


def test_setup_state_dir_is_0700(env, monkeypatch) -> None:
    """The state directory itself is mode 0700 (user-ordered)."""
    out = _setup_yes(env, monkeypatch)
    assert out.exit_code == 0, out.output
    assert stat.S_IMODE(env["state_dir"].stat().st_mode) == 0o700


def test_setup_listing_shows_only_last_four(env, monkeypatch) -> None:
    """`setup --list` shows provider names + last 4 chars, never the key."""
    out = _setup_yes(env, monkeypatch)
    assert out.exit_code == 0, out.output
    out = runner.invoke(APP, ["setup", "--list"])
    assert out.exit_code == 0, out.output
    assert "openai" in out.output
    assert VALID_KEY not in out.output
    assert VALID_KEY[-4:] in out.output


def test_setup_yes_invalid_key_saved_anyway(env, monkeypatch) -> None:
    """--yes with an invalid key SAVES IT ANYWAY (documented non-interactive rule)."""
    out = _setup_yes(env, monkeypatch, key=BAD_KEY)
    assert out.exit_code == 0, out.output
    assert "key validation FAILED" in out.output
    assert "saving the key anyway" in out.output
    doc = json.loads(_credentials(env["state_dir"]).read_text(encoding="utf-8"))
    assert "openai" in doc.get("providers", {})


def _interactive_setup(monkeypatch, *, getpass_keys: list[str], stdin: str) -> Any:
    """Run interactive `setup` with a scripted getpass + stdin."""
    calls = {"n": 0}

    def _fake_getpass(prompt: str = "") -> str:
        calls["n"] += 1
        return getpass_keys[min(calls["n"] - 1, len(getpass_keys) - 1)]

    monkeypatch.setattr("agenthunter.cli.commands.setup.getpass.getpass", _fake_getpass)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    return runner.invoke(
        APP, ["setup", "--provider", "openai", "--framework", "generic"], input=stdin
    )


def test_setup_invalid_key_abort_stores_nothing(env, monkeypatch) -> None:
    """Invalid key + abort → the user is told, nothing is saved."""
    out = _interactive_setup(monkeypatch, getpass_keys=[BAD_KEY], stdin="a\nn\nn\n")
    assert out.exit_code == 0, out.output
    assert "key validation FAILED" in out.output
    creds = _credentials(env["state_dir"])
    if creds.exists():
        assert "openai" not in json.dumps(
            json.loads(creds.read_text(encoding="utf-8"))
        ), "aborted key must not be stored"


def test_setup_invalid_key_save_anyway_stores_it(env, monkeypatch) -> None:
    """Invalid key + save-anyway → it is stored."""
    out = _interactive_setup(monkeypatch, getpass_keys=[BAD_KEY], stdin="s\nn\nn\n")
    assert out.exit_code == 0, out.output
    creds = _credentials(env["state_dir"])
    assert creds.exists(), "save-anyway must store the key"
    assert "openai" in json.loads(creds.read_text(encoding="utf-8")).get("providers", {})


def test_setup_invalid_key_reenter_then_valid_is_saved(env, monkeypatch) -> None:
    """Invalid key → re-enter → valid key is saved."""
    out = _interactive_setup(
        monkeypatch, getpass_keys=[BAD_KEY, VALID_KEY], stdin="r\nn\nn\n"
    )
    assert out.exit_code == 0, out.output
    assert "key validated OK" in out.output
    creds = _credentials(env["state_dir"])
    assert creds.exists(), "the re-entered valid key must be saved"
    assert "openai" in json.loads(creds.read_text(encoding="utf-8")).get("providers", {})


def test_setup_remove_provider_deletes_entry(env, monkeypatch) -> None:
    """`setup --remove-provider openai` deletes the stored entry."""
    out = _setup_yes(env, monkeypatch)
    assert out.exit_code == 0, out.output
    creds = _credentials(env["state_dir"])
    assert creds.exists()
    out = runner.invoke(APP, ["setup", "--remove-provider", "openai", "--yes"])
    assert out.exit_code == 0, out.output
    assert "deleted the stored key for openai" in out.output
    if creds.exists():
        assert "openai" not in json.dumps(
            json.loads(creds.read_text(encoding="utf-8"))
        ), "openai entry must be gone after --remove-provider"


def test_setup_yes_seeds_baseline_from_bundled_seed(env, monkeypatch) -> None:
    """--yes seeds a baseline from the bundled seed file, seed untouched."""
    seed = importlib.resources.files("agenthunter.data").joinpath("seed_healthy.jsonl")
    before = hashlib.sha256(seed.read_bytes()).hexdigest()
    seed_events = len(seed.read_text(encoding="utf-8").splitlines())
    out = _setup_yes(env, monkeypatch)
    assert out.exit_code == 0, out.output
    assert hashlib.sha256(seed.read_bytes()).hexdigest() == before, (
        "seeding must not modify the bundled seed file"
    )
    model = env["state_dir"] / "model.json"
    assert model.exists(), "seeding must write model.json"
    baseline = Baseline.load(model)
    assert baseline.event_count == seed_events, (
        f"seeded baseline should hold {seed_events} events, got {baseline.event_count}"
    )


def test_setup_yes_with_panel_login_stores_key_encrypted(env, monkeypatch) -> None:
    """With a panel login + unlock, the stored key is ciphertext, not plaintext."""
    from agenthunter.gateway.credentials import try_unlock_fernet
    from agenthunter.panel.auth import (
        create_auth_record,
        save_auth_record,
    )

    state_dir: Path = env["state_dir"]
    record = create_auth_record("admin", PANEL_PASSWORD)
    save_auth_record(record)
    # The real unlock path: the panel password via env var (no TTY
    # needed) — try_unlock_fernet() reads it before prompting.
    monkeypatch.setenv("AGENT_HUNTER_PANEL_PASSWORD", PANEL_PASSWORD)
    assert try_unlock_fernet() is not None, "unlock must succeed with the panel password"
    out = _setup_yes(env, monkeypatch)
    assert out.exit_code == 0, out.output
    creds = _credentials(state_dir)
    assert creds.exists()
    assert VALID_KEY not in creds.read_text(encoding="utf-8"), (
        "with a panel login, the stored key must be encrypted"
    )
    assert not _grep_key(state_dir, VALID_KEY), "key value must appear nowhere on disk"
    assert not _grep_key(env["work"], VALID_KEY)
