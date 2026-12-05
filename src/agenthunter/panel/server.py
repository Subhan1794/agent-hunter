"""Live graphical control panel (v0.6.0).

Server-rendered HTML on 127.0.0.1:8081 (stdlib http.server only —
no JS framework, no new frontend dependency; a little inline JS
does fetch() calls for the API actions).

Every page and /api/* route requires a session; /login is the
only public route. Pages:

- ``/`` overview: gateway status, recent alerts, sessions count,
  learning status
- ``/providers`` one card per provider (15) with connected/not
  status; click → enter key → validate → save ENCRYPTED
- ``/alerts`` recent alerts
- ``/sessions`` gateway session traces (decrypted in memory)
- ``/learning`` baseline stats + auto-learn log
- ``/settings`` notifications + auto-notify toggle + test +
  change password

Auth: scrypt login (see ``panel.auth``), server-side session
cookie (HttpOnly, SameSite=Lax, 12h). The panel process holds the
unlocked data key in memory (entered once at startup); when it is
locked, encrypted stores show as locked instead of failing.
"""

from __future__ import annotations

import html
import json
import logging
import os
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

from agenthunter.engine.baseline import Baseline
from agenthunter.engine.budget import adaptive_budget_max_tokens
from agenthunter.gateway.credentials import (
    alerts_log_path,
    config_path,
    learning_log_path,
    list_keys,
    load_notifications,
    load_store,
    migrate_store_to_encrypted,
    model_path,
    remove_key,
    save_key,
    save_notifications,
    traces_dir,
)
from agenthunter.gateway.crypto import CRYPTO_AVAILABLE
from agenthunter.gateway.providers import (
    get_provider,
    provider_names,
    resolve_api_key,
    validate_key,
)
from agenthunter.gateway.traces import list_trace_files, read_trace_lines
from agenthunter.learning.auto_learn import read_learning_log
from agenthunter.models.alerts import Alert
from agenthunter.panel.auth import (
    SessionStore,
    change_password,
    create_auth_record,
    load_auth_record,
    save_auth_record,
    unlock_data_key,
    verify_password,
)
from agenthunter.reporting.notifiers import notify
from agenthunter.utils.config import load_config
from agenthunter.utils.logging import get_logger

logger: logging.Logger = get_logger(__name__)

CSS = """
body{font-family:system-ui,sans-serif;margin:0;background:#f4f4f5;color:#18181b}
nav{background:#18181b;color:#fff;padding:10px 16px;display:flex;gap:16px;align-items:center}
nav a{color:#d4d4d8;text-decoration:none} nav a:hover{color:#fff}
nav b{color:#fff} nav .sp{flex:1}
main{max-width:960px;margin:0 auto;padding:16px}
.card{background:#fff;border:1px solid #e4e4e7;border-radius:8px;padding:16px;margin:12px 0}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:12px}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:12px}
.ok{background:#dcfce7;color:#166534} .bad{background:#fee2e2;color:#991b1b}
.mut{background:#e4e4e7;color:#52525b}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #e4e4e7}
input,select,button{padding:8px;border:1px solid #d4d4d8;border-radius:6px;font-size:14px}
button{background:#18181b;color:#fff;cursor:pointer}
button.sec{background:#fff;color:#18181b}
label{display:block;margin:8px 0 4px;font-weight:600}
.msg{padding:10px;border-radius:6px;margin:12px 0}
"""

NAV = (
    '<nav><b>agent-hunter</b> panel '
    '<a href="/">Overview</a><a href="/providers">Providers</a>'
    '<a href="/alerts">Alerts</a><a href="/sessions">Sessions</a>'
    '<a href="/learning">Learning</a><a href="/settings">Settings</a>'
    '<span class="sp"></span><span>{user}</span>'
    '<a href="/logout">Logout</a></nav>'
)


def _page(title: str, body: str, user: str) -> bytes:
    return (
        "<!DOCTYPE html><html><head><meta charset='utf-8'>"
        f"<title>{html.escape(title)} — agent-hunter panel</title>"
        f"<style>{CSS}</style></head><body>"
        + NAV.format(user=html.escape(user))
        + f"<main><h1>{html.escape(title)}</h1>{body}</main></body></html>"
    ).encode("utf-8")


def _read_alerts_log(path: str | Path, limit: int = 200) -> list[dict[str, Any]]:
    target = Path(path)
    if not target.exists():
        return []
    rows: list[dict[str, Any]] = []
    for line in target.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(row, dict):
            rows.append(row)
    return rows[-limit:][::-1]


class PanelRuntime:
    """Per-process panel state (auth record + unlocked data key)."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 8081,
        gateway_host: str = "127.0.0.1",
        gateway_port: int = 8787,
        fernet: Any | None = None,
        validate_fn: Callable[..., tuple[bool, str]] = validate_key,
    ) -> None:
        self.host = host
        self.port = port
        self.gateway_host = gateway_host
        self.gateway_port = gateway_port
        self.fernet = fernet
        self.validate_fn = validate_fn
        self.sessions = SessionStore()
        self.auth_record = load_auth_record()

    # -- helpers ---------------------------------------------------------
    def gateway_status(self) -> dict[str, Any]:
        url = f"http://{self.gateway_host}:{self.gateway_port}/healthz"
        try:
            with urllib.request.urlopen(url, timeout=1.0) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            return {"running": True, **data}
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError, ValueError):
            return {"running": False}

    def stored_providers(self) -> dict[str, str]:
        try:
            return list_keys(self.fernet)
        except ValueError:
            return {}

    def provider_status(self, name: str) -> tuple[str, str]:
        """(status, source) for one provider."""
        preset = get_provider(name)
        if not preset.needs_key:
            return "local", "no key needed"
        try:
            store = load_store(self.fernet)
        except ValueError:
            return "locked", "store encrypted — unlock required"
        key = resolve_api_key(name, fernet=self.fernet, stored=store)
        if key is None:
            return "not connected", "no key stored"
        for env_var in preset.env_vars:
            if os.environ.get(env_var):
                return "connected", f"env var {env_var}"
        return "connected", "stored key"

    def baseline_stats(self) -> dict[str, Any] | None:
        target = model_path()
        if not target.exists():
            return None
        try:
            baseline = Baseline.load(target, key=self.fernet)
        except ValueError:
            return {"locked": True}
        return {
            "sessions": baseline.session_count,
            "events": baseline.event_count,
            "tools": len(baseline.tool_freq),
            "top_tools": baseline.tool_freq.most_common(5),
            "top_sequences": baseline.tool_seq_counts.most_common(5),
            "known_hosts": baseline.known_hosts.most_common(5),
            "adaptive_budget": adaptive_budget_max_tokens(baseline),
        }


def serve_panel(runtime: PanelRuntime, host: str, port: int) -> ThreadingHTTPServer:
    """Build (but do not yet run) the panel server."""
    handler = type("BoundPanelHandler", (_PanelHandler,), {"runtime": runtime})
    server = ThreadingHTTPServer((host, port), handler)
    server.daemon_threads = True
    return server


class _PanelHandler(BaseHTTPRequestHandler):
    runtime: PanelRuntime
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: object) -> None:
        logger.debug("%s - %s", self.address_string(), fmt % args)

    # -- plumbing --------------------------------------------------------
    def _send_html(self, status: int, payload: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _redirect(self, location: str, cookie: str | None = None) -> None:
        self.send_response(302)
        self.send_header("Location", location)
        if cookie is not None:
            self.send_header("Set-Cookie", cookie)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _session_token(self) -> str | None:
        cookie = self.headers.get("Cookie") or ""
        for part in cookie.split(";"):
            part = part.strip()
            if part.startswith("session="):
                return part[len("session=") :]
        return None

    def _session_user(self) -> str | None:
        return self.runtime.sessions.lookup(self._session_token())

    def _read_body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length > 0 else b""
        content_type = self.headers.get("Content-Type") or ""
        if "application/json" in content_type:
            try:
                data = json.loads(raw.decode("utf-8"))
                return data if isinstance(data, dict) else {}
            except (json.JSONDecodeError, UnicodeDecodeError):
                return {}
        parsed = urllib.parse.parse_qs(raw.decode("utf-8", errors="replace"))
        return {key: values[0] for key, values in parsed.items()}

    def _require_login(self) -> str | None:
        user = self._session_user()
        if user is None:
            self._redirect("/login")
            return None
        return user

    # -- routes ------------------------------------------------------------
    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler naming
        path = urllib.parse.urlparse(self.path).path
        if path == "/login":
            self._get_login()
            return
        if path == "/logout":
            self.runtime.sessions.revoke(self._session_token())
            self._redirect("/login", cookie="session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0")
            return
        user = self._require_login()
        if user is None:
            return
        if path == "/":
            self._get_overview(user)
        elif path == "/providers":
            self._get_providers(user)
        elif path == "/alerts":
            self._get_alerts(user)
        elif path == "/sessions":
            self._get_sessions(user)
        elif path.startswith("/sessions/"):
            self._get_session_detail(user, path[len("/sessions/"):])
        elif path == "/learning":
            self._get_learning(user)
        elif path == "/settings":
            self._get_settings(user)
        else:
            self._send_html(404, _page("Not found", "<p>Unknown page.</p>", user))

    def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler naming
        path = urllib.parse.urlparse(self.path).path
        if path == "/login":
            self._post_login()
            return
        user = self._require_login()
        if user is None:
            return
        if path == "/api/providers/connect":
            self._api_provider_connect(user)
        elif path == "/api/providers/disconnect":
            self._api_provider_disconnect(user)
        elif path == "/api/settings":
            self._api_settings_save(user)
        elif path == "/api/settings/test-notify":
            self._api_test_notify(user)
        elif path == "/api/settings/change-password":
            self._api_change_password(user)
        else:
            self._send_json(404, {"ok": False, "error": "unknown route"})

    # -- login -------------------------------------------------------------
    def _get_login(self) -> None:
        creating = self.runtime.auth_record is None
        if creating:
            body = (
                "<div class='card'><h2>Create the panel login</h2>"
                "<p>First run — pick a username and a password (min 8 characters). "
                "Only a salted scrypt hash is stored, never the password.</p>"
                "<form method='post' action='/login'>"
                "<input type='hidden' name='action' value='create'>"
                "<label>Username</label><input name='username' value='admin'>"
                "<label>Password</label><input type='password' name='password'>"
                "<label>Password again</label><input type='password' name='password2'>"
                "<p><button type='submit'>Create login</button></p></form></div>"
            )
            self._send_html(200, _page("Create login", body, ""))
            return
        body = (
            "<div class='card'><h2>Login</h2>"
            "<form method='post' action='/login'>"
            "<input type='hidden' name='action' value='login'>"
            "<label>Username</label><input name='username'>"
            "<label>Password</label><input type='password' name='password'>"
            "<p><button type='submit'>Log in</button></p></form></div>"
        )
        self._send_html(200, _page("Login", body, ""))

    def _post_login(self) -> None:
        data = self._read_body()
        action = str(data.get("action", "login"))
        username = str(data.get("username", "")).strip()
        password = str(data.get("password", ""))
        if self.runtime.auth_record is None and action == "create":
            if len(password) < 8 or password != str(data.get("password2", "")):
                self._send_html(
                    400,
                    _page(
                        "Create login",
                        "<p class='msg bad'>Password must be at least 8 characters "
                        "and match twice.</p>",
                        "",
                    ),
                )
                return
            if not CRYPTO_AVAILABLE:
                self._send_html(
                    400,
                    _page(
                        "Create login",
                        "<p class='msg bad'>The 'cryptography' package is required — "
                        "install it first.</p>",
                        "",
                    ),
                )
                return
            record = create_auth_record(username or "admin", password)
            save_auth_record(record)
            self.runtime.auth_record = record
            self.runtime.fernet = unlock_data_key(password, record)
            try:
                if self.runtime.fernet is not None:
                    migrate_store_to_encrypted(self.runtime.fernet)
            except OSError:
                pass
            token = self.runtime.sessions.create(record["username"])
            self._redirect(
                "/",
                cookie=f"session={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=43200",
            )
            return
        existing = self.runtime.auth_record
        if existing is None or not username or not verify_password(password, existing):
            # Generic error — never says whether the username or the
            # password was wrong (no user enumeration).
            self._send_html(
                401,
                _page(
                    "Login",
                    "<p class='msg bad'>Invalid username or password.</p>",
                    "",
                ),
            )
            return
        token = self.runtime.sessions.create(str(existing["username"]))
        if self.runtime.fernet is None:
            self.runtime.fernet = unlock_data_key(password, existing)
        self._redirect(
            "/",
            cookie=f"session={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=43200",
        )

    # -- pages ---------------------------------------------------------------
    def _get_overview(self, user: str) -> None:
        gw = self.runtime.gateway_status()
        gw_badge = (
            "<span class='badge ok'>running</span>"
            if gw.get("running")
            else "<span class='badge bad'>not running</span>"
        )
        gw_line = (
            f"provider {html.escape(str(gw.get('provider', '')))} · "
            f"sessions seen {gw.get('sessions_seen', 0)} · blocked {gw.get('sessions_blocked', 0)}"
            if gw.get("running")
            else f"start it with: agent-hunter gateway (port {self.runtime.gateway_port})"
        )
        traces = list_trace_files(traces_dir())
        alerts = _read_alerts_log(alerts_log_path(), limit=5)
        stats = self.runtime.baseline_stats()
        if stats is None:
            learning_line = "no baseline yet — run agent-hunter setup to seed one"
        elif stats.get("locked"):
            learning_line = (
                "baseline is encrypted and locked — log in with the panel "
                "password at startup to unlock"
            )
        else:
            learning_line = (
                f"{stats['sessions']} sessions learned · {stats['events']} events · "
                f"{stats['tools']} tools · adaptive budget "
                f"{stats['adaptive_budget'] or 'not set yet'}"
            )
        alert_rows = "".join(
            f"<tr><td>{html.escape(str(a.get('severity', '')))}</td>"
            f"<td>{html.escape(str(a.get('detector', '')))}</td>"
            f"<td>{html.escape(str(a.get('message', '')))}</td></tr>"
            for a in alerts
        )
        body = (
            f"<div class='card'><h2>Gateway {gw_badge}</h2><p>{html.escape(gw_line)}</p></div>"
            f"<div class='card'><h2>Learning</h2><p>{html.escape(learning_line)}</p></div>"
            "<div class='card'><h2>Recent alerts</h2>"
            + (
                f"<table><tr><th>Severity</th><th>Detector</th><th>Message</th></tr>{alert_rows}</table>"
                if alert_rows
                else "<p>No alerts yet.</p>"
            )
            + "</div>"
            f"<div class='card'><h2>Sessions</h2><p>{len(traces)} session trace(s) "
            "recorded.</p></div>"
        )
        self._send_html(200, _page("Overview", body, user))

    def _get_providers(self, user: str) -> None:
        cards = []
        for name in provider_names():
            preset = get_provider(name)
            status, source = self.runtime.provider_status(name)
            badge = (
                "<span class='badge ok'>connected</span>"
                if status == "connected"
                else "<span class='badge mut'>local</span>"
                if status == "local"
                else "<span class='badge bad'>not connected</span>"
                if status == "not connected"
                else "<span class='badge bad'>locked</span>"
            )
            extra_fields = ""
            if name == "azure":
                extra_fields = (
                    "<label>Endpoint</label><input name='endpoint' placeholder='https://<name>.openai.azure.com'>"
                    "<label>Deployment name</label><input name='deployment'>"
                )
            connect = (
                "<form class='connect' data-provider='" + html.escape(name) + "'>"
                "<label>API key</label><input type='password' name='key' required>"
                + extra_fields
                + "<p><button type='submit'>Connect</button></p>"
                + "<p class='st'></p></form>"
                if preset.needs_key
                else "<p>No key needed — local models.</p>"
            )
            disconnect = (
                "<form class='disconnect' data-provider='" + html.escape(name) + "'>"
                "<p><button type='submit' class='sec'>Disconnect</button></p>"
                "<p class='st'></p></form>"
                if status == "connected" and preset.needs_key
                else ""
            )
            note = f"<p class='mut'>{html.escape(preset.notes)}</p>" if preset.notes else ""
            cards.append(
                f"<div class='card'><h3>{html.escape(preset.label)}</h3>"
                f"<p>{badge} <span class='mut'>{html.escape(source)}</span></p>"
                f"{note}{connect}{disconnect}</div>"
            )
        js = """
<script>
document.querySelectorAll('form.connect').forEach(f=>{
  f.addEventListener('submit',async e=>{
    e.preventDefault();
    const fd=new FormData(f);
    const body={provider:f.dataset.provider,key:fd.get('key'),
      endpoint:fd.get('endpoint')||'',deployment:fd.get('deployment')||''};
    const r=await fetch('/api/providers/connect',
      {method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify(body)});
    const j=await r.json();
    f.querySelector('.st').textContent=j.ok?'Connected.':('Failed: '+(j.error||'unknown'));
    if(j.ok) location.reload();
  });
});
document.querySelectorAll('form.disconnect').forEach(f=>{
  f.addEventListener('submit',async e=>{
    e.preventDefault();
    const r=await fetch('/api/providers/disconnect',
      {method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({provider:f.dataset.provider})});
    const j=await r.json();
    f.querySelector('.st').textContent=j.ok?'Disconnected.':('Failed: '+(j.error||'unknown'));
    if(j.ok) location.reload();
  });
});
</script>
"""
        body = "<div class='grid'>" + "".join(cards) + "</div>" + js
        self._send_html(200, _page("Providers", body, user))

    def _get_alerts(self, user: str) -> None:
        alerts = _read_alerts_log(alerts_log_path())
        rows = "".join(
            f"<tr><td>{html.escape(str(a.get('created_at', '')))}</td>"
            f"<td>{html.escape(str(a.get('severity', '')))}</td>"
            f"<td>{html.escape(str(a.get('detector', '')))}</td>"
            f"<td>{html.escape(str(a.get('message', '')))}</td></tr>"
            for a in alerts
        )
        body = (
            "<div class='card'>"
            + (
                f"<table><tr><th>Time</th><th>Severity</th><th>Detector</th><th>Message</th></tr>{rows}</table>"
                if rows
                else "<p>No alerts yet.</p>"
            )
            + "</div>"
        )
        self._send_html(200, _page("Alerts", body, user))

    def _get_sessions(self, user: str) -> None:
        files = list_trace_files(traces_dir())
        rows = ""
        for path in files:
            session_id = path.stem
            try:
                events = read_trace_lines(path, self.runtime.fernet)
                count = f"{len(events)} events"
            except ValueError:
                count = "locked (encrypted)"
            rows += (
                f"<tr><td><a href='/sessions/{html.escape(session_id)}'>"
                f"{html.escape(session_id)}</a></td>"
                f"<td>{datetime.fromtimestamp(path.stat().st_mtime).isoformat(timespec='seconds')}</td>"
                f"<td>{path.stat().st_size} bytes</td><td>{html.escape(count)}</td></tr>"
            )
        body = (
            "<div class='card'>"
            + (
                f"<table><tr><th>Session</th><th>Time</th><th>Size</th><th>Events</th></tr>{rows}</table>"
                if rows
                else "<p>No sessions yet — start the gateway and send a request through it.</p>"
            )
            + "</div>"
        )
        self._send_html(200, _page("Sessions", body, user))

    def _get_session_detail(self, user: str, session_id: str) -> None:
        path = traces_dir() / f"{session_id}.jsonl"
        if not path.exists():
            self._send_html(404, _page("Session", "<p>Unknown session.</p>", user))
            return
        try:
            events = read_trace_lines(path, self.runtime.fernet)
        except ValueError:
            self._send_html(
                200,
                _page(
                    "Session",
                    "<p>This trace is encrypted and the panel is locked — restart "
                    "the panel and enter the password to view it.</p>",
                    user,
                ),
            )
            return
        rows = "".join(
            f"<tr><td>{html.escape(str(e.get('timestamp', '')))}</td>"
            f"<td>{html.escape(str(e.get('action_type', '')))}</td>"
            f"<td>{html.escape(str(e.get('tool_name', '')))}</td>"
            f"<td>{html.escape(str(e.get('target_uri') or ''))}</td></tr>"
            for e in events
        )
        body = (
            f"<div class='card'><p>Session {html.escape(session_id)} — {len(events)} events</p>"
            + (
                f"<table><tr><th>Time</th><th>Action</th><th>Tool</th><th>Target</th></tr>{rows}</table>"
                if rows
                else "<p>No events.</p>"
            )
            + "</div>"
        )
        self._send_html(200, _page("Session", body, user))

    def _get_learning(self, user: str) -> None:
        stats = self.runtime.baseline_stats()
        if stats is None:
            body = (
                "<div class='card'><p>No baseline yet — run agent-hunter setup "
                "to seed one.</p></div>"
            )
        elif stats.get("locked"):
            body = (
                "<div class='card'><p>Baseline is encrypted and locked — restart "
                "the panel and enter the password to view it.</p></div>"
            )
        else:
            top_tools = ", ".join(f"{n} ({c})" for n, c in stats["top_tools"])
            top_seqs = ", ".join("→".join(s) + f" ({c})" for s, c in stats["top_sequences"])
            hosts = ", ".join(f"{h} ({c})" for h, c in stats["known_hosts"])
            body = (
                "<div class='card'><h2>Baseline</h2>"
                f"<p>sessions learned: {stats['sessions']} · events: {stats['events']} · "
                f"tools: {stats['tools']}</p>"
                f"<p>top tools: {html.escape(top_tools)}</p>"
                f"<p>top sequences: {html.escape(top_seqs)}</p>"
                f"<p>known hosts: {html.escape(hosts)}</p>"
                f"<p>adaptive token budget: {stats['adaptive_budget'] or 'not set yet'}</p></div>"
            )
        records = read_learning_log(learning_log_path())
        rows = "".join(
            f"<tr><td>{html.escape(str(r.get('timestamp', '')))}</td>"
            f"<td>{html.escape(str(r.get('session_id', '')))}</td>"
            f"<td>{r.get('events_learned')}</td>"
            f"<td>{html.escape(', '.join(r.get('new_tools', [])) or '—')}</td></tr>"
            for r in records[-50:][::-1]
        )
        body += (
            "<div class='card'><h2>Auto-learn log</h2>"
            + (
                f"<table><tr><th>Time</th><th>Session</th><th>Events</th><th>New tools</th></tr>"
                f"{rows}</table>"
                if rows
                else "<p>No auto-learns yet.</p>"
            )
            + "</div>"
        )
        self._send_html(200, _page("Learning", body, user))

    def _get_settings(self, user: str) -> None:
        try:
            store = load_notifications(self.runtime.fernet)
        except ValueError:
            store = {}
        auto = "checked" if store.get("auto_notify") is True else ""
        slack = html.escape(str(store.get("slack_webhook") or ""))
        discord = html.escape(str(store.get("discord_webhook") or ""))
        email_to = html.escape(", ".join(store.get("email_to") or []))
        smtp_host = html.escape(str((store.get("smtp") or {}).get("host") or ""))
        js = """
<script>
async function post(path, body){
  const r=await fetch(path,
    {method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify(body)});
  return await r.json();
}
document.getElementById('save').addEventListener('click',async ()=>{
  const j=await post('/api/settings',{
    slack_webhook:document.getElementById('slack').value,
    discord_webhook:document.getElementById('discord').value,
    email_to:document.getElementById('email_to').value,
    smtp_host:document.getElementById('smtp_host').value,
    auto_notify:document.getElementById('auto').checked});
  document.getElementById('st').textContent=j.ok?'Saved.':('Failed: '+(j.error||'unknown'));
});
document.getElementById('test').addEventListener('click',async ()=>{
  const j=await post('/api/settings/test-notify',{});
  document.getElementById('st').textContent=j.ok
    ?('Test sent: '+JSON.stringify(j.results)):('Failed: '+(j.error||'unknown'));
});
document.getElementById('pw').addEventListener('click',async ()=>{
  const j=await post('/api/settings/change-password',{
    old_password:document.getElementById('old_pw').value,
    new_password:document.getElementById('new_pw').value,
    confirm_password:document.getElementById('new_pw2').value});
  document.getElementById('st2').textContent=j.ok?'Password changed.'
    :('Failed: '+(j.error||'unknown'));
});
</script>
"""
        body = (
            "<div class='card'><h2>Notifications</h2>"
            "<p>Webhook URLs are secrets — stored encrypted with the rest of the store. "
            "The SMTP password is NEVER stored here; it comes only from the "
            "AGENT_HUNTER_SMTP_PASSWORD environment variable.</p>"
            "<label>Slack webhook URL</label><input id='slack' style='width:100%' "
            "value='" + slack + "'>"
            "<label>Discord webhook URL</label><input id='discord' style='width:100%' "
            "value='" + discord + "'>"
            "<label>Email recipients (comma-separated)</label><input id='email_to' "
            "style='width:100%' value='" + email_to + "'>"
            "<label>SMTP host</label><input id='smtp_host' value='" + smtp_host + "'>"
            f"<p><label><input type='checkbox' id='auto' {auto}> "
            "Auto-notify on Critical/High</label></p>"
            "<p><button id='save'>Save settings</button> "
            "<button id='test' class='sec'>Send test notification</button></p>"
            "<p id='st'></p></div>"
            "<div class='card'><h2>Change password</h2>"
            "<label>Current password</label><input type='password' id='old_pw'>"
            "<label>New password (min 8 chars)</label><input type='password' id='new_pw'>"
            "<label>New password again</label><input type='password' id='new_pw2'>"
            "<p><button id='pw'>Change password</button></p><p id='st2'></p></div>"
            + js
        )
        self._send_html(200, _page("Settings", body, user))

    # -- API -----------------------------------------------------------------
    def _api_provider_connect(self, user: str) -> None:
        data = self._read_body()
        name = str(data.get("provider", ""))
        key = str(data.get("key", ""))
        endpoint = str(data.get("endpoint") or "") or None
        deployment = str(data.get("deployment") or "") or None
        try:
            preset = get_provider(name)
        except ValueError as exc:
            self._send_json(400, {"ok": False, "error": str(exc)})
            return
        if not key:
            self._send_json(400, {"ok": False, "error": "no key supplied"})
            return
        ok, reason = self.runtime.validate_fn(
            name, key, endpoint=endpoint, deployment=deployment
        )
        if not ok:
            self._send_json(400, {"ok": False, "error": f"validation failed: {reason}"})
            return
        try:
            save_key(
                name,
                key,
                endpoint=endpoint,
                deployment=deployment,
                fernet=self.runtime.fernet,
            )
        except ValueError as exc:
            self._send_json(423, {"ok": False, "error": f"credential store is locked: {exc}"})
            return
        self._send_json(200, {"ok": True, "provider": name, "label": preset.label})

    def _api_provider_disconnect(self, user: str) -> None:
        data = self._read_body()
        name = str(data.get("provider", ""))
        try:
            removed = remove_key(name, fernet=self.runtime.fernet)
        except ValueError as exc:
            self._send_json(423, {"ok": False, "error": f"credential store is locked: {exc}"})
            return
        self._send_json(200, {"ok": removed, "provider": name})

    def _api_settings_save(self, user: str) -> None:
        data = self._read_body()
        try:
            store = load_notifications(self.runtime.fernet)
        except ValueError:
            store = {}
        if "slack_webhook" in data:
            store["slack_webhook"] = str(data.get("slack_webhook") or "") or None
        if "discord_webhook" in data:
            store["discord_webhook"] = str(data.get("discord_webhook") or "") or None
        if "email_to" in data:
            store["email_to"] = [
                part.strip()
                for part in str(data.get("email_to") or "").split(",")
                if part.strip()
            ]
        if "smtp_host" in data:
            store.setdefault("smtp", {})["host"] = str(data.get("smtp_host") or "") or None
        if "auto_notify" in data:
            store["auto_notify"] = bool(data.get("auto_notify"))
        try:
            save_notifications(store, fernet=self.runtime.fernet)
        except ValueError as exc:
            self._send_json(423, {"ok": False, "error": f"notification store is locked: {exc}"})
            return
        self._send_json(200, {"ok": True})

    def _api_test_notify(self, user: str) -> None:
        try:
            store = load_notifications(self.runtime.fernet)
        except ValueError:
            store = {}
        config = load_config(config_path() if config_path().exists() else None)
        merged = dict(config.get("notifications", {}) or {})
        merged.update({k: v for k, v in store.items() if k != "auto_notify"})
        config["notifications"] = merged
        alert = Alert(
            session_id="panel-test",
            detector="panel_test",
            severity="high",
            score=5.0,
            message="Test notification from the agent-hunter panel.",
            atlas_technique="AML.TA0000",
            owasp_asi="ASI-00",
        )
        results = notify([alert], config)
        if not results:
            self._send_json(200, {"ok": False, "error": "no notification channel is configured"})
            return
        self._send_json(200, {"ok": True, "results": results})

    def _api_change_password(self, user: str) -> None:
        data = self._read_body()
        old = str(data.get("old_password", ""))
        new = str(data.get("new_password", ""))
        confirm = str(data.get("confirm_password", ""))
        record = self.runtime.auth_record
        if record is None:
            self._send_json(400, {"ok": False, "error": "no login exists"})
            return
        if new != confirm:
            self._send_json(400, {"ok": False, "error": "new passwords do not match"})
            return
        try:
            new_record = change_password(record, old, new)
        except (ValueError, RuntimeError) as exc:
            self._send_json(400, {"ok": False, "error": str(exc)})
            return
        save_auth_record(new_record)
        self.runtime.auth_record = new_record
        # The data key never changes on a password change, so the
        # in-memory Fernet stays valid.
        self._send_json(200, {"ok": True})
