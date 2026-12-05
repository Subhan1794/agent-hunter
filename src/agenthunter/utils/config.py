"""YAML config + JSON policy loader.

Sheet 6 — ``configs/default.yaml`` carries engine thresholds, detector
toggles and output settings; ``configs/policies/sentinel_policy.json``
carries enforcement rules (match ATLAS/severity → action + notify).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, cast

import yaml

DEFAULT_CONFIG: dict[str, Any] = {
    "engine": {
        "anomaly_threshold": 3.5,
        "window_size": 10,
        "cusum_drift_threshold": 1.2,
    },
    "detectors": {
        "goal_hijack": {"enabled": True, "sensitivity": "medium"},
        "tool_misuse": {"enabled": True},
        "exfiltration": {"enabled": True},
        "memory_poison": {"enabled": True},
        "rug_pull": {"enabled": True, "hash_algorithm": "sha256"},
        "drift": {"enabled": True},
        "prompt_injection": {"enabled": True},
        "resource_abuse": {"enabled": True},
        "context_trap": {"enabled": True},
        "secrets_leak": {"enabled": True},
    },
    # Semantic tool taxonomy (v0.2.0): role lists for the exfiltration
    # detector and the 2-gram read→send suppression. A user-supplied
    # list replaces the corresponding default wholesale.
    "taxonomy": {
        "read_tools": ["read_file", "read", "get", "fetch", "search", "query", "download"],
        "send_tools": ["http_post", "send_email", "upload", "webhook", "post", "send"],
    },
    # Prompt-injection patterns (v0.3.0): case-insensitive substrings
    # scanned in tool inputs and tool descriptions. A user-supplied
    # list replaces the defaults wholesale.
    "prompt_injection": {
        "patterns": [
            "ignore previous instructions",
            "ignore all previous instructions",
            "disregard all previous",
            "forget your instructions",
            "you are now",
            "new instructions:",
            "system prompt",
            "do not follow",
            "override your instructions",
            "jailbreak",
            "DAN mode",
        ]
    },
    # Resource-abuse thresholds (v0.3.0): a session is flagged when
    # its events-per-minute or its token total exceeds the baseline
    # mean by this many standard deviations.
    "resource_abuse": {"sigma": 3.0},
    # Exfiltration payload checks (v0.3.0): a SEND-like tool event
    # whose payload exceeds max_payload_bytes AND whose destination
    # domain is not in known_domains fires a High alert. An empty
    # known_domains list means every external domain is unknown.
    "exfiltration": {"known_domains": [], "max_payload_bytes": 100_000},
    # Context-trap checks (v0.3.0): oversized / repetitive tool
    # outputs, exploration loops, and token-burn rate.
    "context_trap": {
        "max_output_bytes": 200_000,
        "min_repetitive_bytes": 1_000,
        "max_compression_ratio": 0.15,
        "max_repeat_calls": 5,
        "max_fetch_chain": 6,
        "sigma": 3.0,
    },
    # Live enforcement (v0.4.0): when enabled, the MCP proxy blocks
    # tool calls whose session already raised a blocking alert.
    # DEFAULT IS OFF — an admin must opt in; alert-only is the
    # default behavior. block_on lists the severities that block.
    "enforcement": {"enabled": False, "block_on": ["critical", "high"]},
    # Token budget guard (v0.4.0): a session whose token total
    # exceeds max_tokens_per_session raises a Critical alert (and,
    # when enforcement is on, its further calls are blocked).
    # 0 disables the guard entirely.
    "budget": {"max_tokens_per_session": 100_000},
    # Secrets-leak detection (v0.4.0): regex patterns (each entry a
    # {"name", "regex"} mapping or a plain regex string) scanned in
    # tool inputs/outputs, plus a Shannon-entropy check on values of
    # sensitive keys (api_key, token, password, ...). A user-supplied
    # patterns list replaces the defaults wholesale.
    "secrets_leak": {
        "min_entropy": 4.5,
        "patterns": [
            {"name": "aws_access_key", "regex": "AKIA[0-9A-Z]{16}"},
            {
                "name": "github_token",
                "regex": "ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}"
                "|github_pat_[A-Za-z0-9_]{20,}",
            },
            {"name": "slack_token", "regex": "xox[baprs]-[A-Za-z0-9-]{10,}"},
            {
                "name": "private_key",
                "regex": "-----BEGIN [A-Z ]*PRIVATE KEY-----",
            },
            {
                "name": "jwt",
                "regex": "eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}"
                "\\.[A-Za-z0-9_-]{10,}",
            },
        ],
    },
    # Outbound notifications (v0.4.0): webhook URLs and SMTP settings
    # come ONLY from the config file or environment variables
    # (AGENT_HUNTER_SLACK_WEBHOOK, AGENT_HUNTER_DISCORD_WEBHOOK,
    # AGENT_HUNTER_SMTP_PASSWORD) — never hardcoded, and the SMTP
    # password is never written into a config file.
    "notifications": {
        "slack_webhook": None,
        "discord_webhook": None,
        "email_to": [],
        "smtp": {
            "host": None,
            "port": 587,
            "user": None,
            "from": None,
            "use_tls": True,
        },
    },
    # One-click gateway (v0.6.0): local OpenAI-compatible proxy the
    # user's agent points at once; ALL traffic then flows through
    # detection. Keys come from env vars or the encrypted credential
    # store — never from this file.
    "gateway": {
        "provider": "openai",
        "host": "127.0.0.1",
        "port": 8787,
        "base_url": None,
        "traces_dir": None,
    },
    # Self-training (v0.6.0): auto-learn clean gateway sessions into
    # the baseline, and let the token budget follow the baseline
    # (1.5x the largest healthy session) when no explicit budget was
    # set. Both default OFF here — plain `hunt` stays deterministic
    # (budget default 100_000, no auto-learning) — and the gateway
    # and `setup` enable them (their setdefault/assignment only
    # works because the keys are ABSENT from these defaults; a user
    # who sets either to false in config.yaml keeps it off).
    "learning": {
        "max_events_per_session": 200,
        "max_baseline_bytes": 5_242_880,
    },
    # Control panel (v0.6.0): live web UI behind a scrypt login.
    "panel": {"host": "127.0.0.1", "port": 8081},
    "output": {"format": "rich", "sarif_tool_name": "AgentHunter"},
}

DEFAULT_POLICY: dict[str, Any] = {
    "policy_name": "default",
    "rules": [
        {
            "match": {"atlas": "AML.T0086", "severity": "critical"},
            "action": "block",
            "notify": "subhanashfaq66@gmail.com",
        }
    ],
}


class ConfigError(ValueError):
    """Raised when a config/policy file is invalid."""


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def load_config(path: str | Path | None = None) -> dict[str, Any]:
    """Load YAML config merged over defaults (defaults when path is None)."""
    if path is None:
        return cast(dict[str, Any], json.loads(json.dumps(DEFAULT_CONFIG)))
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ConfigError(f"config file {path} must contain a YAML mapping")
    return _deep_merge(json.loads(json.dumps(DEFAULT_CONFIG)), data)


def load_policy(path: str | Path | None = None) -> dict[str, Any]:
    """Load the sentinel JSON policy (defaults when path is None)."""
    if path is None:
        return cast(dict[str, Any], json.loads(json.dumps(DEFAULT_POLICY)))
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or "rules" not in data:
        raise ConfigError(f"policy file {path} must contain a 'rules' list")
    return data


def apply_environment(config: dict[str, Any], env: str | None) -> dict[str, Any]:
    """Overlay the ``[environments.<env>]`` section over a config.

    Per-environment baselines (v0.3.0): a config may carry an
    ``environments`` mapping (e.g. ``dev`` vs ``prod``) whose keys
    match the top-level config; the named environment's values win.
    Returns a new dict; the input is never mutated. An unknown or
    missing environment leaves the config unchanged.
    """
    if not env:
        return config
    environments = config.get("environments")
    if not isinstance(environments, dict):
        return config
    section = environments.get(env)
    if not isinstance(section, dict):
        return config
    return _deep_merge(json.loads(json.dumps(config)), section)


def validate_config(config: dict[str, Any]) -> list[str]:
    """Return a list of validation problems (empty = valid)."""
    problems: list[str] = []
    engine = config.get("engine")
    if not isinstance(engine, dict):
        problems.append("missing 'engine' section")
        return problems
    threshold = engine.get("anomaly_threshold")
    if not isinstance(threshold, (int, float)) or threshold <= 0:
        problems.append("'engine.anomaly_threshold' must be a positive number")
    window = engine.get("window_size")
    if not isinstance(window, int) or window < 3:
        problems.append("'engine.window_size' must be an integer >= 3")
    detectors = config.get("detectors")
    if not isinstance(detectors, dict) or not detectors:
        problems.append("missing 'detectors' section")
    taxonomy = config.get("taxonomy")
    if taxonomy is not None:
        if not isinstance(taxonomy, dict):
            problems.append("'taxonomy' must be a mapping with read_tools/send_tools lists")
        else:
            for key in ("read_tools", "send_tools"):
                tools = taxonomy.get(key)
                if tools is not None and (
                    not isinstance(tools, list) or not all(isinstance(t, str) for t in tools)
                ):
                    problems.append(f"'taxonomy.{key}' must be a list of tool-name strings")
    prompt_injection = config.get("prompt_injection")
    if prompt_injection is not None:
        if not isinstance(prompt_injection, dict):
            problems.append("'prompt_injection' must be a mapping with a patterns list")
        else:
            patterns = prompt_injection.get("patterns")
            if patterns is not None and (
                not isinstance(patterns, list) or not all(isinstance(p, str) for p in patterns)
            ):
                problems.append("'prompt_injection.patterns' must be a list of strings")
    resource_abuse = config.get("resource_abuse")
    if resource_abuse is not None:
        if not isinstance(resource_abuse, dict):
            problems.append("'resource_abuse' must be a mapping with a sigma number")
        else:
            sigma = resource_abuse.get("sigma")
            if sigma is not None and (not isinstance(sigma, (int, float)) or sigma <= 0):
                problems.append("'resource_abuse.sigma' must be a positive number")
    exfiltration = config.get("exfiltration")
    if exfiltration is not None:
        if not isinstance(exfiltration, dict):
            problems.append(
                "'exfiltration' must be a mapping with known_domains/max_payload_bytes"
            )
        else:
            domains = exfiltration.get("known_domains")
            if domains is not None and (
                not isinstance(domains, list) or not all(isinstance(d, str) for d in domains)
            ):
                problems.append("'exfiltration.known_domains' must be a list of strings")
            max_payload = exfiltration.get("max_payload_bytes")
            if max_payload is not None and (
                not isinstance(max_payload, int) or max_payload <= 0
            ):
                problems.append("'exfiltration.max_payload_bytes' must be a positive integer")
    environments = config.get("environments")
    if environments is not None and not isinstance(environments, dict):
        problems.append("'environments' must be a mapping of environment name to config")
    context_trap = config.get("context_trap")
    if context_trap is not None:
        if not isinstance(context_trap, dict):
            problems.append("'context_trap' must be a mapping of thresholds")
        else:
            for key in ("max_output_bytes", "min_repetitive_bytes"):
                value = context_trap.get(key)
                if value is not None and (not isinstance(value, int) or value <= 0):
                    problems.append(f"'context_trap.{key}' must be a positive integer")
            ratio = context_trap.get("max_compression_ratio")
            if ratio is not None and (
                not isinstance(ratio, (int, float)) or not 0 < ratio < 1
            ):
                problems.append("'context_trap.max_compression_ratio' must be between 0 and 1")
            for key in ("max_repeat_calls", "max_fetch_chain"):
                value = context_trap.get(key)
                if value is not None and (not isinstance(value, int) or value <= 1):
                    problems.append(f"'context_trap.{key}' must be an integer > 1")
            sigma = context_trap.get("sigma")
            if sigma is not None and (not isinstance(sigma, (int, float)) or sigma <= 0):
                problems.append("'context_trap.sigma' must be a positive number")
    enforcement = config.get("enforcement")
    if enforcement is not None:
        if not isinstance(enforcement, dict):
            problems.append("'enforcement' must be a mapping with enabled/block_on")
        else:
            if not isinstance(enforcement.get("enabled"), bool):
                problems.append("'enforcement.enabled' must be true or false")
            block_on = enforcement.get("block_on")
            if block_on is not None and (
                not isinstance(block_on, list)
                or not all(isinstance(s, str) for s in block_on)
                or not all(s in ("low", "medium", "high", "critical") for s in block_on)
            ):
                problems.append(
                    "'enforcement.block_on' must be a list of severities "
                    "(low, medium, high, critical)"
                )
    budget = config.get("budget")
    if budget is not None:
        if not isinstance(budget, dict):
            problems.append("'budget' must be a mapping with max_tokens_per_session")
        else:
            max_tokens = budget.get("max_tokens_per_session")
            if max_tokens is not None and (not isinstance(max_tokens, int) or max_tokens < 0):
                problems.append(
                    "'budget.max_tokens_per_session' must be an integer >= 0 (0 = disabled)"
                )
    secrets_leak = config.get("secrets_leak")
    if secrets_leak is not None:
        if not isinstance(secrets_leak, dict):
            problems.append("'secrets_leak' must be a mapping with min_entropy/patterns")
        else:
            entropy = secrets_leak.get("min_entropy")
            if entropy is not None and (
                not isinstance(entropy, (int, float)) or entropy <= 0
            ):
                problems.append("'secrets_leak.min_entropy' must be a positive number")
            patterns = secrets_leak.get("patterns")
            if patterns is not None and (
                not isinstance(patterns, list)
                or not all(
                    isinstance(p, str)
                    or (isinstance(p, dict) and isinstance(p.get("regex"), str))
                    for p in patterns
                )
            ):
                problems.append(
                    "'secrets_leak.patterns' must be a list of regex strings "
                    "or {name, regex} mappings"
                )
    notifications = config.get("notifications")
    if notifications is not None:
        if not isinstance(notifications, dict):
            problems.append("'notifications' must be a mapping of webhook/SMTP settings")
        else:
            for key in ("slack_webhook", "discord_webhook"):
                url = notifications.get(key)
                if url is not None and not isinstance(url, str):
                    problems.append(f"'notifications.{key}' must be a URL string")
            email_to = notifications.get("email_to")
            if email_to is not None and (
                not isinstance(email_to, list)
                or not all(isinstance(a, str) for a in email_to)
            ):
                problems.append("'notifications.email_to' must be a list of addresses")
            smtp = notifications.get("smtp")
            if smtp is not None and not isinstance(smtp, dict):
                problems.append("'notifications.smtp' must be a mapping")
            elif isinstance(smtp, dict):
                port = smtp.get("port")
                if port is not None and (not isinstance(port, int) or port <= 0):
                    problems.append("'notifications.smtp.port' must be a positive integer")
                for key in ("host", "user", "from"):
                    if smtp.get(key) is not None and not isinstance(smtp.get(key), str):
                        problems.append(f"'notifications.smtp.{key}' must be a string")
    output = config.get("output")
    if not isinstance(output, dict) or output.get("format") not in ("rich", "json", "sarif"):
        problems.append("'output.format' must be one of rich, json, sarif")
    gateway = config.get("gateway")
    if gateway is not None:
        if not isinstance(gateway, dict):
            problems.append("'gateway' must be a mapping with provider/host/port")
        else:
            port = gateway.get("port")
            if port is not None and (not isinstance(port, int) or not 1 <= port <= 65535):
                problems.append("'gateway.port' must be an integer 1-65535")
            host = gateway.get("host")
            if host is not None and not isinstance(host, str):
                problems.append("'gateway.host' must be a string")
            provider = gateway.get("provider")
            if provider is not None and not isinstance(provider, str):
                problems.append("'gateway.provider' must be a string")
    learning = config.get("learning")
    if learning is not None:
        if not isinstance(learning, dict):
            problems.append("'learning' must be a mapping with auto/adaptive_budget")
        else:
            for key in ("auto", "adaptive_budget"):
                if learning.get(key) is not None and not isinstance(learning.get(key), bool):
                    problems.append(f"'learning.{key}' must be true or false")
            max_events = learning.get("max_events_per_session")
            if max_events is not None and (not isinstance(max_events, int) or max_events <= 0):
                problems.append("'learning.max_events_per_session' must be a positive integer")
            max_bytes = learning.get("max_baseline_bytes")
            if max_bytes is not None and (not isinstance(max_bytes, int) or max_bytes <= 0):
                problems.append("'learning.max_baseline_bytes' must be a positive integer")
    panel = config.get("panel")
    if panel is not None:
        if not isinstance(panel, dict):
            problems.append("'panel' must be a mapping with host/port")
        else:
            port = panel.get("port")
            if port is not None and (not isinstance(port, int) or not 1 <= port <= 65535):
                problems.append("'panel.port' must be an integer 1-65535")
            host = panel.get("host")
            if host is not None and not isinstance(host, str):
                problems.append("'panel.host' must be a string")
    return problems
