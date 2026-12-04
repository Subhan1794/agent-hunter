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
    output = config.get("output")
    if not isinstance(output, dict) or output.get("format") not in ("rich", "json", "sarif"):
        problems.append("'output.format' must be one of rich, json, sarif")
    return problems
