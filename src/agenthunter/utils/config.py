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
    },
    # Semantic tool taxonomy (v0.2.0): role lists for the exfiltration
    # detector and the 2-gram read→send suppression. A user-supplied
    # list replaces the corresponding default wholesale.
    "taxonomy": {
        "read_tools": ["read_file", "read", "get", "fetch", "search", "query", "download"],
        "send_tools": ["http_post", "send_email", "upload", "webhook", "post", "send"],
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
    output = config.get("output")
    if not isinstance(output, dict) or output.get("format") not in ("rich", "json", "sarif"):
        problems.append("'output.format' must be one of rich, json, sarif")
    return problems
