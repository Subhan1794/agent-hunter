"""Engine package exports.

Lazy (PEP 562) — importing ``agenthunter.engine`` must not pull in
the pipeline, because the pipeline imports the detectors and the
detectors import the baseline: an eager import here created a
circular import whenever a detectors submodule was imported first
(``detectors -> base -> engine.baseline -> engine -> pipeline ->
detectors``). Attribute access imports the owning submodule on
demand; direct submodule imports (``agenthunter.engine.pipeline``)
work unchanged.
"""

from __future__ import annotations

from typing import Any

_LAZY: dict[str, str] = {
    "Baseline": "agenthunter.engine.baseline",
    "FalsePositiveGate": "agenthunter.engine.gates",
    "NegativeResultGate": "agenthunter.engine.gates",
    "apply_gates": "agenthunter.engine.gates",
    "ATLAS_MAP": "agenthunter.engine.mapper",
    "map_anomaly": "agenthunter.engine.mapper",
    "map_sequence": "agenthunter.engine.mapper",
    "ADAPTERS": "agenthunter.engine.pipeline",
    "Pipeline": "agenthunter.engine.pipeline",
    "PipelineResult": "agenthunter.engine.pipeline",
    "Scorer": "agenthunter.engine.scorer",
}

__all__ = sorted(_LAZY)


def __getattr__(name: str) -> Any:
    """Import the owning submodule on first attribute access."""
    module_name = _LAZY.get(name)
    if module_name is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    import importlib

    module = importlib.import_module(module_name)
    value = getattr(module, name)
    globals()[name] = value
    return value
