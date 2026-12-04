"""Detector package exports."""

from __future__ import annotations

from agenthunter.detectors.base import BaseDetector
from agenthunter.detectors.drift import DriftDetector
from agenthunter.detectors.goal_hijack import GoalHijackDetector
from agenthunter.detectors.memory_poison import MemoryPoisonDetector
from agenthunter.detectors.rug_pull import RugPullDetector
from agenthunter.detectors.tool_misuse import ToolMisuseDetector

ALL_DETECTORS: list[type[BaseDetector]] = [
    ToolMisuseDetector,
    GoalHijackDetector,
    MemoryPoisonDetector,
    RugPullDetector,
    DriftDetector,
]

__all__ = [
    "ALL_DETECTORS",
    "BaseDetector",
    "DriftDetector",
    "GoalHijackDetector",
    "MemoryPoisonDetector",
    "RugPullDetector",
    "ToolMisuseDetector",
]
