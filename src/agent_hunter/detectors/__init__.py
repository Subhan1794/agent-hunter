"""Detector package exports."""

from __future__ import annotations

from agent_hunter.detectors.base import BaseDetector
from agent_hunter.detectors.drift import DriftDetector
from agent_hunter.detectors.goal_hijack import GoalHijackDetector
from agent_hunter.detectors.memory_poison import MemoryPoisonDetector
from agent_hunter.detectors.rug_pull import RugPullDetector
from agent_hunter.detectors.tool_misuse import ToolMisuseDetector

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
