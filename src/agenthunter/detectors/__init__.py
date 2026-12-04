"""Detector package exports."""

from __future__ import annotations

from agenthunter.detectors.base import BaseDetector
from agenthunter.detectors.context_trap import ContextTrapDetector
from agenthunter.detectors.drift import DriftDetector
from agenthunter.detectors.exfiltration import ExfiltrationDetector
from agenthunter.detectors.goal_hijack import GoalHijackDetector
from agenthunter.detectors.memory_poison import MemoryPoisonDetector
from agenthunter.detectors.prompt_injection import PromptInjectionDetector
from agenthunter.detectors.resource_abuse import ResourceAbuseDetector
from agenthunter.detectors.rug_pull import RugPullDetector
from agenthunter.detectors.secrets_leak import SecretsLeakDetector
from agenthunter.detectors.tool_misuse import ToolMisuseDetector

ALL_DETECTORS: list[type[BaseDetector]] = [
    ToolMisuseDetector,
    ExfiltrationDetector,
    GoalHijackDetector,
    MemoryPoisonDetector,
    RugPullDetector,
    DriftDetector,
    PromptInjectionDetector,
    ResourceAbuseDetector,
    ContextTrapDetector,
    SecretsLeakDetector,
]

__all__ = [
    "ALL_DETECTORS",
    "BaseDetector",
    "ContextTrapDetector",
    "DriftDetector",
    "ExfiltrationDetector",
    "GoalHijackDetector",
    "MemoryPoisonDetector",
    "PromptInjectionDetector",
    "ResourceAbuseDetector",
    "RugPullDetector",
    "SecretsLeakDetector",
    "ToolMisuseDetector",
]
