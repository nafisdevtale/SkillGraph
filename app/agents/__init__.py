"""SkillGraph Eight Advisory AI Components (A0-A7) & Shared Local AI Runtime.

All AI inference and autonomous agent execution are DISABLED BY DEFAULT.
A7 (Predictive Analytics) is MANDATORILY_DISABLED and unconditionally blocked.
Zero mandatory external AI APIs; deterministic fallbacks work fully offline.
"""
from __future__ import annotations

from .runtime import (
    ALLOWLIST_TUPLES,
    BOUNDED_INFERENCE_LIMITS,
    FORBIDDEN_AUTHORITY_IMPERATIVES,
    MODEL_REGISTRY,
    PROMPT_PROFILES,
    DisabledLocalAdapter,
    LocalHttpLoopbackAdapter,
    LocalRuntimeAdapter,
    invoke_agent_brokered,
    run_offline_agent_evaluation,
)

__all__ = [
    "ALLOWLIST_TUPLES",
    "BOUNDED_INFERENCE_LIMITS",
    "FORBIDDEN_AUTHORITY_IMPERATIVES",
    "MODEL_REGISTRY",
    "PROMPT_PROFILES",
    "DisabledLocalAdapter",
    "LocalHttpLoopbackAdapter",
    "LocalRuntimeAdapter",
    "invoke_agent_brokered",
    "run_offline_agent_evaluation",
]
