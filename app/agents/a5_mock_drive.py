"""A5 — Mock Drive (voluntary formative practice only; zero punitive screening or leakage)."""
from __future__ import annotations

from typing import Any


def deterministic_fallback(purpose: str, data: dict[str, Any]) -> dict[str, Any]:
    role_title = str(data.get("role_title", "target role"))
    topic = str(data.get("topic", "core competency"))
    resp_len = len(str(data.get("learner_response", "")).strip())
    return {
        "advisory_only": True,
        "human_approval_required": True,
        "authoritative_write_performed": False,
        "csm26_state": "UNAVAILABLE_DETERMINISTIC_FALLBACK_ACTIVE",
        "fallback_used": True,
        "summary": (
            f"Voluntary formative mock turn for '{role_title}' on '{topic}' ({resp_len} chars received). "
            "Strictly excluded from summative recruitment screening."
        ),
        "citations": [],
        "follow_up_question": (
            f"Walk through a concrete trade-off you would evaluate when applying '{topic}' in a '{role_title}' setting."
        ),
        "formative_feedback_points": [
            "State the problem boundary, your verifiable contribution, and how you checked correctness.",
            "This session is practice-only and is never shared with recruiters.",
        ],
        "formative_only": True,
        "summative_screening_leakage": False,
    }
