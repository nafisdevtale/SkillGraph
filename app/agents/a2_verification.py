"""A2 — Skill Verification (rubric clarification & probe drafting only; never grades or signs)."""
from __future__ import annotations

from typing import Any


def deterministic_fallback(purpose: str, data: dict[str, Any]) -> dict[str, Any]:
    comp = str(data.get("competency_id", "unknown"))
    rubric = str(data.get("rubric_label", "BARS-default"))
    u6 = data.get("uncertainty_6d") or {}
    high_dims = sorted(k for k, v in u6.items() if isinstance(v, (int, float)) and v > 0.5)
    probes = [
        f"Ask learner to demonstrate '{comp}' independently on a perturbed problem variant.",
        f"Request authentic artifact provenance trace tied to rubric '{rubric}'.",
    ]
    if high_dims:
        probes.append(f"Target elevated uncertainty dimensions: {', '.join(high_dims)}.")
    return {
        "advisory_only": True,
        "human_approval_required": True,
        "authoritative_write_performed": False,
        "csm26_state": "UNAVAILABLE_DETERMINISTIC_FALLBACK_ACTIVE",
        "fallback_used": True,
        "summary": (
            f"Deterministic rubric guidance for '{comp}' ({rubric}). "
            f"Elevated uncertainty dims: {high_dims or 'none reported'}. Human assessor decision required."
        ),
        "citations": [],
        "clarification_points": [
            f"Rubric '{rubric}' separates historical contribution T from current proficiency S.",
            "Formative practice never substitutes for summative human verification.",
        ],
        "suggested_micro_probes": probes,
        "authoritative_grade_assigned": False,
        "credential_signed": False,
    }
