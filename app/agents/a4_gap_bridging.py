"""A4 — Gap-Bridging (Socratic hints & Pareto/constraint explanations; never promises unconfirmed resources)."""
from __future__ import annotations

from typing import Any


def deterministic_fallback(purpose: str, data: dict[str, Any]) -> dict[str, Any]:
    comp = str(data.get("competency_id", "unknown"))
    stage = str(data.get("scaffold_stage", "GUIDED_COMPLETION"))
    assist = str(data.get("assistance_level", "L3"))
    confirmed = bool(data.get("resource_confirmed", False))
    prompts = [
        f"Before checking the solution for '{comp}', state the key constraint or invariant you must satisfy.",
        f"Identify one edge case that would break your current approach at stage {stage} ({assist}).",
    ]
    constraint_notes = [
        "7D developmental frontier and 5D career foresight frontier are kept separate without scalar collapse.",
        "Resource status is CONFIRMED." if confirmed else "Resource is NOT confirmed (HELD is not guaranteed access).",
    ]
    return {
        "advisory_only": True,
        "human_approval_required": True,
        "authoritative_write_performed": False,
        "csm26_state": "UNAVAILABLE_DETERMINISTIC_FALLBACK_ACTIVE",
        "fallback_used": True,
        "summary": (
            f"Deterministic Socratic coaching for '{comp}' at {stage} ({assist}). "
            "No direct answer spoon-fed and no unconfirmed resource promised."
        ),
        "citations": [],
        "socratic_prompts": prompts,
        "constraint_notes": constraint_notes,
        "unconfirmed_resource_promised": False,
        "direct_answer_spoonfed": False,
    }
