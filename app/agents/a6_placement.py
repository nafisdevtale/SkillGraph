"""A6 — Placement Orchestration (disclosure checklists, RPL draft & plain-language FAIR notices; no proxy filtering)."""
from __future__ import annotations

from typing import Any


def deterministic_fallback(purpose: str, data: dict[str, Any]) -> dict[str, Any]:
    opp = str(data.get("opportunity_id", "unknown"))
    disp = str(data.get("disposition_status", "UNKNOWN"))
    counts = data.get("fair_state_counts") or {}
    return {
        "advisory_only": True,
        "human_approval_required": True,
        "authoritative_write_performed": False,
        "csm26_state": "UNAVAILABLE_DETERMINISTIC_FALLBACK_ACTIVE",
        "fallback_used": True,
        "summary": (
            f"Plain-language FAIR guidance for opportunity '{opp}' (disposition: {disp}). "
            "Eligibility evaluation never makes the human hiring decision and never applies proxy filtering."
        ),
        "citations": [],
        "checklist_items": [
            "Review which requirements will be disclosed to the employer before consenting.",
            "Verify that missing or outdated evidence is marked UNKNOWN or EXPIRED (never auto-GAP).",
            "If you disagree with any outcome, you may submit a free internal appeal (14-day target).",
        ],
        "plain_language_notice": (
            f"Current workflow status for '{opp}' is '{disp}'. State counts: {dict(sorted(counts.items()))}. "
            "Only authorized humans can make hiring or credit-award decisions."
        ),
        "proxy_filtering_applied": False,
        "hiring_decision_made": False,
    }
