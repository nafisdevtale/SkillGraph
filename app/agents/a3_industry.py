"""A3 — Industry Intelligence (crosswalk & signal summary only; never fabricates labour forecasts)."""
from __future__ import annotations

from typing import Any


def deterministic_fallback(purpose: str, data: dict[str, Any]) -> dict[str, Any]:
    skill = str(data.get("query_skill", "unknown"))
    channel = str(data.get("channel", "CH-1"))
    return {
        "advisory_only": True,
        "human_approval_required": True,
        "authoritative_write_performed": False,
        "csm26_state": "UNAVAILABLE_DETERMINISTIC_FALLBACK_ACTIVE",
        "fallback_used": True,
        "summary": (
            f"Deterministic crosswalk note for skill '{skill}' in channel {channel}. "
            "DS-01..27 acquisition is pending; no authoritative labour forecast is asserted."
        ),
        "citations": [],
        "crosswalk_suggestions": [
            {
                "query_skill": skill,
                "channel": channel,
                "mapping_status": "SYNTHETIC_COLD_START_PENDING_DS01_27",
                "conf_14_status": "OPEN_DECISION_NO_RUBRIC_EQUIVALENCE",
            }
        ],
        "data_status": "SYNTHETIC_COLD_START_NOT_AUTHORITATIVE",
        "labour_forecast_fabricated": False,
    }
