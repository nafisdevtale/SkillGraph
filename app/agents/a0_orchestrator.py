"""A0 — Central Orchestrator (advisory routing & budget checks only; NO superuser, NO A7 routing)."""
from __future__ import annotations

import re
from typing import Any

from ..engines.common import A7MandatorilyDisabledError, EngineError


def route_intent(intent_text: str, requested_agent: str | None = None) -> dict[str, Any]:
    """Deterministically map learner/assessor intent to an advisory specialist (never A7)."""
    norm_req = (requested_agent or "").strip().upper()
    if norm_req == "A7":
        raise A7MandatorilyDisabledError(
            "A0 refuses to route any request to A7 (MANDATORILY_DISABLED).",
            code="A7_ROUTING_FORBIDDEN",
        )
    if norm_req:
        if norm_req in {"A0", "A1", "A2", "A3", "A4", "A5", "A6"}:
            return {"routed_agent": norm_req, "suggested_purpose": _default_purpose(norm_req), "blocked_reason": None}
        raise EngineError(
            f"Unknown requested_agent '{requested_agent}'; allowed targets are A0-A6 (A7 is MANDATORILY_DISABLED).",
            code="UNKNOWN_AGENT_TARGET",
            http_status=422,
        )
    text = re.sub(r"\s+", " ", (intent_text or "")).strip().lower()
    # A7 / predictive / drift / OPE blocking MUST take precedence over A1-A6 keywords
    if (
        re.search(r"\ba7\b", text)
        or re.search(r"\bope\b", text)
        or any(k in text for k in ("predictive analytics", "predict", "drift", "model card"))
    ):
        return {
            "routed_agent": None,
            "suggested_purpose": None,
            "blocked_reason": "A7_MANDATORILY_DISABLED",
        }
    if any(k in text for k in ("evidence", "upload", "repo", "commit", "artifact", "metadata")):
        return {"routed_agent": "A1", "suggested_purpose": "PARSE_ARTIFACT_METADATA", "blocked_reason": None}
    if any(k in text for k in ("rubric", "uncertainty", "verify", "probe", "bars")):
        return {"routed_agent": "A2", "suggested_purpose": "CLARIFY_BARS_RUBRIC", "blocked_reason": None}
    if any(k in text for k in ("industry", "crosswalk", "occupation", "foresight", "market")):
        return {"routed_agent": "A3", "suggested_purpose": "EXPLAIN_OCCUPATIONAL_CROSSWALK", "blocked_reason": None}
    if any(k in text for k in ("gap", "hint", "pareto", "plan", "scaffold", "learn")):
        return {"routed_agent": "A4", "suggested_purpose": "DELIVER_SOCRATIC_HINT", "blocked_reason": None}
    if any(k in text for k in ("mock", "interview", "practice")):
        return {"routed_agent": "A5", "suggested_purpose": "CONDUCT_MOCK_INTERVIEW_TURN", "blocked_reason": None}
    if any(k in text for k in ("apply", "placement", "fair", "notice", "rpl", "appeal", "disclosure")):
        return {"routed_agent": "A6", "suggested_purpose": "EXPLAIN_FAIR_NOTICE_PLAIN_LANGUAGE", "blocked_reason": None}
    return {"routed_agent": "A4", "suggested_purpose": "EXPLAIN_PARETO_TRADEOFF", "blocked_reason": None}


def _default_purpose(agent_id: str) -> str:
    return {
        "A0": "ROUTE_INTENT",
        "A1": "PARSE_ARTIFACT_METADATA",
        "A2": "CLARIFY_BARS_RUBRIC",
        "A3": "EXPLAIN_OCCUPATIONAL_CROSSWALK",
        "A4": "DELIVER_SOCRATIC_HINT",
        "A5": "CONDUCT_MOCK_INTERVIEW_TURN",
        "A6": "EXPLAIN_FAIR_NOTICE_PLAIN_LANGUAGE",
    }[agent_id]


def deterministic_fallback(purpose: str, data: dict[str, Any]) -> dict[str, Any]:
    routing = route_intent(str(data.get("intent_text", "")), data.get("requested_agent"))
    if routing["blocked_reason"]:
        summary = "Routing request blocked: target capability A7 is MANDATORILY_DISABLED."
    elif purpose == "CHECK_QUOTA_BUDGET":
        summary = "Local deterministic mode active: zero paid inference quota consumed; queue limit is 8."
    elif purpose == "EXPLAIN_WORKFLOW_STEP":
        summary = "Use deterministic engine workflows (UCEV -> CARE -> RISE -> FAIR) with human sign-off at authoritative gates."
    else:
        summary = (
            f"Deterministic A0 routed intent to {routing['routed_agent']} "
            f"({routing['suggested_purpose']}). AI inference is disabled by default."
        )
    return {
        "advisory_only": True,
        "human_approval_required": True,
        "authoritative_write_performed": False,
        "csm26_state": "UNAVAILABLE_DETERMINISTIC_FALLBACK_ACTIVE",
        "fallback_used": True,
        "summary": summary,
        "citations": [],
        "routed_agent": routing["routed_agent"],
        "suggested_purpose": routing["suggested_purpose"],
        "blocked_reason": routing["blocked_reason"],
        "quota_remaining": 8,
    }
