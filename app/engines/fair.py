"""Engine 3 — FAIR (Opportunity Evaluation, Selective Disclosure & Contestable Screening).

Implements normative contracts from R25.12 (05_Engine_Mathematics.md),
07_Engineering_Specification.md (ENG-RB-06), and IV-04 CSM-09 / CSM-10 / CSM-15:
- Exact 6 requirement evaluation states (CSM-09):
    MET | GAP | UNKNOWN | EXPIRED | DISPUTED | NOT_APPLICABLE
- Distinctions: MANDATORY_STATUTORY | MANDATORY_PRACTICAL | PREFERRED
- Deterministic full matrix evaluation (re-evaluated completely on any change)
- Core invariants:
    * Missing or invalidated evidence -> UNKNOWN (NEVER auto-GAP)
    * Expired statutory proof -> EXPIRED -> PENDING_STATUTORY_VERIFY
    * Disputed evidence -> DISPUTED -> HOLD_DISPUTE_ADJUDICATION (protective hold)
    * Unknown practical evidence -> ROUTE_ALT_ASSESSMENT (alternative pathway)
    * Valid demonstrated GAP on mandatory requirement -> REJECT_UNMET_HARD (unless scoped exemption)
    * PREFERRED requirement NEVER blocks eligibility
    * NOT_APPLICABLE requires explicit authorized predicate + version scope
    * Credential status list outage -> HOLD_TEMP_OUTAGE (distinct from REVOKED)
    * Zero universal scalar score, zero pay-to-rank, zero demographic inference
- Selective disclosure & blind evaluation stripping direct PII and indirect proxies
- Strict separation of eligibility vs disposition vs human hiring decision
- Group fairness/disparity audit with k >= 3 small-group suppression + complementary suppression
- 14-day internal appeal target metadata (explicitly NOT a universal statutory deadline)
"""
from __future__ import annotations

import re
from typing import Any, Literal

from .common import (
    EngineError,
    GovernanceBlockedError,
    make_envelope,
)

REQUIREMENT_STATES = frozenset({
    "MET",
    "GAP",
    "UNKNOWN",
    "EXPIRED",
    "DISPUTED",
    "NOT_APPLICABLE",
})

REQUIREMENT_CLASSES = frozenset({
    "MANDATORY_STATUTORY",
    "MANDATORY_PRACTICAL",
    "PREFERRED",
})

DISPOSITIONS = frozenset({
    "ELIGIBLE_SHORTLIST",
    "ROUTE_ALT_ASSESSMENT",
    "PENDING_STATUTORY_VERIFY",
    "HOLD_DISPUTE_ADJUDICATION",
    "HOLD_TEMP_OUTAGE",
    "REJECT_UNMET_HARD",
})

# Indirect proxy & sensitive attributes masked in selective disclosure / blind mode
PROTECTED_AND_PROXY_ATTRIBUTES = frozenset({
    "gender",
    "caste",
    "subcaste",
    "category",
    "religion",
    "community",
    "family_income",
    "socioeconomic_status",
    "home_district",
    "home_state",
    "pincode",
    "address",
    "institution_tier",
    "college_brand",
    "college_name",
    "career_break_reason",
    "age",
    "date_of_birth",
    "dob",
    "disability_details",
    "marital_status",
    "parent_occupation",
    "photo_url",
    "name",
    "full_name",
    "student_name",
    "learner_name",
    "first_name",
    "last_name",
    "surname",
    "email",
    "phone",
    "mobile",
})

_NORMALIZED_PROTECTED = frozenset(re.sub(r"[^a-z0-9]", "", k.lower()) for k in PROTECTED_AND_PROXY_ATTRIBUTES)


def _strip_protected_recursive(value: Any, dropped: set[str], *, path: str = "", depth: int = 0) -> Any:
    if depth > 32:
        raise EngineError("Attribute nesting too deep for safe blind-mode sanitization.", code="FAIR_SANITIZE_DEPTH", http_status=422)
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for k, v in value.items():
            ks = str(k)
            norm = re.sub(r"[^a-z0-9]", "", ks.lower())
            if norm in _NORMALIZED_PROTECTED:
                dropped.add(ks)
                continue
            cleaned[ks] = _strip_protected_recursive(v, dropped, path=f"{path}.{ks}" if path else ks, depth=depth + 1)
        return cleaned
    if isinstance(value, list):
        return [_strip_protected_recursive(item, dropped, path=f"{path}[]", depth=depth + 1) for item in value]
    return value

K_SUPPRESSION_FLOOR = 3


def _evaluate_single_requirement(req: dict[str, Any], evidence: dict[str, Any] | None) -> dict[str, Any]:
    req_id = str(req["requirement_id"])
    req_class = str(req.get("requirement_class", "MANDATORY_PRACTICAL")).upper()
    if req_class not in REQUIREMENT_CLASSES:
        raise EngineError(f"Invalid requirement_class {req_class!r} for {req_id}")

    # Check explicit authorized NOT_APPLICABLE predicate & version scope
    if req.get("not_applicable_predicate_satisfied"):
        if not req.get("not_applicable_authority") or not req.get("predicate_version"):
            raise EngineError(
                f"NOT_APPLICABLE on {req_id} requires authorized predicate_version and not_applicable_authority.",
                code="FAIR_INVALID_NA_SCOPE",
                http_status=422,
            )
        return {
            "requirement_id": req_id,
            "requirement_class": req_class,
            "competency_id": req.get("competency_id"),
            "state": "NOT_APPLICABLE",
            "reason": "AUTHORIZED_PREDICATE_SCOPED_NA",
            "predicate_version": str(req["predicate_version"]),
            "blocks_eligibility": False,
            "alternative_assessment_eligible": False,
        }

    # Check verified scoped exemption before mandatory blocking
    exemption_ok = bool(
        req.get("verified_exemption_active")
        and req.get("exemption_authority")
        and req.get("exemption_scope_version")
    )

    if evidence is None:
        return {
            "requirement_id": req_id,
            "requirement_class": req_class,
            "competency_id": req.get("competency_id"),
            "state": "UNKNOWN",
            "reason": "MISSING_EVIDENCE_NEVER_AUTO_GAP",
            "blocks_eligibility": False,
            "alternative_assessment_eligible": req_class == "MANDATORY_PRACTICAL",
            "exemption_applied": exemption_ok,
        }

    ev_status = str(evidence.get("status", "UNKNOWN")).upper()
    if ev_status == "STATUS_OUTAGE":
        return {
            "requirement_id": req_id,
            "requirement_class": req_class,
            "competency_id": req.get("competency_id"),
            "state": "UNKNOWN",
            "status_outage": True,
            "reason": "CREDENTIAL_STATUS_LIST_UNREACHABLE_NOT_REVOKED",
            "blocks_eligibility": False,
            "alternative_assessment_eligible": False,
            "exemption_applied": exemption_ok,
        }
    if ev_status == "DISPUTED":
        return {
            "requirement_id": req_id,
            "requirement_class": req_class,
            "competency_id": req.get("competency_id"),
            "state": "DISPUTED",
            "reason": "ACTIVE_DISPUTE_PROTECTIVE_HOLD",
            "blocks_eligibility": False,
            "alternative_assessment_eligible": False,
            "exemption_applied": exemption_ok,
        }
    if ev_status == "EXPIRED":
        return {
            "requirement_id": req_id,
            "requirement_class": req_class,
            "competency_id": req.get("competency_id"),
            "state": "EXPIRED",
            "reason": (
                "STATUTORY_PROOF_EXPIRED_PENDING_VERIFICATION"
                if req_class == "MANDATORY_STATUTORY"
                else "EVIDENCE_EXPIRED_REVERIFY"
            ),
            "blocks_eligibility": False,
            "alternative_assessment_eligible": req_class == "MANDATORY_PRACTICAL",
            "exemption_applied": exemption_ok,
        }
    if ev_status in {"INVALIDATED", "MISSING", "UNKNOWN", "REVOKED"}:
        reason = (
            "CREDENTIAL_REVOKED_EXPLICITLY"
            if ev_status == "REVOKED"
            else "INVALIDATED_OR_MISSING_NEVER_AUTO_GAP"
        )
        return {
            "requirement_id": req_id,
            "requirement_class": req_class,
            "competency_id": req.get("competency_id"),
            "state": "UNKNOWN",
            "credential_revoked": ev_status == "REVOKED",
            "reason": reason,
            "blocks_eligibility": False,
            "alternative_assessment_eligible": req_class == "MANDATORY_PRACTICAL",
            "exemption_applied": exemption_ok,
        }
    if ev_status == "DEMONSTRATED_GAP":
        blocks = (req_class in {"MANDATORY_STATUTORY", "MANDATORY_PRACTICAL"}) and not exemption_ok
        return {
            "requirement_id": req_id,
            "requirement_class": req_class,
            "competency_id": req.get("competency_id"),
            "state": "GAP",
            "reason": "VERIFIED_SCOPED_EXEMPTION_APPLIED" if exemption_ok else "VALID_DEMONSTRATED_GAP",
            "blocks_eligibility": blocks,
            "alternative_assessment_eligible": False,
            "exemption_applied": exemption_ok,
        }
    if ev_status == "MET":
        return {
            "requirement_id": req_id,
            "requirement_class": req_class,
            "competency_id": req.get("competency_id"),
            "state": "MET",
            "reason": "VERIFIED_EVIDENCE_SATISFIES_PREDICATE",
            "blocks_eligibility": False,
            "alternative_assessment_eligible": False,
            "exemption_applied": exemption_ok,
        }

    # Unknown/unrecognized status fails safe to UNKNOWN, never GAP
    return {
        "requirement_id": req_id,
        "requirement_class": req_class,
        "competency_id": req.get("competency_id"),
        "state": "UNKNOWN",
        "reason": f"UNRECOGNIZED_EVIDENCE_STATE:{ev_status}",
        "blocks_eligibility": False,
        "alternative_assessment_eligible": req_class == "MANDATORY_PRACTICAL",
        "exemption_applied": exemption_ok,
    }


def evaluate_fair_matrix(
    *,
    learner_ref: str,
    opportunity_id: str,
    requirements: list[dict[str, Any]],
    evidence_by_requirement: dict[str, dict[str, Any]],
    pay_to_rank_requested: bool = False,
    tenant_id: int | None = None,
) -> dict[str, Any]:
    """Deterministic full-matrix 6-state FAIR evaluation (CSM-09 / CSM-10 / ENG-RB-06)."""
    if pay_to_rank_requested:
        raise GovernanceBlockedError(
            "Pay-to-rank is strictly forbidden in FAIR evaluation.",
            code="PAY_TO_RANK_FORBIDDEN",
        )
    if not requirements:
        raise EngineError("FAIR evaluation requires at least one requirement.", code="EMPTY_REQUIREMENTS")

    matrix = [
        _evaluate_single_requirement(req, evidence_by_requirement.get(str(req["requirement_id"])))
        for req in requirements
    ]

    # Mandatory checks only (PREFERRED NEVER blocks!)
    mandatory = [r for r in matrix if r["requirement_class"] in {"MANDATORY_STATUTORY", "MANDATORY_PRACTICAL"}]
    has_dispute = any(r["state"] == "DISPUTED" for r in mandatory)
    has_outage = any(bool(r.get("status_outage")) for r in mandatory)
    has_stat_expired_or_unknown = any(
        r["requirement_class"] == "MANDATORY_STATUTORY"
        and r["state"] in {"EXPIRED", "UNKNOWN"}
        and not r.get("exemption_applied")
        for r in mandatory
    )
    has_prac_alt = any(
        r["requirement_class"] == "MANDATORY_PRACTICAL"
        and r["state"] in {"UNKNOWN", "EXPIRED"}
        and not r.get("exemption_applied")
        for r in mandatory
    )
    has_hard_gap = any(bool(r["blocks_eligibility"]) for r in mandatory)

    # Conservative protective precedence (ENG-RB-06 local canonical pending external ratification)
    if has_dispute:
        disposition = "HOLD_DISPUTE_ADJUDICATION"
        disp_reason = "Active dispute on mandatory requirement triggers immediate protective hold."
    elif has_outage:
        disposition = "HOLD_TEMP_OUTAGE"
        disp_reason = "Credential status list outage triggers temporary hold (distinct from revocation)."
    elif has_stat_expired_or_unknown:
        disposition = "PENDING_STATUTORY_VERIFY"
        disp_reason = "Expired or unverified statutory requirement awaits authoritative verification."
    elif has_prac_alt:
        disposition = "ROUTE_ALT_ASSESSMENT"
        disp_reason = "Unknown or expired practical requirement routes to non-punitive alternative assessment."
    elif has_hard_gap:
        disposition = "REJECT_UNMET_HARD"
        disp_reason = "Valid demonstrated GAP on mandatory requirement without active exemption."
    else:
        disposition = "ELIGIBLE_SHORTLIST"
        disp_reason = "All mandatory requirements satisfied, exempt, or scoped NOT_APPLICABLE."

    state_counts = {s: sum(1 for r in matrix if r["state"] == s) for s in sorted(REQUIREMENT_STATES)}

    payload = {
        "learner_ref": learner_ref,
        "opportunity_id": opportunity_id,
        "requirement_evaluation": {
            "matrix": matrix,
            "state_counts": state_counts,
            "full_matrix_evaluated": True,
        },
        "disposition": {
            "status": disposition,
            "reason": disp_reason,
            "precedence_order": [
                "HOLD_DISPUTE_ADJUDICATION",
                "HOLD_TEMP_OUTAGE",
                "PENDING_STATUTORY_VERIFY",
                "ROUTE_ALT_ASSESSMENT",
                "REJECT_UNMET_HARD",
                "ELIGIBLE_SHORTLIST",
            ],
            "eng_rb_06_governance_status": "LOCAL_CANONICAL_PENDING_EXTERNAL_RATIFICATION",
        },
        # Strict separation: eligibility != disposition != human hiring decision
        "human_hiring_decision": None,
        "human_decision_required_for_hiring": True,
        "universal_scalar_score": None,
        "pay_to_rank_used": False,
        "demographic_inference_used": False,
        "appeal_policy": {
            "appealable": True,
            "internal_target_days": 14,
            "statutory_deadline": False,
            "note": "14-day internal appeal target; not a universal statutory deadline.",
        },
    }
    return make_envelope(
        engine_id="FAIR",
        tenant_id=tenant_id,
        input_obj={
            "learner_ref": learner_ref,
            "opportunity_id": opportunity_id,
            "requirements": requirements,
            "evidence_by_requirement": evidence_by_requirement,
        },
        payload=payload,
        explanations=[
            "Full 6-state requirement matrix evaluated deterministically without scalar score collapse.",
            "Missing or invalidated evidence is classified UNKNOWN (never auto-GAP); PREFERRED never blocks.",
            "Eligibility evaluation, workflow disposition, and human hiring decision remain strictly separated.",
        ],
        human_authority_required=True,
    ).to_dict()


def apply_selective_disclosure(
    *,
    evaluation_payload: dict[str, Any],
    consented_requirement_ids: set[str] | list[str] | None,
    learner_attributes: dict[str, Any] | None = None,
    blind_mode: bool = True,
) -> dict[str, Any]:
    """Strip unconsented requirements, direct PII, and indirect demographic proxies before recruiter view."""
    consented = set(str(x) for x in consented_requirement_ids) if consented_requirement_ids is not None else None
    matrix = (evaluation_payload.get("requirement_evaluation") or {}).get("matrix") or []
    disclosed_rows: list[dict[str, Any]] = []
    withheld_count = 0

    for row in matrix:
        rid = str(row.get("requirement_id"))
        if consented is not None and rid not in consented:
            withheld_count += 1
            disclosed_rows.append({
                "requirement_id": rid,
                "requirement_class": row.get("requirement_class"),
                "state": "WITHHELD_BY_LEARNER_CONSENT",
            })
        else:
            disclosed_rows.append(dict(row))

    dropped_proxy_keys: set[str] = set()
    if blind_mode:
        masked_attrs = _strip_protected_recursive(learner_attributes or {}, dropped_proxy_keys)
    else:
        masked_attrs = dict(learner_attributes or {})

    return {
        "blind_mode": blind_mode,
        "disclosed_matrix": disclosed_rows,
        "withheld_requirements_count": withheld_count,
        "visible_attributes": masked_attrs,
        "masked_proxy_and_pii_keys": sorted(dropped_proxy_keys),
        "disposition": evaluation_payload.get("disposition"),
        "human_hiring_decision": None,
    }


def compute_disparity_audit(
    *,
    group_counts: dict[str, dict[str, int]],
    min_group_size: int = K_SUPPRESSION_FLOOR,
) -> dict[str, Any]:
    """Group fairness/disparity audit enforcing k >= 3 suppression + complementary suppression."""
    if min_group_size < K_SUPPRESSION_FLOOR:
        raise EngineError(f"min_group_size cannot be lower than {K_SUPPRESSION_FLOOR}", code="PRIVACY_FLOOR_VIOLATION")

    # Identify primary suppressed groups (total < min_group_size)
    totals: dict[str, int] = {}
    for grp, stats in sorted(group_counts.items()):
        t = int(stats.get("total", 0))
        el = int(stats.get("eligible", 0))
        if t < 0 or el < 0 or el > t:
            raise EngineError(f"Invalid counts for group {grp}: total={t}, eligible={el}", code="INVALID_COUNTS")
        totals[grp] = t

    suppressed: set[str] = {g for g, t in totals.items() if t < min_group_size}

    # Complementary suppression: if exactly 1 group is suppressed and >= 2 groups exist,
    # suppress the next smallest group so totals cannot be recovered by subtraction.
    if len(suppressed) == 1 and len(totals) >= 2:
        remaining = sorted(
            ((t, g) for g, t in totals.items() if g not in suppressed),
            key=lambda pair: (pair[0], pair[1]),
        )
        suppressed.add(remaining[0][1])

    published_groups: dict[str, dict[str, Any]] = {}
    rates: list[float] = []
    for grp in sorted(group_counts):
        if grp in suppressed:
            published_groups[grp] = {
                "suppressed": True,
                "reason": "SMALL_GROUP_OR_COMPLEMENTARY_SUPPRESSION",
                "total": None,
                "eligible": None,
                "selection_rate": None,
            }
        else:
            t = totals[grp]
            el = int(group_counts[grp]["eligible"])
            rate = round(el / t, 4) if t > 0 else 0.0
            rates.append(rate)
            published_groups[grp] = {
                "suppressed": False,
                "total": t,
                "eligible": el,
                "selection_rate": rate,
            }

    max_diff: float | None = None
    if len(rates) >= 2:
        max_diff = round(max(rates) - min(rates), 4)

    return {
        "k_suppression_floor": min_group_size,
        "suppressed_groups_count": len(suppressed),
        "complementary_suppression_applied": len(suppressed) >= 2,
        "groups": published_groups,
        "max_selection_rate_gap": max_diff,
        "publishable": len(suppressed) < len(group_counts),
        "note": "Disparity audit never triggers automatic hiring changes; human governance review required.",
    }
