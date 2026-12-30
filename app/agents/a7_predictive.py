"""A7 — Predictive Analytics (ISOLATED CONTRACTS & EVALUATION HARNESS ONLY — MANDATORILY_DISABLED).

Per IV-06 v1.1 and IV-07 v2.1:
- A7 is MANDATORILY_DISABLED until approved Zone E views, k-floor helpers, G1-G8 admission,
  and independent verification pass.
- Runtime execution ALWAYS raises A7MandatorilyDisabledError.
- Defines ONLY read-only aggregate view contracts, k-floor & OPE ESS/overlap precondition checks,
  and an offline governance verification harness.
"""
from __future__ import annotations

from typing import Any

from ..engines.common import A7MandatorilyDisabledError

A7_STATUS = "MANDATORILY_DISABLED"

A7_APPROVED_VIEW_CONTRACTS: tuple[str, ...] = (
    "zone_e_research.vw_a7_model_cards_summary",
    "zone_e_research.vw_a7_dif_drift_aggregates",
    "zone_e_research.vw_a7_ope_ess_aggregates",
)


def execute_a7(*args: Any, **kwargs: Any) -> Any:
    """Unconditionally blocked — A7 must never execute."""
    raise A7MandatorilyDisabledError(
        "A7 (Predictive Analytics) is MANDATORILY_DISABLED and cannot be executed, promoted, "
        "used to alter thresholds, or used to close appeals.",
        code="A7_MANDATORILY_DISABLED",
    )


def validate_ope_preconditions(
    *,
    effective_sample_size: float,
    min_propensity_score: float,
    all_outcomes_missing: bool,
    min_ess: float = 30.0,
    min_overlap: float = 0.05,
) -> dict[str, Any]:
    """Offline contract checker enforcing OPE overlap/positivity/ESS and abstention on invalid estimates."""
    reasons: list[str] = []
    if all_outcomes_missing:
        reasons.append("ALL_OUTCOMES_MISSING_NO_IMPUTATION_ALLOWED")
    if effective_sample_size < min_ess:
        reasons.append(f"ESS_BELOW_MIN:{effective_sample_size}<{min_ess}")
    if min_propensity_score < min_overlap:
        reasons.append(f"PROPENSITY_OVERLAP_VIOLATION:{min_propensity_score}<{min_overlap}")
    return {
        "valid_for_offline_research_only": len(reasons) == 0,
        "abstain": len(reasons) > 0,
        "reasons": reasons,
        "a7_execution_permitted": False,
        "a7_status": A7_STATUS,
    }


def validate_k_floor_contract(*, cohort_size: int, approved_k_floor: int = 5) -> dict[str, Any]:
    """Verify aggregate cohort satisfies approved Zone E k-floor without activating A7."""
    floor = max(3, int(approved_k_floor))
    return {
        "cohort_size": int(cohort_size),
        "approved_k_floor": floor,
        "suppressed": int(cohort_size) < floor,
        "a7_execution_permitted": False,
        "a7_status": A7_STATUS,
    }
