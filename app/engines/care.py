"""Engine 2 — CARE (Constraint-Aware Resource & Education Optimisation).

Implements normative contracts from R25.12 (05_Engine_Mathematics.md),
SG-MASTER-PRD-v2.0.md §9-10, and IV-04 CSM-08 / CSM-22:
- CARE-E (Exploration), CARE-P (Constraint-aware Planning), CARE-A (Adaptive Mastery)
- 5-component mastery vector M = (K, P, R, T, I): Knowledge, Procedure, Retention, Transfer, Independence
- Separate POMDP transition and observation models conditional on assistance tier & context
- 4 scaffold stages (WORKED_EXAMPLE, GUIDED_COMPLETION, INDEPENDENT_BUILD, PERTURBED_TRANSFER)
- 6 assistance tiers (L5 down to L0); formative practice strictly blocked from summative screening
- Stage 1 hard feasibility filtering at time of use:
    * prerequisites, statutory authority, safety, accessibility
    * confirmed resources ONLY (HELD is explicitly UNCONFIRMED_RESOURCE, never promised)
    * calendar/exam conflicts, weekly time including rest/care/work/commute
    * exact integer-paise dated ledger: B_m = B_{m-1} + Y_m - E_m - C_m >= R_m >= 0
      evaluated at every dated payment prefix (ENG-RB-01)
    * unrounded utilization check (e.g. 80.004 > 80.0 rejected, never rounded down)
- Stage 2 Pareto frontier optimization producing TWO SEPARATE non-collapsed frontiers:
    * 7D Developmental Frontier (gain, reuse, accessibility, occupational_diversity,
      feasibility_margin, scenario_stability, neg_directional_transition_cost)
    * 5D Career Foresight Frontier (omitting gain and reuse)
  Strictly NO scalar composite score collapse.
"""
from __future__ import annotations

import math
from dataclasses import asdict, dataclass, field
from typing import Any, Literal

from .common import (
    EngineError,
    make_envelope,
    paise_to_rupees_str,
    rupees_to_paise,
)

SCAFFOLD_STAGES: tuple[str, ...] = (
    "WORKED_EXAMPLE",
    "GUIDED_COMPLETION",
    "INDEPENDENT_BUILD",
    "PERTURBED_TRANSFER",
)

ASSISTANCE_LEVELS: tuple[str, ...] = ("L5", "L4", "L3", "L2", "L1", "L0")

PLAN_DECISIONS = frozenset({"ACCEPT", "REJECT", "DISMISS"})

FEASIBILITY_STATUSES = frozenset({
    "FEASIBLE",
    "INFEASIBLE",
    "MISSING_INPUTS",
    "TIMEOUT",
    "UNCONFIRMED_RESOURCE",
})

DEVELOPMENTAL_7D_KEYS: tuple[str, ...] = (
    "gain",
    "reuse",
    "accessibility",
    "occupational_diversity",
    "feasibility_margin",
    "scenario_stability",
    "neg_directional_transition_cost",
)

FORESIGHT_5D_KEYS: tuple[str, ...] = (
    "accessibility",
    "occupational_diversity",
    "feasibility_margin",
    "scenario_stability",
    "neg_directional_transition_cost",
)


def _clamp01(x: float) -> float:
    return round(max(0.0, min(1.0, float(x))), 6)


def _check_01(val: float, name: str) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val):
        raise EngineError(f"{name} must be a finite number in [0, 1]", code="INVALID_MASTERY")
    if val < 0.0 or val > 1.0:
        raise EngineError(f"{name} must be in [0.0, 1.0], got {val}", code="INVALID_MASTERY")
    return float(val)


@dataclass(frozen=True)
class MasteryVector5D:
    """M = (K, P, R, T, I): Knowledge, Procedure, Retention, Transfer, Independence."""

    K: float
    P: float
    R: float
    T: float
    I: float

    def __post_init__(self) -> None:
        for dim in ("K", "P", "R", "T", "I"):
            _check_01(getattr(self, dim), f"mastery.{dim}")

    def to_dict(self) -> dict[str, float]:
        return asdict(self)


def scaffold_for_assistance(assistance_level: str) -> str:
    if assistance_level not in ASSISTANCE_LEVELS:
        raise EngineError(f"Invalid assistance_level {assistance_level!r}; expected {ASSISTANCE_LEVELS}")
    if assistance_level in {"L5", "L4"}:
        return "WORKED_EXAMPLE"
    if assistance_level in {"L3", "L2"}:
        return "GUIDED_COMPLETION"
    if assistance_level == "L1":
        return "INDEPENDENT_BUILD"
    return "PERTURBED_TRANSFER"


def pomdp_mastery_step(
    *,
    current: MasteryVector5D,
    action: Literal["PRACTICE", "REMEDIATE", "ASSESS_TRANSFER", "BYPASS_CHECK", "REST"],
    assistance_level: str,
    observed_score: float,
    context: str = "standard",
    prior_verified_mastery: bool = False,
    tenant_id: int | None = None,
) -> dict[str, Any]:
    """Discrete 4-state per-dimension belief-simplex update conditional on assistance tier (CARE-A / CSM-22).

    Note (NEW-10 / AUD17-19): `context` is echoed as metadata only. Context-conditioned transition
    and observation likelihoods, persisted cross-turn beliefs, and coupled 5D joint POMDP solvers
    remain unresolved and deferred while Phase V is LOCKED.
    """
    if assistance_level not in ASSISTANCE_LEVELS:
        raise EngineError(f"Invalid assistance_level {assistance_level!r}")
    obs = _check_01(observed_score, "observed_score")

    # Verified prior mastery bypass
    if prior_verified_mastery and action == "BYPASS_CHECK":
        payload = {
            "previous_mastery": current.to_dict(),
            "next_mastery": current.to_dict(),
            "predicted_mastery": current.to_dict(),
            "observation_likelihood_estimate": 1.0,
            "assistance_level": "L0",
            "scaffold_stage": "PERTURBED_TRANSFER",
            "next_assistance_level": "L0",
            "next_scaffold_stage": "PERTURBED_TRANSFER",
            "csm22_state": "VERIFIED_MASTERY_BYPASS_ELIGIBLE",
            "formative_only": True,
            "summative_screening_forbidden": True,
            "context": context,
            "context_conditioning_status": "UNRESOLVED_DEFERRED_PHASE_V",
            "coupled_joint_pomdp_implemented": False,
        }
        return make_envelope(
            engine_id="CARE",
            tenant_id=tenant_id,
            input_obj={"current": current.to_dict(), "action": action, "prior_verified": True},
            payload=payload,
            explanations=["Verified prior mastery permits bypass to transfer/currency check."],
            human_authority_required=False,
        ).to_dict()

    # Discrete 4-state belief-simplex POMDP per mastery dimension (K, P, R, T, I)
    state_labels: tuple[str, ...] = ("LOW", "DEVELOPING", "PROFICIENT", "ADVANCED")
    state_centers: tuple[float, ...] = (0.15, 0.45, 0.72, 0.92)
    assist_idx = ASSISTANCE_LEVELS.index(assistance_level)  # 0=L5 .. 5=L0
    autonomy_weight = round((assist_idx + 1) / len(ASSISTANCE_LEVELS), 4)

    def _encode_belief(val: float) -> list[float]:
        # Smooth unimodal prior simplex centered at current mastery value
        weights = [math.exp(-((val - c) ** 2) / 0.08) for c in state_centers]
        total = sum(weights)
        return [w / total for w in weights]

    def _expectation(simplex: list[float]) -> float:
        return _clamp01(sum(p * c for p, c in zip(simplex, state_centers)))

    def _dim_transition(dim: str) -> list[list[float]]:
        # Row-stochastic P(s' | s, action, assistance_level)
        if action == "REST":
            return [
                [0.95, 0.05, 0.00, 0.00],
                [0.10, 0.88, 0.02, 0.00],
                [0.00, 0.12, 0.86, 0.02],
                [0.00, 0.00, 0.10, 0.90],
            ]
        # Higher autonomy enables larger transitions on Transfer/Independence
        scale = autonomy_weight if dim in {"T", "I"} else 0.75 + 0.25 * autonomy_weight
        if action == "REMEDIATE":
            up = 0.24 * scale
        elif action == "ASSESS_TRANSFER":
            up = (0.30 if dim in {"T", "I"} else 0.10) * scale
        else:  # PRACTICE
            up = 0.20 * scale
        dn = 0.03
        return [
            [1.0 - up, up, 0.0, 0.0],
            [dn, 1.0 - dn - up, up, 0.0],
            [0.0, dn, 1.0 - dn - up, up],
            [0.0, 0.0, dn, 1.0 - dn],
        ]

    # Separate observation model P(o_t | s', assistance_level, context)
    # Heavy assistance shifts expected observation upward (prevents scaffolding illusion)
    assist_boost = 0.25 * (1.0 - autonomy_weight)
    obs_lik = [
        math.exp(-2.5 * ((obs - min(1.0, c + assist_boost)) ** 2))
        for c in state_centers
    ]

    prior_simplices: dict[str, dict[str, float]] = {}
    pred_vals: dict[str, float] = {}
    belief_simplices: dict[str, dict[str, float]] = {}
    next_vals: dict[str, float] = {}

    for dim in ("K", "P", "R", "T", "I"):
        cur_val = getattr(current, dim)
        b_prev = _encode_belief(cur_val)
        prior_simplices[dim] = {lbl: round(p, 6) for lbl, p in zip(state_labels, b_prev)}
        t_mat = _dim_transition(dim)
        # Predict step: b_pred(s') = sum_s P(s'|s,a) * b(s)
        b_pred = [sum(b_prev[i] * t_mat[i][j] for i in range(4)) for j in range(4)]
        pred_vals[dim] = _expectation(b_pred)
        # Bayes update step: b'(s') proportional to P(o|s',a) * b_pred(s')
        unnorm = [b_pred[j] * obs_lik[j] for j in range(4)]
        z = sum(unnorm)
        b_post = [u / z for u in unnorm] if z > 0.0 else b_pred
        # Exact normalization residue check on argmax
        rounded = [round(p, 6) for p in b_post]
        max_i = max(range(4), key=lambda idx: rounded[idx])
        rounded[max_i] = round(rounded[max_i] + (1.0 - sum(rounded)), 6)
        belief_simplices[dim] = {lbl: rounded[j] for j, lbl in enumerate(state_labels)}
        next_vals[dim] = _expectation(b_post)

    pred = MasteryVector5D(**pred_vals)
    nxt = MasteryVector5D(**next_vals)
    expected_obs = _clamp01(
        0.30 * pred.K + 0.30 * pred.P + 0.15 * pred.R + 0.15 * pred.T + 0.10 * pred.I + assist_boost
    )
    obs_likelihood = round(math.exp(-2.5 * ((obs - expected_obs) ** 2)), 6)

    # Assistance fading / root-cause remediation routing
    if obs >= 0.80 and assist_idx < len(ASSISTANCE_LEVELS) - 1:
        next_assist = ASSISTANCE_LEVELS[assist_idx + 1]
        csm22 = f"SCAFFOLD_{scaffold_for_assistance(next_assist)}_{next_assist}" if next_assist != "L0" else "PERTURBED_TRANSFER_PENDING_L0"
    elif obs < 0.45:
        next_assist = ASSISTANCE_LEVELS[max(0, assist_idx - 1)]
        csm22 = "ROOT_CAUSE_REMEDIATION_ACTIVE"
    else:
        next_assist = assistance_level
        csm22 = (
            "RETENTION_VERIFICATION_PENDING"
            if (next_assist == "L0" and obs >= 0.80)
            else f"SCAFFOLD_{scaffold_for_assistance(next_assist)}"
        )

    payload = {
        "previous_mastery": current.to_dict(),
        "predicted_mastery": pred.to_dict(),
        "next_mastery": nxt.to_dict(),
        "prior_simplices": prior_simplices,
        "belief_simplices": belief_simplices,
        "pomdp_representation": "DISCRETE_4STATE_PER_DIMENSION_SIMPLEX",
        "context_conditioning_status": "UNRESOLVED_DEFERRED_PHASE_V",
        "coupled_joint_pomdp_implemented": False,
        "expected_observation_given_assistance": expected_obs,
        "observed_score": obs,
        "observation_likelihood_estimate": obs_likelihood,
        "assistance_level": assistance_level,
        "scaffold_stage": scaffold_for_assistance(assistance_level),
        "next_assistance_level": next_assist,
        "next_scaffold_stage": scaffold_for_assistance(next_assist),
        "csm22_state": csm22,
        "formative_only": True,
        "summative_screening_forbidden": True,
        "context": context,
    }
    return make_envelope(
        engine_id="CARE",
        tenant_id=tenant_id,
        input_obj={
            "current": current.to_dict(),
            "action": action,
            "assistance_level": assistance_level,
            "observed_score": obs,
            "context": context,
        },
        payload=payload,
        explanations=[
            "Discrete 4-state belief-simplex POMDP per dimension with separate transition and observation models.",
            "Formative practice evidence is strictly excluded from summative placement screening.",
        ],
        human_authority_required=False,
    ).to_dict()


@dataclass(frozen=True)
class LedgerEntry:
    """Single dated cashflow event (exact integer paise; confirmed receipts only)."""

    date_iso: str  # YYYY-MM-DD
    month_index: int  # 1-based planning month
    kind: Literal["CONFIRMED_RECEIPT", "UNCONFIRMED_RECEIPT", "ESSENTIAL_EXPENSE", "PLAN_COMMITMENT"]
    amount_paise: int
    description: str = ""


def evaluate_dated_liquidity_ledger(
    *,
    initial_savings_paise: int,
    entries: list[LedgerEntry],
    protected_reserve_floor_by_month_paise: dict[int, int],
) -> dict[str, Any]:
    """Exact dated ledger: B_m = B_{m-1} + Y_m - E_m - C_m >= R_m >= 0 (ENG-RB-01).

    Key invariants:
    - Initial savings counted EXACTLY ONCE at start.
    - Only CONFIRMED_RECEIPT entries add liquidity; UNCONFIRMED_RECEIPT excluded.
    - Checked at EVERY dated payment prefix inside each month (catches intra-month shortfall!).
    - Protected reserve floor R_m >= 0 enforced strictly; never arbitrarily zeroed.
    """
    if isinstance(initial_savings_paise, bool) or not isinstance(initial_savings_paise, int) or initial_savings_paise < 0:
        raise EngineError("initial_savings_paise must be a non-negative exact integer", code="INVALID_MONEY")
    for m, floor in protected_reserve_floor_by_month_paise.items():
        if isinstance(floor, bool) or not isinstance(floor, int) or floor < 0:
            raise EngineError(f"Protected reserve floor for month {m} must be non-negative int paise", code="INVALID_RESERVE")

    # Sort deterministically by date, then expenses/commitments BEFORE same-day receipts if ordering ties?
    # Conservative ordering: outflows processed in chronological order; same-day receipts before outflows ONLY if explicitly dated earlier.
    # For conservative safety, process outflows before same-day receipts so intra-day shortfall is caught.
    kind_rank = {
        "ESSENTIAL_EXPENSE": 0,
        "PLAN_COMMITMENT": 1,
        "CONFIRMED_RECEIPT": 2,
        "UNCONFIRMED_RECEIPT": 3,
    }
    ordered = sorted(entries, key=lambda e: (e.date_iso, e.month_index, kind_rank.get(e.kind, 9), e.description))

    balance = initial_savings_paise
    violations: list[dict[str, Any]] = []
    excluded_unconfirmed_paise = 0
    trace: list[dict[str, Any]] = []

    # Day-0 reserve floor validation ALWAYS executes before any future confirmed receipts
    first_month = min(
        protected_reserve_floor_by_month_paise.keys()
    ) if protected_reserve_floor_by_month_paise else (ordered[0].month_index if ordered else 1)
    first_floor = protected_reserve_floor_by_month_paise.get(first_month, 0)
    min_headroom: int = balance - first_floor
    if balance < first_floor:
        violations.append({
            "date_iso": "INITIAL",
            "month_index": first_month,
            "kind": "INITIAL_RESERVE_FLOOR_CHECK",
            "description": "Initial savings below protected reserve floor before future receipts",
            "balance_after_paise": balance,
            "balance_after_inr": paise_to_rupees_str(balance),
            "reserve_floor_paise": first_floor,
            "reserve_floor_inr": paise_to_rupees_str(first_floor),
            "shortfall_paise": first_floor - balance,
            "shortfall_inr": paise_to_rupees_str(first_floor - balance),
        })
    trace.append({
        "date_iso": "INITIAL",
        "month_index": first_month,
        "kind": "INITIAL_SAVINGS",
        "counted": True,
        "amount_paise": initial_savings_paise,
        "balance_after_paise": balance,
        "reserve_floor_paise": first_floor,
        "headroom_paise": balance - first_floor,
    })

    for e in ordered:
        if e.amount_paise < 0:
            raise EngineError(f"Negative ledger entry amount forbidden: {e.amount_paise}", code="INVALID_MONEY")
        floor = protected_reserve_floor_by_month_paise.get(e.month_index, 0)
        if e.kind == "UNCONFIRMED_RECEIPT":
            excluded_unconfirmed_paise += e.amount_paise
            trace.append({
                "date_iso": e.date_iso,
                "month_index": e.month_index,
                "kind": e.kind,
                "counted": False,
                "amount_paise": e.amount_paise,
                "balance_after_paise": balance,
                "reserve_floor_paise": floor,
                "headroom_paise": balance - floor,
            })
            continue

        if e.kind == "CONFIRMED_RECEIPT":
            balance += e.amount_paise
        else:
            balance -= e.amount_paise

        headroom = balance - floor
        if headroom < min_headroom:
            min_headroom = headroom
        if balance < floor or balance < 0:
            violations.append({
                "date_iso": e.date_iso,
                "month_index": e.month_index,
                "kind": e.kind,
                "description": e.description,
                "balance_after_paise": balance,
                "balance_after_inr": paise_to_rupees_str(balance),
                "reserve_floor_paise": floor,
                "reserve_floor_inr": paise_to_rupees_str(floor),
                "shortfall_paise": max(0, floor - balance),
                "shortfall_inr": paise_to_rupees_str(max(0, floor - balance)),
            })
        trace.append({
            "date_iso": e.date_iso,
            "month_index": e.month_index,
            "kind": e.kind,
            "counted": True,
            "amount_paise": e.amount_paise,
            "balance_after_paise": balance,
            "reserve_floor_paise": floor,
            "headroom_paise": headroom,
        })

    return {
        "feasible": len(violations) == 0,
        "ending_balance_paise": balance,
        "ending_balance_inr": paise_to_rupees_str(balance),
        "min_headroom_paise": min_headroom,
        "min_headroom_inr": paise_to_rupees_str(min_headroom),
        "excluded_unconfirmed_receipts_paise": excluded_unconfirmed_paise,
        "excluded_unconfirmed_receipts_inr": paise_to_rupees_str(excluded_unconfirmed_paise),
        "initial_savings_counted_once": True,
        "violations": violations,
        "trace": trace,
    }


def check_unrounded_capacity_utilization(demand: str | int, capacity: str | int) -> dict[str, Any]:
    """Exact Decimal utilization comparison (ENG-RB-01: 80.004 / 100 must NOT round down to 80)."""
    from decimal import Decimal

    d = Decimal(str(demand))
    c = Decimal(str(capacity))
    if c <= 0:
        return {"within_capacity": False, "demand": str(d), "capacity": str(c), "reason": "NON_POSITIVE_CAPACITY"}
    pct = (d * Decimal("100")) / c
    return {
        "within_capacity": d <= c,
        "demand": str(d),
        "capacity": str(c),
        "exact_utilization_pct": str(pct),
        "rounded_down": False,
    }


def _dominates(a: tuple[float, ...], b: tuple[float, ...]) -> bool:
    """Return True iff vector a Pareto-dominates vector b (maximize every dimension)."""
    return all(x >= y for x, y in zip(a, b)) and any(x > y for x, y in zip(a, b))


def _check_finite_coord(val: Any, name: str) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val):
        raise EngineError(
            f"Pareto coordinate {name!r} must be a finite number, got {val!r}.",
            code="INVALID_PARETO_COORDINATE",
            http_status=422,
        )
    return float(val)


def _check_non_negative_hours(val: Any, name: str) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val):
        raise EngineError(
            f"Time input {name!r} must be a finite non-negative number, got {val!r}.",
            code="INVALID_TIME_INPUT",
            http_status=422,
        )
    fval = float(val)
    if fval < 0.0:
        raise EngineError(
            f"Time input {name!r} cannot be negative, got {val!r}.",
            code="INVALID_TIME_INPUT",
            http_status=422,
        )
    return fval


def compute_pareto_frontier(candidates: list[dict[str, Any]], keys: tuple[str, ...]) -> list[dict[str, Any]]:
    """Compute exact non-dominated Pareto set over the specified dimensions without scalar collapse."""
    if not candidates:
        return []
    vectors = [tuple(_check_finite_coord(c[k], k) for k in keys) for c in candidates]
    frontier: list[dict[str, Any]] = []
    for i, cand in enumerate(candidates):
        dominated = any(j != i and _dominates(vectors[j], vectors[i]) for j in range(len(candidates)))
        if not dominated:
            frontier.append({**cand, "frontier_dimensions": list(keys), "pareto_non_dominated": True})
    return sorted(frontier, key=lambda item: str(item.get("plan_id", "")))


def plan_care_pathways(
    *,
    learner_ref: str,
    candidate_plans: list[dict[str, Any]],
    learner_constraints: dict[str, Any],
    timed_out: bool = False,
    tenant_id: int | None = None,
) -> dict[str, Any]:
    """Two-stage CARE-P planning: (1) Hard feasibility filter -> (2) Separate 7D & 5D Pareto frontiers."""
    if timed_out:
        payload = {
            "learner_ref": learner_ref,
            "planning_status": "TIMEOUT",
            "feasible_plans": [],
            "rejected_plans": [],
            "developmental_7d_frontier": [],
            "foresight_5d_frontier": [],
            "scalar_collapse_used": False,
            "free_plan_guaranteed": False,
            "credit_awarded": False,
        }
        return make_envelope(
            engine_id="CARE",
            tenant_id=tenant_id,
            input_obj={"learner_ref": learner_ref, "timed_out": True},
            payload=payload,
            explanations=["Solver timeout explicitly reported rather than fabricating a feasible plan."],
            human_authority_required=False,
        ).to_dict()

    required_constraint_keys = ("weekly_available_hours", "initial_savings_inr")
    missing_inputs = [k for k in required_constraint_keys if learner_constraints.get(k) is None]
    if missing_inputs:
        payload = {
            "learner_ref": learner_ref,
            "planning_status": "MISSING_INPUTS",
            "missing_inputs": missing_inputs,
            "feasible_plans": [],
            "rejected_plans": [],
            "developmental_7d_frontier": [],
            "foresight_5d_frontier": [],
            "scalar_collapse_used": False,
            "free_plan_guaranteed": False,
            "credit_awarded": False,
        }
        return make_envelope(
            engine_id="CARE",
            tenant_id=tenant_id,
            input_obj={"learner_ref": learner_ref, "missing_inputs": missing_inputs},
            payload=payload,
            explanations=["Missing learner time/resource inputs reported explicitly; no assumptions fabricated."],
            human_authority_required=False,
        ).to_dict()

    # Fixed learner non-negotiable time budget (rest, care, work, commute subtracted from gross hours)
    avail_hours = _check_non_negative_hours(learner_constraints["weekly_available_hours"], "weekly_available_hours")
    rest_h = _check_non_negative_hours(learner_constraints.get("rest_hours", 0.0), "rest_hours")
    care_h = _check_non_negative_hours(learner_constraints.get("care_hours", 0.0), "care_hours")
    work_h = _check_non_negative_hours(learner_constraints.get("work_hours", 0.0), "work_hours")
    commute_h = _check_non_negative_hours(learner_constraints.get("commute_hours", 0.0), "commute_hours")
    net_study_hours = avail_hours - (rest_h + care_h + work_h + commute_h)

    init_savings_paise = rupees_to_paise(learner_constraints["initial_savings_inr"])
    reserve_floors = {
        int(m): rupees_to_paise(v)
        for m, v in (learner_constraints.get("protected_reserve_floor_inr_by_month") or {1: 0}).items()
    }
    learner_access_needs = set(learner_constraints.get("accessibility_requirements") or [])
    exam_conflicts = set(learner_constraints.get("blocked_calendar_dates") or [])

    feasible: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []
    saw_unconfirmed_resource = False

    for plan in candidate_plans:
        pid = str(plan["plan_id"])
        reasons: list[str] = []
        status = "FEASIBLE"

        if not bool(plan.get("prerequisites_met", True)):
            reasons.append("PREREQUISITES_NOT_MET")
        if not bool(plan.get("statutory_authority_ok", True)):
            reasons.append("STATUTORY_AUTHORITY_BLOCKED")
        if not bool(plan.get("safety_cleared", True)):
            reasons.append("SAFETY_CLEARANCE_MISSING")

        # Accessibility check
        provided_access = set(plan.get("accessibility_support") or [])
        missing_access = sorted(learner_access_needs - provided_access)
        if missing_access:
            reasons.append(f"ACCESSIBILITY_UNMET:{','.join(missing_access)}")

        # Confirmed resource check — HELD is NEVER confirmed access!
        res_state = str(plan.get("resource_status", "CONFIRMED_FREE")).upper()
        if res_state == "HELD":
            saw_unconfirmed_resource = True
            reasons.append("UNCONFIRMED_RESOURCE:HELD_IS_NOT_CONFIRMED_ACCESS")
            status = "UNCONFIRMED_RESOURCE"
        elif res_state not in {"CONFIRMED_FREE", "CONFIRMED_RESERVED", "OWNED"}:
            saw_unconfirmed_resource = True
            reasons.append(f"UNCONFIRMED_RESOURCE:{res_state}")
            status = "UNCONFIRMED_RESOURCE"

        # Calendar / exam overlap check
        plan_dates = set(plan.get("scheduled_dates") or [])
        overlaps = sorted(plan_dates & exam_conflicts)
        if overlaps:
            reasons.append(f"CALENDAR_CONFLICT:{','.join(overlaps)}")

        # Weekly time check including rest, care, work, commute
        req_hours = _check_non_negative_hours(plan.get("weekly_hours_required", 0.0), f"{pid}.weekly_hours_required")
        if req_hours > net_study_hours:
            reasons.append(f"WEEKLY_TIME_EXCEEDED:{req_hours}>{net_study_hours}")

        # Dated financial ledger check (exact integer paise)
        raw_entries = plan.get("ledger_entries") or []
        ledger_entries = [
            LedgerEntry(
                date_iso=str(e["date_iso"]),
                month_index=int(e.get("month_index", 1)),
                kind=str(e["kind"]),  # type: ignore[arg-type]
                amount_paise=rupees_to_paise(e["amount_inr"]) if "amount_inr" in e else int(e["amount_paise"]),
                description=str(e.get("description", "")),
            )
            for e in raw_entries
        ]
        ledger_res = evaluate_dated_liquidity_ledger(
            initial_savings_paise=init_savings_paise,
            entries=ledger_entries,
            protected_reserve_floor_by_month_paise=reserve_floors,
        )
        if not ledger_res["feasible"]:
            reasons.append("FINANCIAL_LIQUIDITY_SHORTFALL")

        if reasons:
            rejected.append({
                "plan_id": pid,
                "status": status if status != "FEASIBLE" else "INFEASIBLE",
                "reasons": reasons,
                "ledger_summary": {
                    "feasible": ledger_res["feasible"],
                    "min_headroom_inr": ledger_res["min_headroom_inr"],
                    "violations_count": len(ledger_res["violations"]),
                },
            })
            continue

        # Build exact 7D and separate 5D finite coordinates
        coords_7d = {k: _check_finite_coord(plan.get(k, 0.0), f"{pid}.{k}") for k in DEVELOPMENTAL_7D_KEYS}
        coords_5d = {k: _check_finite_coord(plan.get(k, 0.0), f"{pid}.{k}") for k in FORESIGHT_5D_KEYS}
        feasible.append({
            "plan_id": pid,
            "title": plan.get("title", pid),
            "channel": plan.get("channel", "CH-1"),
            "resource_status": res_state,
            "net_weekly_margin_hours": round(net_study_hours - req_hours, 4),
            "ledger_min_headroom_inr": ledger_res["min_headroom_inr"],
            "ledger_excluded_unconfirmed_inr": ledger_res["excluded_unconfirmed_receipts_inr"],
            **coords_7d,
            "developmental_7d": coords_7d,
            "foresight_5d": coords_5d,
        })

    # Stage 2: Two separate non-collapsed Pareto frontiers
    frontier_7d = compute_pareto_frontier(feasible, DEVELOPMENTAL_7D_KEYS)
    frontier_5d = compute_pareto_frontier(
        [
            {
                "plan_id": p["plan_id"],
                "title": p["title"],
                "channel": p["channel"],
                **p["foresight_5d"],
            }
            for p in feasible
        ],
        FORESIGHT_5D_KEYS,
    )

    if feasible:
        planning_status = "FEASIBLE"
    elif saw_unconfirmed_resource:
        planning_status = "UNCONFIRMED_RESOURCE"
    else:
        planning_status = "INFEASIBLE"

    payload = {
        "learner_ref": learner_ref,
        "planning_status": planning_status,
        "net_weekly_study_hours": round(net_study_hours, 4),
        "feasible_plans": feasible,
        "rejected_plans": rejected,
        "developmental_7d_frontier": frontier_7d,
        "developmental_7d_dimensions": list(DEVELOPMENTAL_7D_KEYS),
        "foresight_5d_frontier": frontier_5d,
        "foresight_5d_dimensions": list(FORESIGHT_5D_KEYS),
        "scalar_collapse_used": False,
        "demographic_steering_used": False,
        "free_plan_guaranteed": False,
        "credit_awarded": False,
        "credit_note": "Academic credit awards belong solely to external statutory awarding authorities.",
    }
    return make_envelope(
        engine_id="CARE",
        tenant_id=tenant_id,
        input_obj={"learner_ref": learner_ref, "candidate_plans": candidate_plans, "constraints": learner_constraints},
        payload=payload,
        explanations=[
            "Stage 1 enforced hard feasibility (time, dated integer-paise liquidity, reserve floor, safety, accessibility, confirmed resources).",
            "Stage 2 computed separate 7D developmental and 5D career foresight Pareto frontiers without collapsing to a single scalar.",
        ],
        human_authority_required=False,
    ).to_dict()
