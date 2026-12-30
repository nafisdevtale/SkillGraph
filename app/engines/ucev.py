"""Engine 1 — UCEV (Uncertainty-Constrained Evidence Verification).

Implements normative contracts from R25.12 (05_Engine_Mathematics.md) and IV-04 CSM-03..07:
- Typed Contribution & Assessment Causal Graph (CACG) with role/property/version DNF support
- Strict separation between Historical Contribution T(l,a,r) and Current Proficiency S(l,c,t) in {L1..L5}
- Joint (non-independent) 4-property TrustVector (integrity, authenticity, reliability, attribution)
- 3-tier identity resolution (OAuth deterministic, Fellegi-Sunter, Bayesian joint); forbids stylometry
- 6D uncertainty representation (identity, attribution, coverage, conflict, competency, model)
- Finite-horizon discrete Bayes belief update b'(s) proportional to P(o|s,a) * sum_{s'} P(s|s',a) b(s')
- Expected asymmetric loss + probe cost minimization with terminal practical predicate gating & ABSTAIN
- M1-M5 dependency recomputation strategies with workload-based selector
- Explicit distinction of MALFORMED_DEP (dangling target) vs SUPPORT_LOST (invalidated/revoked node)
- Standalone independent reference oracle sharing ZERO decision helpers with M1-M5 (ENG-RB-07)
- Canonical 5-state currency lifecycle (CSM-07) with zero break penalty
- Explicit claim lifecycle distinguishing SUBMITTED / OBSERVED / ASSESSED / DISPUTED / VERIFIED
- Contradiction detection and human-authorized resolution/reinstatement (no autonomous signing)
"""
from __future__ import annotations

import math
from collections import deque
from dataclasses import asdict, dataclass, field
from typing import Any, Literal

from .common import (
    AuthorizationDeniedError,
    EngineError,
    GovernanceBlockedError,
    make_envelope,
)

CACG_NODE_TYPES = frozenset({
    "EVIDENCE",
    "ACTIVITY",
    "IDENTITY",
    "REVISION",
    "ARTIFACT",
    "TEST",
    "ASSESSMENT",
    "COMPETENCY",
    "ASSERTION",
})

PROFICIENCY_LEVELS: tuple[str, ...] = ("L1", "L2", "L3", "L4", "L5")

CLAIM_BELIEF_STATES = frozenset({
    "SUBMITTED",
    "OBSERVED",
    "ASSESSED",
    "DISPUTED",
    "VERIFIED",
})

CURRENCY_STATES = frozenset({
    "CURRENT",
    "CURRENCY_UNKNOWN",
    "DELTA_UPDATE_REQUIRED",
    "REFRESH_RECOMMENDED",
    "REVERIFICATION_REQUIRED",
})

NODE_STATUS_VALUES = frozenset({
    "ACTIVE",
    "VALID",
    "SUBMITTED",
    "OBSERVED",
    "ASSESSED",
    "VERIFIED",
    "DISPUTED",
    "REVOKED",
    "INVALIDATED",
    "EXPIRED",
    "TOMBSTONED",
})

_VALID_SUPPORT_STATUSES = frozenset({"ACTIVE", "VALID", "VERIFIED"})

IDENTITY_TIERS = frozenset({
    "OAUTH_DETERMINISTIC",
    "FELLEGI_SUNTER_CANDIDATE",
    "BAYESIAN_JOINT",
    "ABSTAIN_AMBIGUOUS_OR_SHARED",
})

FORBIDDEN_IDENTITY_FEATURES = frozenset({
    "stylometry",
    "writing_style",
    "keystroke_dynamics",
    "typing_rhythm",
    "grammar_fingerprint",
    "vocabulary_fingerprint",
})


def _check_unit_interval(val: float, name: str) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val):
        raise EngineError(f"{name} must be a finite number in [0, 1], got {val!r}", code="INVALID_PROBABILITY")
    if val < 0.0 or val > 1.0:
        raise EngineError(f"{name} must be within [0.0, 1.0], got {val}", code="INVALID_PROBABILITY")
    return float(val)


@dataclass(frozen=True)
class TrustVector:
    """Four non-independent trust properties (never multiplied as independent probabilities)."""

    integrity: float
    authenticity: float
    reliability: float
    attribution: float

    def __post_init__(self) -> None:
        _check_unit_interval(self.integrity, "integrity")
        _check_unit_interval(self.authenticity, "authenticity")
        _check_unit_interval(self.reliability, "reliability")
        _check_unit_interval(self.attribution, "attribution")

    def joint_bounds(self) -> dict[str, float]:
        """Fréchet-Hoeffding distribution-free bounds (no independence assumption)."""
        vals = (self.integrity, self.authenticity, self.reliability, self.attribution)
        upper = min(vals)
        lower = max(0.0, sum(vals) - (len(vals) - 1))
        return {
            "frechet_lower_bound": round(lower, 6),
            "frechet_upper_bound": round(upper, 6),
            "weakest_property_value": round(upper, 6),
            "independence_assumed": False,
        }

    def weakest_property(self) -> str:
        mapping = {
            "integrity": self.integrity,
            "authenticity": self.authenticity,
            "reliability": self.reliability,
            "attribution": self.attribution,
        }
        return min(mapping, key=lambda k: mapping[k])

    def to_dict(self) -> dict[str, Any]:
        return {
            "integrity": self.integrity,
            "authenticity": self.authenticity,
            "reliability": self.reliability,
            "attribution": self.attribution,
            **self.joint_bounds(),
            "weakest_property": self.weakest_property(),
        }


@dataclass(frozen=True)
class UncertaintyVector6D:
    """Exact 6D uncertainty representation — never collapsed into one scalar."""

    identity: float
    attribution: float
    coverage: float
    conflict: float
    competency: float
    model: float

    def __post_init__(self) -> None:
        for field_name in ("identity", "attribution", "coverage", "conflict", "competency", "model"):
            _check_unit_interval(getattr(self, field_name), f"uncertainty.{field_name}")

    def max_dimension(self) -> tuple[str, float]:
        dims = asdict(self)
        key = max(dims, key=lambda k: dims[k])
        return key, dims[key]

    def exceeds_threshold(self, threshold: float) -> list[str]:
        t = _check_unit_interval(threshold, "uncertainty_threshold")
        return [k for k, v in asdict(self).items() if v > t]

    def to_dict(self) -> dict[str, float]:
        return asdict(self)


@dataclass(frozen=True)
class HistoricalContribution:
    """T(l, a, r): Historical contribution record — NEVER automatically proves current proficiency S."""

    learner_ref: str
    activity_id: str
    role: str
    artifact_digest_sha256: str
    recorded_at_utc: str
    claim_state: Literal["SUBMITTED", "OBSERVED", "ASSESSED", "DISPUTED", "VERIFIED"] = "SUBMITTED"

    def __post_init__(self) -> None:
        if self.claim_state not in CLAIM_BELIEF_STATES:
            raise EngineError(f"Invalid claim_state {self.claim_state!r}", code="INVALID_CLAIM_STATE")


@dataclass(frozen=True)
class CurrentProficiency:
    """S(l, c, t) in {L1..L5}: Current proficiency record — requires independent assessment/human authority."""

    learner_ref: str
    competency_id: str
    level: Literal["L1", "L2", "L3", "L4", "L5"]
    assessed_at_utc: str
    assessor_id: str
    human_approved: bool
    currency_state: Literal[
        "CURRENT",
        "CURRENCY_UNKNOWN",
        "DELTA_UPDATE_REQUIRED",
        "REFRESH_RECOMMENDED",
        "REVERIFICATION_REQUIRED",
    ] = "CURRENT"

    def __post_init__(self) -> None:
        if self.level not in PROFICIENCY_LEVELS:
            raise EngineError(f"Invalid proficiency level {self.level!r}; expected {PROFICIENCY_LEVELS}")
        if self.currency_state not in CURRENCY_STATES:
            raise EngineError(f"Invalid currency_state {self.currency_state!r}")


def assert_t_not_conflated_with_s(source_obj: Any, target_kind: str) -> None:
    """Explicit invariant guard: T(l,a,r) never automatically proves S(l,c,t) or vice versa."""
    if isinstance(source_obj, HistoricalContribution) and target_kind == "CURRENT_PROFICIENCY":
        raise EngineError(
            "UCEV invariant violation: historical contribution T(l,a,r) cannot automatically "
            "prove current proficiency S(l,c,t). Independent assessment and human approval required.",
            code="UCEV_T_S_CONFLATION_FORBIDDEN",
            http_status=422,
        )
    if isinstance(source_obj, CurrentProficiency) and target_kind == "HISTORICAL_CONTRIBUTION":
        raise EngineError(
            "UCEV invariant violation: current proficiency S(l,c,t) cannot automatically "
            "fabricate historical contribution T(l,a,r).",
            code="UCEV_T_S_CONFLATION_FORBIDDEN",
            http_status=422,
        )


def resolve_identity_tier(
    *,
    feature_names: list[str] | set[str],
    oauth_exact_match: bool = False,
    fellegi_sunter_log_odds: float | None = None,
    bayesian_posterior: float | None = None,
    is_shared_identity: bool = False,
    ambiguous_candidates_count: int = 1,
    fs_threshold: float = 4.0,
    bayes_threshold: float = 0.95,
) -> dict[str, Any]:
    """Three-tier identity resolution with explicit abstention on ambiguity/shared accounts and no stylometry."""
    lower_features = {str(f).strip().lower() for f in feature_names}
    forbidden = sorted(lower_features & FORBIDDEN_IDENTITY_FEATURES)
    if forbidden:
        raise GovernanceBlockedError(
            f"Stylometry and behavioural fingerprinting are forbidden in UCEV identity resolution: {forbidden}",
            code="STYLOMETRY_FORBIDDEN",
        )
    if is_shared_identity or ambiguous_candidates_count > 1:
        return {
            "tier": "ABSTAIN_AMBIGUOUS_OR_SHARED",
            "resolved": False,
            "reason": "shared_identity_or_multiple_ambiguous_candidates",
            "abstained": True,
            "stylometry_used": False,
        }
    if oauth_exact_match:
        return {
            "tier": "OAUTH_DETERMINISTIC",
            "resolved": True,
            "confidence": 1.0,
            "abstained": False,
            "stylometry_used": False,
        }
    if fellegi_sunter_log_odds is not None:
        if not math.isfinite(fellegi_sunter_log_odds):
            raise EngineError("Non-finite Fellegi-Sunter log-odds", code="INVALID_LOG_ODDS")
        if fellegi_sunter_log_odds >= fs_threshold:
            return {
                "tier": "FELLEGI_SUNTER_CANDIDATE",
                "resolved": False,
                "candidate_link": True,
                "human_confirmation_required": True,
                "log_odds": round(fellegi_sunter_log_odds, 6),
                "abstained": False,
                "stylometry_used": False,
            }
        return {
            "tier": "ABSTAIN_AMBIGUOUS_OR_SHARED",
            "resolved": False,
            "reason": "fellegi_sunter_below_threshold",
            "log_odds": round(fellegi_sunter_log_odds, 6),
            "abstained": True,
            "stylometry_used": False,
        }
    if bayesian_posterior is not None:
        post = _check_unit_interval(bayesian_posterior, "bayesian_posterior")
        if post >= bayes_threshold:
            return {
                "tier": "BAYESIAN_JOINT",
                "resolved": False,
                "candidate_link": True,
                "human_confirmation_required": True,
                "posterior": round(post, 6),
                "abstained": False,
                "stylometry_used": False,
            }
        return {
            "tier": "ABSTAIN_AMBIGUOUS_OR_SHARED",
            "resolved": False,
            "reason": "bayesian_posterior_below_threshold",
            "posterior": round(post, 6),
            "abstained": True,
            "stylometry_used": False,
        }
    return {
        "tier": "ABSTAIN_AMBIGUOUS_OR_SHARED",
        "resolved": False,
        "reason": "insufficient_identity_signals",
        "abstained": True,
        "stylometry_used": False,
    }


def bayes_belief_update(
    *,
    prior: dict[str, float],
    transition_matrix: dict[str, dict[str, float]],
    observation_likelihood: dict[str, float],
    row_sum_tolerance: float = 1e-6,
) -> dict[str, Any]:
    """Discrete Bayes filter: b'(s) proportional to P(o|s,a) * sum_{s'} P(s|s',a) * b(s').

    Validates that every transition row in transition_matrix is stochastic (sums to 1.0 ± tolerance).
    """
    if not prior:
        raise EngineError("Prior belief distribution cannot be empty", code="INVALID_BELIEF")
    states = list(prior.keys())
    for s in states:
        _check_unit_interval(prior[s], f"prior[{s}]")
    for s_prev in states:
        if s_prev not in transition_matrix or not isinstance(transition_matrix[s_prev], dict):
            raise EngineError(
                f"Missing transition row for state {s_prev!r}.",
                code="INVALID_TRANSITION_MATRIX",
                http_status=422,
            )
        row = transition_matrix[s_prev]
        row_sum = 0.0
        for s_next in states:
            if s_next not in row:
                raise EngineError(
                    f"Incomplete transition row for state {s_prev!r}: missing {s_next!r}.",
                    code="INVALID_TRANSITION_MATRIX",
                    http_status=422,
                )
            row_sum += _check_unit_interval(row[s_next], f"transition[{s_prev}->{s_next}]")
        if not math.isfinite(row_sum) or abs(row_sum - 1.0) > row_sum_tolerance:
            raise EngineError(
                f"Transition row for state {s_prev!r} sums to {row_sum:.8f}; must equal 1.0 (±{row_sum_tolerance}).",
                code="INVALID_TRANSITION_MATRIX",
                http_status=422,
            )
    prior_sum = sum(prior.values())
    if prior_sum <= 0.0:
        return {
            "posterior": None,
            "abstained": True,
            "reason": "ZERO_PRIOR_MASS",
            "normalizer": 0.0,
        }

    # Normalize prior safely
    norm_prior = {s: prior[s] / prior_sum for s in states}
    unnormalized: dict[str, float] = {}
    for s in states:
        obs_p = _check_unit_interval(observation_likelihood.get(s, 0.0), f"observation_likelihood[{s}]")
        pred = 0.0
        for s_prev in states:
            t_p = float(transition_matrix[s_prev][s])
            pred += t_p * norm_prior[s_prev]
        unnormalized[s] = obs_p * pred

    z = sum(unnormalized.values())
    if z <= 0.0 or not math.isfinite(z):
        return {
            "posterior": None,
            "abstained": True,
            "reason": "ZERO_EVIDENCE_LIKELIHOOD_MASS",
            "normalizer": 0.0,
        }
    posterior = {s: round(unnormalized[s] / z, 10) for s in states}
    # Reconcile rounding residue cleanly on the argmax state without losing positivity
    max_s = max(posterior, key=lambda k: posterior[k])
    residue = round(1.0 - sum(posterior.values()), 10)
    posterior[max_s] = round(posterior[max_s] + residue, 10)
    return {
        "posterior": posterior,
        "abstained": False,
        "normalizer": round(z, 10),
        "map_state": max_s,
        "map_probability": posterior[max_s],
    }


def select_verification_action(
    *,
    belief: dict[str, float],
    candidate_actions: list[dict[str, Any]],
    loss_matrix: dict[str, dict[str, float]],
    practical_predicates_satisfied: bool,
    uncertainty: UncertaintyVector6D,
    max_allowed_risk: float = 0.25,
    max_uncertainty_dim: float = 0.65,
    tenant_id: int | None = None,
) -> dict[str, Any]:
    """Minimize expected asymmetric loss + probe cost; ABSTAIN if no valid feasible decision."""
    if not belief:
        raise EngineError("Belief distribution required", code="INVALID_BELIEF")
    b_sum = sum(_check_unit_interval(v, f"belief[{k}]") for k, v in belief.items())
    if b_sum <= 0.0:
        raise EngineError("Belief distribution has zero mass", code="INVALID_BELIEF")
    norm_b = {k: v / b_sum for k, v in belief.items()}

    blocking_dims = uncertainty.exceeds_threshold(max_uncertainty_dim)
    evaluated: list[dict[str, Any]] = []
    feasible_candidates: list[dict[str, Any]] = []

    for act in candidate_actions:
        aid = str(act["action_id"])
        feasible = bool(act.get("feasible", True))
        requires_practical = bool(act.get("requires_practical_predicates", True))
        probe_cost = float(act.get("probe_cost", 0.0))
        if probe_cost < 0.0 or not math.isfinite(probe_cost):
            raise EngineError(f"Invalid probe_cost for action {aid}: {probe_cost!r}", code="INVALID_COST")
        is_decision = bool(act.get("is_terminal_decision", True))

        expected_loss = 0.0
        for state, prob in norm_b.items():
            loss_val = float(loss_matrix.get(aid, {}).get(state, 1.0))
            if loss_val < 0.0 or not math.isfinite(loss_val):
                raise EngineError(f"Invalid loss value for ({aid}, {state}): {loss_val!r}", code="INVALID_LOSS")
            expected_loss += prob * loss_val

        total_risk = expected_loss + probe_cost
        blocked_reason: str | None = None
        if not feasible:
            blocked_reason = "ACTION_INFEASIBLE"
        elif requires_practical and not practical_predicates_satisfied:
            blocked_reason = "PRACTICAL_PREDICATES_UNSATISFIED"
        elif is_decision and blocking_dims:
            blocked_reason = f"UNCERTAINTY_EXCEEDS_THRESHOLD:{','.join(blocking_dims)}"
        elif is_decision and total_risk > max_allowed_risk:
            blocked_reason = "EXPECTED_RISK_ABOVE_THRESHOLD"

        row = {
            "action_id": aid,
            "expected_asymmetric_loss": round(expected_loss, 6),
            "probe_cost": round(probe_cost, 6),
            "total_expected_cost": round(total_risk, 6),
            "feasible": feasible,
            "requires_practical_predicates": requires_practical,
            "is_terminal_decision": is_decision,
            "blocked_reason": blocked_reason,
        }
        evaluated.append(row)
        if blocked_reason is None:
            feasible_candidates.append(row)

    if not feasible_candidates:
        selected = {
            "action_id": "ABSTAIN",
            "abstained": True,
            "total_expected_cost": None,
            "reason": "NO_VALID_FEASIBLE_ACTION_WITHIN_RISK_AND_PRACTICAL_BOUNDS",
            "human_review_required": True,
        }
    else:
        best = min(feasible_candidates, key=lambda r: (r["total_expected_cost"], r["action_id"]))
        selected = {
            **best,
            "abstained": False,
            "human_review_required": True,
        }

    payload = {
        "selected": selected,
        "evaluated_actions": evaluated,
        "uncertainty_6d": uncertainty.to_dict(),
        "practical_predicates_satisfied": practical_predicates_satisfied,
        "autonomous_signing_permitted": False,
        "human_approval_required": True,
    }
    return make_envelope(
        engine_id="UCEV",
        tenant_id=tenant_id,
        input_obj={
            "belief": norm_b,
            "actions": candidate_actions,
            "loss_matrix": loss_matrix,
            "practical": practical_predicates_satisfied,
            "uncertainty": uncertainty.to_dict(),
        },
        payload=payload,
        explanations=[
            "Cost-sensitive expected asymmetric loss plus probe cost minimized with zero scalar trust collapse.",
            "Autonomous credential signing is forbidden; human assessor authorization is always required.",
        ],
        human_authority_required=True,
    ).to_dict()


@dataclass(frozen=True)
class CACGNode:
    node_id: str
    node_type: str
    status: str = "ACTIVE"
    role: str = "EVIDENCE"
    property_name: str = "competency"
    version: int = 1
    dnf_clauses: tuple[tuple[str, ...], ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.node_type not in CACG_NODE_TYPES:
            raise EngineError(f"Invalid CACG node_type {self.node_type!r}; expected {sorted(CACG_NODE_TYPES)}")
        if self.status not in NODE_STATUS_VALUES:
            raise EngineError(f"Invalid CACG node status {self.status!r}")


def _eval_dnf_status(
    node: CACGNode,
    node_map: dict[str, CACGNode],
    resolved_state: dict[str, str],
) -> str:
    if node.status not in _VALID_SUPPORT_STATUSES:
        return "SUPPORT_LOST"
    if not node.dnf_clauses:
        return "SUPPORTED"

    saw_malformed = False
    for clause in node.dnf_clauses:
        clause_ok = True
        for dep_id in clause:
            if dep_id not in node_map:
                saw_malformed = True
                clause_ok = False
                break
            dep_state = resolved_state.get(dep_id)
            if dep_state != "SUPPORTED":
                clause_ok = False
                break
        if clause_ok:
            return "SUPPORTED"
    if saw_malformed:
        return "MALFORMED_DEP"
    return "SUPPORT_LOST"


def _toposort_or_cycles(node_map: dict[str, CACGNode]) -> tuple[list[str], set[str]]:
    """Compute true cycle members via iterative Tarjan SCC + topological order of non-cyclic nodes.

    Only nodes inside an SCC of size > 1 or with a self-loop are marked cyclic; non-cyclic
    downstream dependents of a cycle remain in topological order so they evaluate cleanly
    to SUPPORT_LOST (or SUPPORTED via an alternative non-cyclic DNF rescue clause).
    """
    deps: dict[str, list[str]] = {
        nid: sorted({d for cl in node.dnf_clauses for d in cl if d in node_map})
        for nid, node in node_map.items()
    }

    # Iterative Tarjan's SCC over dependency edges (nid -> dep)
    index_counter = 0
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    on_stack: set[str] = set()
    scc_stack: list[str] = []
    cyclic: set[str] = set()

    for root in sorted(node_map):
        if root in indices:
            continue
        call_stack: list[tuple[str, int]] = [(root, 0)]
        indices[root] = lowlink[root] = index_counter
        index_counter += 1
        scc_stack.append(root)
        on_stack.add(root)
        while call_stack:
            v, i = call_stack[-1]
            nbrs = deps[v]
            if i < len(nbrs):
                call_stack[-1] = (v, i + 1)
                w = nbrs[i]
                if w not in indices:
                    indices[w] = lowlink[w] = index_counter
                    index_counter += 1
                    scc_stack.append(w)
                    on_stack.add(w)
                    call_stack.append((w, 0))
                elif w in on_stack:
                    lowlink[v] = min(lowlink[v], indices[w])
            else:
                call_stack.pop()
                if call_stack:
                    parent = call_stack[-1][0]
                    lowlink[parent] = min(lowlink[parent], lowlink[v])
                if lowlink[v] == indices[v]:
                    comp: list[str] = []
                    while True:
                        w = scc_stack.pop()
                        on_stack.remove(w)
                        comp.append(w)
                        if w == v:
                            break
                    if len(comp) > 1:
                        cyclic.update(comp)
                    elif comp[0] in deps[comp[0]]:
                        cyclic.add(comp[0])

    # Topological sort strictly over non-cyclic nodes (edges from cyclic nodes are already resolved as non-SUPPORTED)
    non_cyclic = [nid for nid in sorted(node_map) if nid not in cyclic]
    non_cyclic_set = set(non_cyclic)
    in_degree: dict[str, int] = {nid: 0 for nid in non_cyclic}
    dependents: dict[str, list[str]] = {nid: [] for nid in non_cyclic}
    for nid in non_cyclic:
        for dep in deps[nid]:
            if dep in non_cyclic_set:
                dependents[dep].append(nid)
                in_degree[nid] += 1
    q = deque(sorted(nid for nid in non_cyclic if in_degree[nid] == 0))
    order: list[str] = []
    while q:
        cur = q.popleft()
        order.append(cur)
        for nxt in sorted(dependents[cur]):
            in_degree[nxt] -= 1
            if in_degree[nxt] == 0:
                q.append(nxt)
    return order, cyclic


def recompute_cacg(
    nodes: list[CACGNode],
    *,
    method: Literal["M1", "M2", "M3", "M4", "M5"] = "M1",
    changed_node_ids: set[str] | None = None,
    previous_states: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Recompute CACG support using M1-M5 strategies with explicit MALFORMED_DEP / SUPPORT_LOST / CYCLE_DETECTED."""
    if method not in {"M1", "M2", "M3", "M4", "M5"}:
        raise EngineError(f"Unknown recompute method {method!r}")
    node_map = {n.node_id: n for n in nodes}
    order, cyclic = _toposort_or_cycles(node_map)
    changed = set(changed_node_ids or ())
    prev = dict(previous_states or {})

    # Build reverse index (dep -> dependents)
    rev: dict[str, set[str]] = {nid: set() for nid in node_map}
    for nid, n in node_map.items():
        for clause in n.dnf_clauses:
            for dep in clause:
                if dep in node_map:
                    rev[dep].add(nid)

    def _affected_closure(seeds: set[str]) -> set[str]:
        visited = set(seeds & set(node_map.keys()))
        stack = list(visited)
        while stack:
            cur = stack.pop()
            for nxt in rev.get(cur, ()):
                if nxt not in visited:
                    visited.add(nxt)
                    stack.append(nxt)
        return visited

    states: dict[str, str] = {}
    recomputed_count = 0

    if method == "M1" or not changed or not prev:
        # M1: Full recompute
        for nid in order:
            states[nid] = _eval_dnf_status(node_map[nid], node_map, states)
            recomputed_count += 1
    elif method == "M2":
        # M2: Reverse index propagation from changed nodes
        affected = _affected_closure(changed)
        states.update({k: v for k, v in prev.items() if k in node_map and k not in affected})
        for nid in order:
            if nid in affected or nid not in states:
                states[nid] = _eval_dnf_status(node_map[nid], node_map, states)
                recomputed_count += 1
    elif method == "M3":
        # M3: Coarse invalidation (any connected component touching changed nodes)
        affected = _affected_closure(changed)
        # Also include siblings sharing a dependent root for coarse scope
        coarse = set(affected)
        for nid in list(affected):
            for clause in node_map[nid].dnf_clauses:
                for dep in clause:
                    if dep in node_map:
                        coarse.add(dep)
        states.update({k: v for k, v in prev.items() if k in node_map and k not in coarse})
        for nid in order:
            if nid in coarse or nid not in states:
                states[nid] = _eval_dnf_status(node_map[nid], node_map, states)
                recomputed_count += 1
    elif method == "M4":
        # M4: Dynamic memoized recursion over ordered nodes
        memo: dict[str, str] = {}
        visiting: set[str] = set()

        def _memo_eval(nid: str) -> str:
            nonlocal recomputed_count
            if nid in memo:
                return memo[nid]
            if nid in cyclic or nid in visiting:
                memo[nid] = "CYCLE_DETECTED"
                return "CYCLE_DETECTED"
            visiting.add(nid)
            node = node_map[nid]
            if node.status not in _VALID_SUPPORT_STATUSES:
                res = "SUPPORT_LOST"
            elif not node.dnf_clauses:
                res = "SUPPORTED"
            else:
                saw_malformed = False
                res = "SUPPORT_LOST"
                for clause in node.dnf_clauses:
                    ok = True
                    for dep in clause:
                        if dep not in node_map:
                            saw_malformed = True
                            ok = False
                            break
                        if _memo_eval(dep) != "SUPPORTED":
                            ok = False
                            break
                    if ok:
                        res = "SUPPORTED"
                        break
                if res != "SUPPORTED" and saw_malformed:
                    res = "MALFORMED_DEP"
            visiting.remove(nid)
            memo[nid] = res
            recomputed_count += 1
            return res

        for nid in order:
            states[nid] = _memo_eval(nid)
    else:
        # M5: Scoped index — recompute strictly affected nodes where an alternative clause could change
        affected = _affected_closure(changed)
        states.update({k: v for k, v in prev.items() if k in node_map and k not in affected})
        for nid in order:
            if nid not in affected and nid in states:
                continue
            node = node_map[nid]
            new_state = _eval_dnf_status(node, node_map, states)
            states[nid] = new_state
            recomputed_count += 1

    # Dangling check & cycle marking apply consistently across all methods
    dangling_refs: dict[str, list[str]] = {}
    for nid, n in node_map.items():
        missing = sorted({dep for clause in n.dnf_clauses for dep in clause if dep not in node_map})
        if missing:
            dangling_refs[nid] = missing
    for nid in cyclic:
        states[nid] = "CYCLE_DETECTED"

    # Re-pass non-cyclic nodes in topo order if any dangling reference exists alongside a valid clause:
    # A valid alternative clause keeps the node SUPPORTED; only when no clause succeeds does MALFORMED_DEP trigger.
    return {
        "method": method,
        "states": dict(sorted(states.items())),
        "recomputed_count": recomputed_count,
        "cyclic_nodes": sorted(cyclic),
        "dangling_references": dict(sorted(dangling_refs.items())),
    }


def select_recompute_method(
    *,
    node_count: int,
    edge_count: int,
    changed_ratio: float,
    has_live_mutations: bool = False,
) -> dict[str, Any]:
    """Workload-dependent M1-M5 selector (never universally forces M5)."""
    if node_count <= 25 or changed_ratio >= 0.4:
        method = "M1"
        reason = "Small graph or high churn makes full recompute cheapest and simplest."
    elif has_live_mutations and changed_ratio <= 0.05:
        method = "M5"
        reason = "Low churn with high node count benefits from scoped dependency index."
    elif edge_count > max(1, node_count) * 4:
        method = "M4"
        reason = "Dense DAG benefits from dynamic memoized evaluation."
    elif changed_ratio <= 0.15:
        method = "M2"
        reason = "Moderate localized churn suits reverse-index propagation."
    else:
        method = "M3"
        reason = "Clustered churn suits coarse invalidation."
    return {"selected_method": method, "reason": reason, "universal_m5_used": False}


def independent_dnf_oracle(raw_nodes: list[dict[str, Any]]) -> dict[str, str]:
    """Standalone fixed-point reference oracle (ENG-RB-07).

    Shares ZERO helper functions or state caches with recompute_cacg (M1-M5).
    """
    valid_statuses = {"ACTIVE", "VALID", "VERIFIED"}
    table: dict[str, dict[str, Any]] = {}
    for item in raw_nodes:
        table[str(item["node_id"])] = {
            "status": str(item.get("status", "ACTIVE")),
            "clauses": [[str(d) for d in cl] for cl in (item.get("dnf_clauses") or [])],
        }

    # Detect cycles via iterative DFS coloring (0=unvisited, 1=visiting, 2=done)
    color: dict[str, int] = {k: 0 for k in table}
    cyclic: set[str] = set()
    for start in sorted(table):
        if color[start] != 0:
            continue
        stack: list[tuple[str, int]] = [(start, 0)]
        path: list[str] = []
        while stack:
            curr, idx = stack[-1]
            if color[curr] == 0:
                color[curr] = 1
                path.append(curr)
            neighbors = sorted(
                {dep for cl in table[curr]["clauses"] for dep in cl if dep in table}
            )
            if idx < len(neighbors):
                stack[-1] = (curr, idx + 1)
                nxt = neighbors[idx]
                if color[nxt] == 1:
                    cyc_pos = path.index(nxt)
                    cyclic.update(path[cyc_pos:])
                elif color[nxt] == 0:
                    stack.append((nxt, 0))
            else:
                color[curr] = 2
                path.pop()
                stack.pop()

    # Fixed-point monotone evaluation (up to |V|+1 iterations)
    result: dict[str, str] = {k: "SUPPORT_LOST" for k in table}
    for k in cyclic:
        result[k] = "CYCLE_DETECTED"

    # Seed base nodes
    for k, info in table.items():
        if k in cyclic:
            continue
        if info["status"] not in valid_statuses:
            result[k] = "SUPPORT_LOST"
        elif len(info["clauses"]) == 0:
            result[k] = "SUPPORTED"

    for _ in range(len(table) + 1):
        updated = False
        for k, info in table.items():
            if k in cyclic or info["status"] not in valid_statuses or not info["clauses"]:
                continue
            any_true = False
            any_dangling = False
            for cl in info["clauses"]:
                if all(dep in table and result[dep] == "SUPPORTED" for dep in cl):
                    any_true = True
                    break
                if any(dep not in table for dep in cl):
                    any_dangling = True
            new_val = "SUPPORTED" if any_true else ("MALFORMED_DEP" if any_dangling else "SUPPORT_LOST")
            if new_val != result[k]:
                result[k] = new_val
                updated = True
        if not updated:
            break

    return dict(sorted(result.items()))


def compute_currency_state(
    *,
    historical_verified: bool,
    standard_version_current: str,
    assessed_standard_version: str,
    has_active_dispute_or_revocation: bool = False,
    last_verified_days_ago: int | None = None,
    refresh_recommended_days: int = 365,
    reverify_days: int = 730,
) -> dict[str, Any]:
    """Canonical 5-state currency evaluation (PRD §11 / CSM-07) with zero break penalty."""
    if not historical_verified or last_verified_days_ago is None:
        return {
            "currency_state": "CURRENCY_UNKNOWN",
            "historical_validity_preserved": historical_verified,
            "break_penalty_applied": False,
        }
    if has_active_dispute_or_revocation:
        return {
            "currency_state": "REVERIFICATION_REQUIRED",
            "historical_validity_preserved": True,
            "break_penalty_applied": False,
        }
    if standard_version_current != assessed_standard_version:
        return {
            "currency_state": "DELTA_UPDATE_REQUIRED",
            "historical_validity_preserved": True,
            "break_penalty_applied": False,
        }
    if last_verified_days_ago >= reverify_days:
        return {
            "currency_state": "REVERIFICATION_REQUIRED",
            "historical_validity_preserved": True,
            "break_penalty_applied": False,
        }
    if last_verified_days_ago >= refresh_recommended_days:
        return {
            "currency_state": "REFRESH_RECOMMENDED",
            "historical_validity_preserved": True,
            "break_penalty_applied": False,
        }
    return {
        "currency_state": "CURRENT",
        "historical_validity_preserved": True,
        "break_penalty_applied": False,
    }


def detect_contradictions(assertions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Detect conflicting active assertions for the same (learner, competency) pair."""
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for a in assertions:
        if str(a.get("status", "ACTIVE")).upper() in {"REVOKED", "SUPERSEDED", "INVALIDATED"}:
            continue
        key = (str(a.get("learner_ref", "")), str(a.get("competency_id", "")))
        grouped.setdefault(key, []).append(a)

    conflicts: list[dict[str, Any]] = []
    for (learner_ref, comp_id), rows in sorted(grouped.items()):
        levels = sorted({str(r.get("level", "")).upper() for r in rows if r.get("level")})
        verdicts = sorted({str(r.get("claim_state", "")).upper() for r in rows if r.get("claim_state")})
        if len(levels) > 1 or ("VERIFIED" in verdicts and "DISPUTED" in verdicts):
            conflicts.append({
                "learner_ref": learner_ref,
                "competency_id": comp_id,
                "conflicting_levels": levels,
                "conflicting_states": verdicts,
                "assertion_ids": sorted(str(r.get("node_id") or r.get("id")) for r in rows),
                "requires_human_resolution": True,
                "autonomous_resolution_permitted": False,
            })
    return conflicts


def authorize_human_resolution(
    *,
    actor_role: str,
    coi_cleared: bool,
    has_verified_evidence: bool,
    is_reinstatement: bool = False,
) -> None:
    """Enforce human authorization + COI clearance + verified evidence for resolution/reinstatement."""
    if actor_role not in {"reviewer", "officer", "college_admin"}:
        raise AuthorizationDeniedError(
            "Only authorized human reviewers, officers, or admins can resolve UCEV contradictions or reinstate support.",
            code="UCEV_HUMAN_AUTHORITY_REQUIRED",
        )
    if not coi_cleared:
        raise AuthorizationDeniedError(
            "Conflict-of-interest clearance is required before resolving a UCEV contradiction.",
            code="UCEV_COI_NOT_CLEARED",
        )
    if is_reinstatement and not has_verified_evidence:
        raise EngineError(
            "Reinstatement after support loss requires verified supporting evidence and human authority.",
            code="UCEV_REINSTATEMENT_EVIDENCE_REQUIRED",
            http_status=422,
        )
