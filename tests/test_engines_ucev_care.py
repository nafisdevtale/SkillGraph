"""Unit, mathematical, boundary, property & differential-oracle tests for UCEV and CARE engines."""
from __future__ import annotations

import random

import pytest

from app.engines import (
    AuthorizationDeniedError,
    EngineError,
    GovernanceBlockedError,
    care,
    paise_to_rupees_str,
    rupees_to_paise,
    ucev,
)


def test_ucev_t_vs_s_strict_separation():
    t = ucev.HistoricalContribution(
        learner_ref="l-1",
        activity_id="act-1",
        role="author",
        artifact_digest_sha256="a" * 64,
        recorded_at_utc="2026-12-01T00:00:00Z",
        claim_state="VERIFIED",
    )
    with pytest.raises(EngineError) as exc:
        ucev.assert_t_not_conflated_with_s(t, "CURRENT_PROFICIENCY")
    assert exc.value.code == "UCEV_T_S_CONFLATION_FORBIDDEN"

    s = ucev.CurrentProficiency(
        learner_ref="l-1",
        competency_id="sql",
        level="L3",
        assessed_at_utc="2026-12-01T00:00:00Z",
        assessor_id="rev-1",
        human_approved=True,
    )
    with pytest.raises(EngineError) as exc2:
        ucev.assert_t_not_conflated_with_s(s, "HISTORICAL_CONTRIBUTION")
    assert exc2.value.code == "UCEV_T_S_CONFLATION_FORBIDDEN"


def test_ucev_trust_vector_non_independent_and_identity_no_stylometry():
    tv = ucev.TrustVector(integrity=0.9, authenticity=0.8, reliability=0.7, attribution=0.5)
    bounds = tv.joint_bounds()
    assert bounds["independence_assumed"] is False
    assert bounds["frechet_upper_bound"] == 0.5
    # Product would be 0.252; Fréchet lower bound is max(0, 2.9 - 3) = 0.0
    assert bounds["frechet_lower_bound"] == 0.0
    assert tv.weakest_property() == "attribution"

    # Stylometry strictly forbidden
    with pytest.raises(GovernanceBlockedError) as exc:
        ucev.resolve_identity_tier(feature_names=["oauth_sub", "stylometry"], oauth_exact_match=True)
    assert exc.value.code == "STYLOMETRY_FORBIDDEN"

    # Shared/ambiguous identities abstain
    res = ucev.resolve_identity_tier(feature_names=["email"], oauth_exact_match=True, is_shared_identity=True)
    assert res["tier"] == "ABSTAIN_AMBIGUOUS_OR_SHARED"
    assert res["abstained"] is True

    # Deterministic OAuth succeeds cleanly
    ok = ucev.resolve_identity_tier(feature_names=["oauth_sub"], oauth_exact_match=True)
    assert ok["tier"] == "OAUTH_DETERMINISTIC"
    assert ok["resolved"] is True


def test_ucev_bayes_belief_update_and_abstention():
    prior = {"L1": 0.2, "L2": 0.3, "L3": 0.5}
    trans = {
        "L1": {"L1": 0.8, "L2": 0.2, "L3": 0.0},
        "L2": {"L1": 0.1, "L2": 0.7, "L3": 0.2},
        "L3": {"L1": 0.0, "L2": 0.1, "L3": 0.9},
    }
    obs = {"L1": 0.1, "L2": 0.3, "L3": 0.9}
    out = ucev.bayes_belief_update(prior=prior, transition_matrix=trans, observation_likelihood=obs)
    assert out["abstained"] is False
    assert abs(sum(out["posterior"].values()) - 1.0) < 1e-8
    assert out["map_state"] == "L3"

    # Zero likelihood mass must abstain
    zero = ucev.bayes_belief_update(prior=prior, transition_matrix=trans, observation_likelihood={"L1": 0.0, "L2": 0.0, "L3": 0.0})
    assert zero["abstained"] is True
    assert zero["posterior"] is None

    # Unsatisfied practical predicates must force ABSTAIN when no probe exists
    u6 = ucev.UncertaintyVector6D(0.1, 0.1, 0.1, 0.0, 0.1, 0.1)
    sel = ucev.select_verification_action(
        belief=out["posterior"],
        candidate_actions=[{"action_id": "APPROVE_L3", "feasible": True, "requires_practical_predicates": True, "probe_cost": 0.0}],
        loss_matrix={"APPROVE_L3": {"L1": 1.0, "L2": 0.4, "L3": 0.0}},
        practical_predicates_satisfied=False,
        uncertainty=u6,
    )
    assert sel["payload"]["selected"]["action_id"] == "ABSTAIN"
    assert sel["payload"]["autonomous_signing_permitted"] is False


def test_ucev_m1_to_m5_differential_oracle_and_dangling_vs_support_lost():
    nodes = [
        ucev.CACGNode("n1", "EVIDENCE", status="ACTIVE"),
        ucev.CACGNode("n2", "EVIDENCE", status="REVOKED"),
        ucev.CACGNode("n3", "ARTIFACT", status="ACTIVE", dnf_clauses=(("n2",), ("n1",))),  # alt clause rescues!
        ucev.CACGNode("n4", "ASSERTION", status="ACTIVE", dnf_clauses=(("n2",),)),         # SUPPORT_LOST
        ucev.CACGNode("n5", "ASSERTION", status="ACTIVE", dnf_clauses=(("missing_x",),)),  # MALFORMED_DEP
        ucev.CACGNode("c1", "CLAIM" if False else "TEST", status="ACTIVE", dnf_clauses=(("c2",),)),
        ucev.CACGNode("c2", "TEST", status="ACTIVE", dnf_clauses=(("c1",),)),
    ]
    raw = [{"node_id": n.node_id, "status": n.status, "dnf_clauses": [list(c) for c in n.dnf_clauses]} for n in nodes]
    oracle = ucev.independent_dnf_oracle(raw)
    assert oracle["n3"] == "SUPPORTED"
    assert oracle["n4"] == "SUPPORT_LOST"
    assert oracle["n5"] == "MALFORMED_DEP"
    assert oracle["c1"] == "CYCLE_DETECTED"
    assert oracle["c2"] == "CYCLE_DETECTED"

    prev = ucev.recompute_cacg(nodes, method="M1")["states"]
    assert prev == oracle
    for m in ("M2", "M3", "M4", "M5"):
        res = ucev.recompute_cacg(nodes, method=m, changed_node_ids={"n2"}, previous_states=prev)
        assert res["states"] == oracle, f"Method {m} diverged from independent oracle"

    # Workload-based selector is NOT universal M5
    assert ucev.select_recompute_method(node_count=10, edge_count=8, changed_ratio=0.5)["selected_method"] == "M1"
    assert ucev.select_recompute_method(node_count=500, edge_count=400, changed_ratio=0.02, has_live_mutations=True)["selected_method"] == "M5"

    # Randomized differential oracle property test (25 DAGs)
    rng = random.Random(42)
    for _ in range(25):
        rand_nodes = []
        for i in range(10):
            deps = [f"r{j}" for j in range(i) if rng.random() < 0.35]
            clauses = ((deps[0],),) if deps else ()
            if len(deps) >= 2:
                clauses = ((deps[0],), (deps[1],))
            st = "REVOKED" if rng.random() < 0.25 else "ACTIVE"
            rand_nodes.append(ucev.CACGNode(f"r{i}", "EVIDENCE", status=st, dnf_clauses=clauses))
        raw_r = [{"node_id": n.node_id, "status": n.status, "dnf_clauses": [list(c) for c in n.dnf_clauses]} for n in rand_nodes]
        assert ucev.recompute_cacg(rand_nodes, method="M1")["states"] == ucev.independent_dnf_oracle(raw_r)


def test_ucev_currency_contradictions_and_human_authority():
    assert ucev.compute_currency_state(historical_verified=False, standard_version_current="v2", assessed_standard_version="v1")["currency_state"] == "CURRENCY_UNKNOWN"
    cur = ucev.compute_currency_state(historical_verified=True, standard_version_current="v2", assessed_standard_version="v1", last_verified_days_ago=30)
    assert cur["currency_state"] == "DELTA_UPDATE_REQUIRED"
    assert cur["historical_validity_preserved"] is True
    assert cur["break_penalty_applied"] is False

    conflicts = ucev.detect_contradictions([
        {"node_id": "a1", "learner_ref": "l1", "competency_id": "sql", "level": "L2", "claim_state": "VERIFIED"},
        {"node_id": "a2", "learner_ref": "l1", "competency_id": "sql", "level": "L4", "claim_state": "VERIFIED"},
    ])
    assert len(conflicts) == 1
    assert conflicts[0]["requires_human_resolution"] is True

    with pytest.raises(AuthorizationDeniedError):
        ucev.authorize_human_resolution(actor_role="student", coi_cleared=True, has_verified_evidence=True)
    with pytest.raises(AuthorizationDeniedError):
        ucev.authorize_human_resolution(actor_role="reviewer", coi_cleared=False, has_verified_evidence=True)
    with pytest.raises(EngineError):
        ucev.authorize_human_resolution(actor_role="reviewer", coi_cleared=True, has_verified_evidence=False, is_reinstatement=True)


def test_care_exact_paise_eng_rb_01_counterexamples():
    # Float money rejected
    with pytest.raises(EngineError) as exc:
        rupees_to_paise(10.5)  # type: ignore[arg-type]
    assert exc.value.code == "INVALID_MONEY_FLOAT"
    assert paise_to_rupees_str(rupees_to_paise("1234.50")) == "1234.50"

    # ENG-RB-01 counterexample 1: intra-month shortfall BEFORE confirmed receipt arrives!
    ledger = care.evaluate_dated_liquidity_ledger(
        initial_savings_paise=rupees_to_paise("500.00"),
        entries=[
            care.LedgerEntry("2026-12-02", 1, "ESSENTIAL_EXPENSE", rupees_to_paise("600.00"), "Rent"),
            care.LedgerEntry("2026-12-15", 1, "CONFIRMED_RECEIPT", rupees_to_paise("1000.00"), "Stipend"),
        ],
        protected_reserve_floor_by_month_paise={1: rupees_to_paise("100.00")},
    )
    assert ledger["feasible"] is False
    assert len(ledger["violations"]) == 1
    assert ledger["violations"][0]["date_iso"] == "2026-12-02"

    # Unconfirmed grant excluded from cashflow
    ledger2 = care.evaluate_dated_liquidity_ledger(
        initial_savings_paise=rupees_to_paise("300.00"),
        entries=[
            care.LedgerEntry("2026-12-05", 1, "UNCONFIRMED_RECEIPT", rupees_to_paise("5000.00"), "Unconfirmed Grant"),
            care.LedgerEntry("2026-12-10", 1, "PLAN_COMMITMENT", rupees_to_paise("250.00"), "Lab Fee"),
        ],
        protected_reserve_floor_by_month_paise={1: rupees_to_paise("100.00")},
    )
    assert ledger2["feasible"] is False
    assert ledger2["excluded_unconfirmed_receipts_inr"] == "5000.00"

    # ENG-RB-01 counterexample 2: 80.004 / 80 must NOT round down
    util = care.check_unrounded_capacity_utilization("80.004", "80")
    assert util["within_capacity"] is False
    assert util["rounded_down"] is False


def test_care_held_not_confirmed_and_separate_7d_5d_frontiers():
    res = care.plan_care_pathways(
        learner_ref="l1",
        learner_constraints={
            "weekly_available_hours": 20, "rest_hours": 4, "care_hours": 2, "work_hours": 0, "commute_hours": 2,
            "initial_savings_inr": "2000.00", "protected_reserve_floor_inr_by_month": {1: "500.00"},
        },
        candidate_plans=[
            # HELD resource must be rejected as UNCONFIRMED_RESOURCE
            {"plan_id": "p-held", "resource_status": "HELD", "weekly_hours_required": 4, "gain": 1.0, "reuse": 1.0, "accessibility": 1.0, "occupational_diversity": 1.0, "feasibility_margin": 1.0, "scenario_stability": 1.0, "neg_directional_transition_cost": 0.0},
            # p-a dominates p-c on all 7D dims
            {"plan_id": "p-a", "resource_status": "CONFIRMED_FREE", "weekly_hours_required": 8, "gain": 0.9, "reuse": 0.8, "accessibility": 0.8, "occupational_diversity": 0.5, "feasibility_margin": 0.7, "scenario_stability": 0.7, "neg_directional_transition_cost": -0.2},
            # p-b excels in 5D diversity & stability
            {"plan_id": "p-b", "resource_status": "CONFIRMED_RESERVED", "weekly_hours_required": 8, "gain": 0.4, "reuse": 0.3, "accessibility": 0.9, "occupational_diversity": 0.95, "feasibility_margin": 0.8, "scenario_stability": 0.9, "neg_directional_transition_cost": -0.1},
            # p-c is strictly dominated on BOTH 7D and 5D by p-a/p-b
            {"plan_id": "p-c", "resource_status": "CONFIRMED_FREE", "weekly_hours_required": 8, "gain": 0.3, "reuse": 0.2, "accessibility": 0.4, "occupational_diversity": 0.3, "feasibility_margin": 0.4, "scenario_stability": 0.4, "neg_directional_transition_cost": -0.5},
        ],
    )
    p = res["payload"]
    assert p["scalar_collapse_used"] is False
    assert p["free_plan_guaranteed"] is False
    assert any(r["plan_id"] == "p-held" and r["status"] == "UNCONFIRMED_RESOURCE" for r in p["rejected_plans"])
    assert [x["plan_id"] for x in p["developmental_7d_frontier"]] == ["p-a", "p-b"]
    assert [x["plan_id"] for x in p["foresight_5d_frontier"]] == ["p-b"]
    assert "gain" not in p["foresight_5d_dimensions"]
    assert "reuse" not in p["foresight_5d_dimensions"]

    # Timeout and missing inputs reported explicitly
    t_out = care.plan_care_pathways(learner_ref="l1", candidate_plans=[], learner_constraints={}, timed_out=True)
    assert t_out["payload"]["planning_status"] == "TIMEOUT"
    m_in = care.plan_care_pathways(learner_ref="l1", candidate_plans=[], learner_constraints={})
    assert m_in["payload"]["planning_status"] == "MISSING_INPUTS"


def test_care_pomdp_mastery_scaffolds_and_formative_block():
    mv = care.MasteryVector5D(K=0.5, P=0.5, R=0.5, T=0.4, I=0.3)
    step = care.pomdp_mastery_step(current=mv, action="PRACTICE", assistance_level="L5", observed_score=0.95)
    assert step["payload"]["scaffold_stage"] == "WORKED_EXAMPLE"
    assert step["payload"]["next_assistance_level"] == "L4"
    assert step["payload"]["formative_only"] is True
    assert step["payload"]["summative_screening_forbidden"] is True
    # Heavy assistance cannot jump independence blindly
    assert step["payload"]["next_mastery"]["I"] < 0.6
