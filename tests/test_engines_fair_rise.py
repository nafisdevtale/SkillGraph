"""Unit, mathematical, boundary & security tests for FAIR and RISE engines."""
from __future__ import annotations

import pytest

from app.engines import (
    AuthorizationDeniedError,
    ConcurrencyConflictError,
    EngineError,
    GovernanceBlockedError,
    fair,
    rise,
)


def test_fair_six_states_precedence_and_invariants():
    reqs = [
        {"requirement_id": "stat-1", "requirement_class": "MANDATORY_STATUTORY"},
        {"requirement_id": "prac-1", "requirement_class": "MANDATORY_PRACTICAL"},
        {"requirement_id": "pref-1", "requirement_class": "PREFERRED"},
    ]
    # Missing evidence -> UNKNOWN (never auto-GAP); PREFERRED gap never blocks
    out1 = fair.evaluate_fair_matrix(
        learner_ref="u1", opportunity_id="opp-1", requirements=reqs,
        evidence_by_requirement={
            "stat-1": {"status": "MET"},
            "pref-1": {"status": "DEMONSTRATED_GAP"},
        },
    )
    p1 = out1["payload"]
    matrix1 = {r["requirement_id"]: r for r in p1["requirement_evaluation"]["matrix"]}
    assert matrix1["prac-1"]["state"] == "UNKNOWN"
    assert matrix1["pref-1"]["blocks_eligibility"] is False
    assert p1["disposition"]["status"] == "ROUTE_ALT_ASSESSMENT"
    assert p1["human_hiring_decision"] is None
    assert p1["universal_scalar_score"] is None

    # Active dispute overrides outage, statutory expiry, and gap (protective hold)
    out2 = fair.evaluate_fair_matrix(
        learner_ref="u1", opportunity_id="opp-1", requirements=reqs,
        evidence_by_requirement={
            "stat-1": {"status": "EXPIRED"},
            "prac-1": {"status": "DISPUTED"},
            "pref-1": {"status": "DEMONSTRATED_GAP"},
        },
    )
    assert out2["payload"]["disposition"]["status"] == "HOLD_DISPUTE_ADJUDICATION"

    # Status outage -> HOLD_TEMP_OUTAGE (distinct from revoked)
    out3 = fair.evaluate_fair_matrix(
        learner_ref="u1", opportunity_id="opp-1", requirements=reqs,
        evidence_by_requirement={
            "stat-1": {"status": "STATUS_OUTAGE"},
            "prac-1": {"status": "MET"},
        },
    )
    assert out3["payload"]["disposition"]["status"] == "HOLD_TEMP_OUTAGE"

    # Valid demonstrated mandatory GAP without exemption -> REJECT_UNMET_HARD
    out4 = fair.evaluate_fair_matrix(
        learner_ref="u1", opportunity_id="opp-1", requirements=reqs,
        evidence_by_requirement={
            "stat-1": {"status": "MET"},
            "prac-1": {"status": "DEMONSTRATED_GAP"},
        },
    )
    assert out4["payload"]["disposition"]["status"] == "REJECT_UNMET_HARD"

    # Pay-to-rank strictly forbidden
    with pytest.raises(GovernanceBlockedError):
        fair.evaluate_fair_matrix(
            learner_ref="u1", opportunity_id="opp-1", requirements=reqs,
            evidence_by_requirement={}, pay_to_rank_requested=True,
        )

    # NOT_APPLICABLE requires authorized predicate & version
    with pytest.raises(EngineError) as exc:
        fair.evaluate_fair_matrix(
            learner_ref="u1", opportunity_id="opp-1",
            requirements=[{"requirement_id": "x", "requirement_class": "MANDATORY_STATUTORY", "not_applicable_predicate_satisfied": True}],
            evidence_by_requirement={},
        )
    assert exc.value.code == "FAIR_INVALID_NA_SCOPE"


def test_fair_selective_disclosure_and_disparity_k_suppression():
    ev = fair.evaluate_fair_matrix(
        learner_ref="u1", opportunity_id="opp-1",
        requirements=[
            {"requirement_id": "r1", "requirement_class": "MANDATORY_PRACTICAL"},
            {"requirement_id": "r2", "requirement_class": "PREFERRED"},
        ],
        evidence_by_requirement={"r1": {"status": "MET"}, "r2": {"status": "MET"}},
    )
    disc = fair.apply_selective_disclosure(
        evaluation_payload=ev["payload"],
        consented_requirement_ids=["r1"],
        learner_attributes={"full_name": "Alice", "gender": "F", "career_break_reason": "care", "verified_skills": ["SQL"]},
        blind_mode=True,
    )
    assert disc["withheld_requirements_count"] == 1
    assert disc["visible_attributes"] == {"verified_skills": ["SQL"]}
    assert "gender" in disc["masked_proxy_and_pii_keys"]
    assert "career_break_reason" in disc["masked_proxy_and_pii_keys"]

    # Disparity audit: complementary suppression when exactly 1 group has < 3
    audit = fair.compute_disparity_audit(group_counts={
        "A": {"total": 2, "eligible": 1},
        "B": {"total": 5, "eligible": 4},
        "C": {"total": 10, "eligible": 7},
    })
    assert audit["complementary_suppression_applied"] is True
    assert audit["groups"]["A"]["suppressed"] is True
    assert audit["groups"]["B"]["suppressed"] is True  # complementary suppression
    assert audit["groups"]["C"]["suppressed"] is False


def test_rise_sweep_line_peak_occupancy_half_open():
    # Two NON-overlapping back-to-back bookings [10:00, 11:00) and [11:00, 12:00)
    # Naive sum across [10:00, 12:00) = 6 + 6 = 12, but TRUE peak concurrent = 6!
    res = [
        {"status": "CONFIRMED_RESERVED", "start_utc": "2026-12-20T10:00:00Z", "end_utc": "2026-12-20T11:00:00Z", "seats": 6},
        {"status": "HELD", "start_utc": "2026-12-20T11:00:00Z", "end_utc": "2026-12-20T12:00:00Z", "seats": 6},
        {"status": "CANCELLED", "start_utc": "2026-12-20T10:00:00Z", "end_utc": "2026-12-20T12:00:00Z", "seats": 9},
    ]
    occ = rise.compute_peak_concurrent_seats(res, "2026-12-20T10:00:00Z", "2026-12-20T12:00:00Z")
    assert occ["peak_concurrent_seats"] == 6
    assert occ["naive_intersecting_sum"] == 12


def test_rise_safety_hold_mvcc_capacity_reduction_and_idempotency():
    fac = {"id": 1, "capacity": 5, "availability_state": "AVAILABLE", "safety_hold_active": False, "version": 1}

    # Immediate safety hold succeeds
    hold = rise.validate_availability_transition(
        facility=fac, expected_version=1, target_state="UNAVAILABLE", reason_code="SAFETY_HOLD",
        actor_id=10, actor_role="officer",
    )
    assert hold["safety_hold_active"] is True
    assert hold["new_version"] == 2

    # Same actor cannot self-clear safety hold
    fac_held = {**fac, **hold, "version": 2, "safety_hold_reporter_id": 10}
    with pytest.raises(AuthorizationDeniedError) as exc:
        rise.validate_availability_transition(
            facility=fac_held, expected_version=2, target_state="AVAILABLE", reason_code=None,
            actor_id=10, actor_role="officer",
        )
    assert exc.value.code == "SAFETY_HOLD_SELF_CLEAR_FORBIDDEN"

    # Independent clearance authority succeeds
    cleared = rise.validate_availability_transition(
        facility=fac_held, expected_version=2, target_state="AVAILABLE", reason_code=None,
        actor_id=99, actor_role="college_admin",
    )
    assert cleared["safety_hold_cleared"] is True

    # Stale version fails with 409 ConcurrencyConflictError
    with pytest.raises(ConcurrencyConflictError):
        rise.validate_availability_transition(
            facility=fac_held, expected_version=1, target_state="AVAILABLE", reason_code=None,
            actor_id=99, actor_role="college_admin",
        )

    # Idempotency digest changes when TTL changes
    d1 = rise.build_reservation_idempotency_digest(
        actor_id=1, tenant_id=1, operation="CREATE_HOLD", facility_id=1,
        start_utc="2026-12-20T10:00:00Z", end_utc="2026-12-20T11:00:00Z", seats=1, ttl_seconds=600, idempotency_key="k1",
    )
    d2 = rise.build_reservation_idempotency_digest(
        actor_id=1, tenant_id=1, operation="CREATE_HOLD", facility_id=1,
        start_utc="2026-12-20T10:00:00Z", end_utc="2026-12-20T11:00:00Z", seats=1, ttl_seconds=900, idempotency_key="k1",
    )
    assert d1 != d2

    # Capacity reduction preserves CONSUMED history and cancels excess HELD before CONFIRMED
    rec = rise.reconcile_capacity_reduction(
        facility={"id": 1, "capacity": 10, "version": 1},
        expected_version=1,
        new_capacity=4,
        reservations=[
            {"id": 1, "status": "CONSUMED", "seats": 10, "start_utc": "2026-12-01T10:00:00Z", "end_utc": "2026-12-01T11:00:00Z"},
            {"id": 2, "status": "CONFIRMED_RESERVED", "seats": 4, "start_utc": "2027-01-10T10:00:00Z", "end_utc": "2027-01-10T11:00:00Z"},
            {"id": 3, "status": "HELD", "seats": 3, "start_utc": "2027-01-10T10:00:00Z", "end_utc": "2027-01-10T11:00:00Z"},
        ],
        now_utc="2026-12-30T00:00:00Z",
    )
    assert rec["preserved_consumed_ids"] == [1]
    assert rec["retained_active_ids"] == [2]
    assert [c["reservation_id"] for c in rec["cancelled_reservations"]] == [3]


def test_rise_execution_proof_anti_fraud_checks():
    res = {"id": 7, "status": "CONFIRMED_RESERVED", "start_utc": "2026-12-20T10:00:00Z", "end_utc": "2026-12-20T12:00:00Z"}
    tok = "c" * 64

    # Self-attestation blocked
    with pytest.raises(AuthorizationDeniedError):
        rise.verify_execution_proof(
            reservation=res, learner_id=5, supervisor_id=5, supervisor_role="officer",
            actual_start_utc="2026-12-20T10:00:00Z", actual_end_utc="2026-12-20T11:00:00Z",
            token_digest_sha256=tok, nda_safe_feedback="ok", now_utc="2026-12-21T00:00:00Z",
        )

    # Future-dated completion blocked
    with pytest.raises(EngineError) as exc:
        rise.verify_execution_proof(
            reservation=res, learner_id=5, supervisor_id=8, supervisor_role="officer",
            actual_start_utc="2026-12-20T10:00:00Z", actual_end_utc="2026-12-20T11:00:00Z",
            token_digest_sha256=tok, nda_safe_feedback="ok", now_utc="2026-12-20T10:30:00Z",
        )
    assert exc.value.code == "FUTURE_COMPLETION_FORBIDDEN"

    # Token reuse blocked
    with pytest.raises(EngineError) as exc2:
        rise.verify_execution_proof(
            reservation=res, learner_id=5, supervisor_id=8, supervisor_role="officer",
            actual_start_utc="2026-12-20T10:00:00Z", actual_end_utc="2026-12-20T11:00:00Z",
            token_digest_sha256=tok, nda_safe_feedback="ok", token_already_used=True, now_utc="2026-12-21T00:00:00Z",
        )
    assert exc2.value.code == "EXECUTION_TOKEN_REUSED"

    # Valid proof succeeds
    ok = rise.verify_execution_proof(
        reservation=res, learner_id=5, supervisor_id=8, supervisor_role="officer",
        actual_start_utc="2026-12-20T10:15:00Z", actual_end_utc="2026-12-20T11:45:00Z",
        token_digest_sha256=tok, nda_safe_feedback="Completed lab tasks safely.", now_utc="2026-12-21T00:00:00Z",
    )
    assert ok["payload"]["csm13_state"] == "TOKEN_BURNED_VERIFIED"
    assert ok["payload"]["csm12_target_state"] == "CONSUMED"
