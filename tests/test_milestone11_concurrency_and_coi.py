"""Milestone 11: Optimistic concurrency control & Reviewer COI enforcement tests.

All tests use synthetic fixtures inside temporary isolated directories. Preserves
all locked programme constraints (INR 0, zero AI/agents, A7 disabled, UI-10 fail-closed).
"""
from __future__ import annotations

import sqlite3
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import store
from app.main import app
from app.migrations import MIGRATIONS, apply_migrations, ensure_migrations_table
from app.security import rate_limiter


@pytest.fixture
def m11_client(monkeypatch):
    with tempfile.TemporaryDirectory() as folder:
        base = Path(folder)
        monkeypatch.setattr(store, "DB", base / "m11.db")
        monkeypatch.setattr(store, "UPLOAD_DIR", base / "uploads")
        monkeypatch.setenv("SKILLGRAPH_ENV", "test")
        monkeypatch.setenv("SKILLGRAPH_SIGNING_KEY", "m11-synthetic-signing-key-minimum-32-chars-ok")
        monkeypatch.setenv("SKILLGRAPH_ENABLE_DEMO", "true")
        monkeypatch.setenv("SKILLGRAPH_SEED_DEMO", "true")
        monkeypatch.setenv("SKILLGRAPH_COOKIE_SECURE", "false")
        monkeypatch.setenv("SKILLGRAPH_RATE_LIMIT_PER_MIN", "1000")
        monkeypatch.setenv("SKILLGRAPH_AUTH_RATE_LIMIT_PER_MIN", "500")
        rate_limiter.reset()
        store.init_db()
        with TestClient(app) as c:
            yield c, base


def _auth(c: TestClient, email: str, password: str = "DemoPass123!") -> dict[str, str]:
    r = c.post("/api/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": "Bearer " + r.json()["token"]}


def _prepare_placement_fixture(c: TestClient, off_h: dict[str, str], rev_h: dict[str, str], rahul_h: dict[str, str]):
    """Verify Rahul's SQL & REST APIs, create an application, schedule, and issue an offer."""
    # Add SQL evidence and verify both SQL (new) and REST APIs (#2) for Rahul (#1)
    assert c.post("/api/evidence/1/review", headers=rev_h, json={
        "decision": "verified", "method": "practical_challenge",
        "note": "Verified Python implementation under timed practical challenge.",
        "technical_understanding": 4, "independent_execution": 4, "validation": 4,
    }).status_code == 200
    assert c.post("/api/evidence/2/review", headers=rev_h, json={
        "decision": "verified", "method": "practical_challenge",
        "note": "Verified REST API endpoints and status codes cleanly.",
        "technical_understanding": 4, "independent_execution": 4, "validation": 4,
    }).status_code == 200
    ev_sql = c.post("/api/evidence", headers=rahul_h, json={
        "skill": "SQL", "kind": "project", "title": "Normalized relational DB project",
        "details": "Built schema with composite foreign keys and indexed queries.",
    }).json()["id"]
    assert c.post(f"/api/evidence/{ev_sql}/review", headers=rev_h, json={
        "decision": "verified", "method": "lab_assessment",
        "note": "Demonstrated SQL joins and constraint handling independently.",
        "technical_understanding": 4, "independent_execution": 4, "validation": 4,
    }).status_code == 200

    assert c.patch("/api/jobs/1/state", headers=off_h, json={"state": "open"}).status_code == 200
    app_id = c.post("/api/jobs/1/apply", headers=rahul_h).json()["application_id"]
    sched_id = c.post(
        f"/api/applications/{app_id}/schedules",
        headers=off_h,
        json={"stage_type": "technical_interview", "scheduled_at": "2027-06-15T10:00:00Z", "location_or_link": "Room 401"},
    ).json()["id"]
    assert c.post(
        f"/api/applications/{app_id}/stage",
        headers=off_h,
        json={"to_stage": "shortlisted", "student_visible_note": "Shortlisted for technical evaluation."},
    ).status_code == 200
    offer_id = c.post(
        f"/api/applications/{app_id}/offer",
        headers=off_h,
        json={"issue_date": "2027-06-16", "response_deadline": "2027-06-30", "compensation_summary": "INR 8 LPA synthetic"},
    ).json()["id"]
    return app_id, sched_id, offer_id


def test_optimistic_concurrency_preconditions_and_412_conflicts(m11_client):
    c, _ = m11_client
    off_h = _auth(c, "officer@northstar.demo")
    harbor_off_h = _auth(c, "officer@harbor.demo")
    rev_h = _auth(c, "reviewer@northstar.demo")
    rahul_h = _auth(c, "rahul@northstar.demo")
    plat_h = _auth(c, "platform@skillgraph.demo")

    # GET /api/jobs/1 emits ETag + versions
    j_get = c.get("/api/jobs/1", headers=off_h)
    assert j_get.status_code == 200
    assert j_get.headers.get("ETag") == '"1"'
    assert j_get.json()["rule_version"] == 1
    assert j_get.json()["row_version"] == 1

    # Valid weak ETag W/"1" updates rules -> rule_version 2
    r_ok = c.put(
        "/api/jobs/1/rules",
        headers={**off_h, "If-Match": 'W/"1"'},
        json={"min_cgpa": 7.2, "max_backlogs": 0, "required_skills": ["Python", "SQL", "REST APIs"]},
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["rule_version"] == 2
    assert r_ok.headers.get("ETag") == '"2"'

    # Stale If-Match "1" -> 412 Precondition Failed and no silent overwrite
    r_stale = c.put(
        "/api/jobs/1/rules",
        headers={**off_h, "If-Match": '"1"'},
        json={"min_cgpa": 8.8, "max_backlogs": 0, "required_skills": ["Python", "SQL", "REST APIs"]},
    )
    assert r_stale.status_code == 412
    assert c.get("/api/jobs/1", headers=off_h).json()["min_cgpa"] == 7.2

    # Malformed & conflicting preconditions -> 400
    assert c.put(
        "/api/jobs/1/rules",
        headers={**off_h, "If-Match": "*"},
        json={"min_cgpa": 7.0, "max_backlogs": 0, "required_skills": ["Python"]},
    ).status_code == 400
    assert c.put(
        "/api/jobs/1/rules",
        headers={**off_h, "If-Match": '"2"'},
        json={"min_cgpa": 7.0, "max_backlogs": 0, "required_skills": ["Python"], "expected_rule_version": 1},
    ).status_code == 400

    # Cross-tenant stale precondition MUST return 404 (zero cross-tenant existence oracle)
    assert c.put(
        "/api/jobs/1/rules",
        headers={**harbor_off_h, "If-Match": '"1"'},
        json={"min_cgpa": 6.0, "max_backlogs": 0, "required_skills": ["Python"]},
    ).status_code == 404

    # Prepare application, schedule, and offer
    app_id, sched_id, offer_id = _prepare_placement_fixture(c, off_h, rev_h, rahul_h)

    # Stale application stage transition -> 412
    apps_now = [a for a in c.get("/api/applications", headers=off_h).json() if a["id"] == app_id][0]
    app_ver = apps_now["row_version"]
    assert c.post(
        f"/api/applications/{app_id}/stage",
        headers={**off_h, "If-Match": '"1"'},
        json={"to_stage": "assessment", "student_visible_note": "Stale stage attempt must fail."},
    ).status_code == 412
    assert c.post(
        f"/api/applications/{app_id}/stage",
        headers=harbor_off_h,
        json={"to_stage": "assessment", "student_visible_note": "Cross-tenant 404 check.", "expected_version": 1},
    ).status_code == 404

    # Schedule: valid v1 -> v2, stale v1 -> 412
    sc_ok = c.patch(
        f"/api/schedules/{sched_id}",
        headers={**off_h, "If-Match": '"1"'},
        json={"action": "reschedule", "scheduled_at": "2027-06-18T11:00:00Z", "reason": "Updated interview slot"},
    )
    assert sc_ok.status_code == 200
    assert sc_ok.json()["row_version"] == 2
    assert c.patch(
        f"/api/schedules/{sched_id}",
        headers=off_h,
        json={"action": "complete", "reason": "Done", "expected_version": 1},
    ).status_code == 412

    # Offer correction: stale -> 412, matching -> 200
    assert c.post(
        f"/api/offers/{offer_id}/correct",
        headers={**off_h, "If-Match": '"99"'},
        json={"new_offer_status": "superseded", "reason": "Stale version must not supersede offer."},
    ).status_code == 412
    off_ok = c.post(
        f"/api/offers/{offer_id}/correct",
        headers={**off_h, "If-Match": '"1"'},
        json={"new_offer_status": "superseded", "reason": "Updated offer letter issued to student."},
    )
    assert off_ok.status_code == 200
    assert off_ok.json()["row_version"] == 2
    assert off_ok.headers.get("ETag") == '"2"'

    # Verify stale-write audit trail in platform security failures & tenant audit log
    sec_fails = c.get("/api/admin/security-failures?limit=50", headers=plat_h).json()["items"]
    assert any(it["failure_code"] == "STALE_WRITE_PRECONDITION_FAILED" for it in sec_fails)
    tenant_aud = c.get("/api/audit", headers=off_h).json()
    assert any(ev["action"] == "concurrency.conflict_blocked" for ev in tenant_aud)


def test_idempotency_replay_preserves_200_under_version_bump(m11_client):
    c, _ = m11_client
    rev_h = _auth(c, "reviewer@northstar.demo")
    # Review evidence #1 with explicit If-Match: "1" and Idempotency-Key
    r1 = c.post(
        "/api/evidence/1/review",
        headers={**rev_h, "If-Match": '"1"', "Idempotency-Key": "ev1-idem-key"},
        json={
            "decision": "verified", "method": "practical_challenge",
            "note": "Verified Python task on first submission cleanly.",
            "technical_understanding": 4, "independent_execution": 4, "validation": 4,
        },
    )
    assert r1.status_code == 200
    assert r1.json()["row_version"] == 2

    # Replay with SAME Idempotency-Key & original If-Match returns cached 200 instead of 412
    r_replay = c.post(
        "/api/evidence/1/review",
        headers={**rev_h, "If-Match": '"1"', "Idempotency-Key": "ev1-idem-key"},
        json={
            "decision": "verified", "method": "practical_challenge",
            "note": "Verified Python task on first submission cleanly.",
            "technical_understanding": 4, "independent_execution": 4, "validation": 4,
        },
    )
    assert r_replay.status_code == 200
    assert r_replay.json()["row_version"] == 2

    # Different Idempotency-Key with stale If-Match fails closed with 412
    r_stale = c.post(
        "/api/evidence/1/review",
        headers={**rev_h, "If-Match": '"1"', "Idempotency-Key": "ev1-different-key"},
        json={
            "decision": "verified", "method": "practical_challenge",
            "note": "Verified Python task on first submission cleanly.",
            "technical_understanding": 4, "independent_execution": 4, "validation": 4,
        },
    )
    assert r_stale.status_code == 412


def test_multithreaded_concurrent_writes_never_silently_overwrite(m11_client):
    c, _ = m11_client
    off_h = _auth(c, "officer@northstar.demo")
    rev_h = _auth(c, "reviewer@northstar.demo")
    rahul_h = _auth(c, "rahul@northstar.demo")
    app_id, sched_id, offer_id = _prepare_placement_fixture(c, off_h, rev_h, rahul_h)

    # 1. Parallel update_rules racing on rule_version 1
    def _race_rules(idx: int):
        tc = TestClient(app)
        return tc.put(
            "/api/jobs/1/rules",
            headers={**off_h, "If-Match": '"1"'},
            json={"min_cgpa": 7.0 + 0.1 * idx, "max_backlogs": 0, "required_skills": ["Python", "SQL", "REST APIs"]},
        ).status_code

    with ThreadPoolExecutor(max_workers=4) as pool:
        rule_codes = list(pool.map(_race_rules, range(4)))
    assert rule_codes.count(200) == 1, f"Expected single rule winner, got {rule_codes}"
    assert rule_codes.count(412) == 3, f"Expected 3 stale losers, got {rule_codes}"

    # 2a. Parallel reschedule WITHOUT If-Match serializes via BEGIN IMMEDIATE -> no lost reschedule_count updates
    def _race_schedule_serial(idx: int):
        tc = TestClient(app)
        return tc.patch(
            f"/api/schedules/{sched_id}",
            headers=off_h,
            json={"action": "reschedule", "scheduled_at": f"2027-06-2{idx+1}T10:00:00Z", "reason": f"Concurrent slot {idx}"},
        ).status_code

    with ThreadPoolExecutor(max_workers=4) as pool:
        sched_serial_codes = list(pool.map(_race_schedule_serial, range(4)))
    assert sched_serial_codes == [200, 200, 200, 200]
    sc_after_serial = [s for s in c.get(f"/api/schedules?application_id={app_id}", headers=off_h).json()["schedules"] if s["id"] == sched_id][0]
    assert sc_after_serial["reschedule_count"] == 4
    assert sc_after_serial["row_version"] == 5

    # 2b. Parallel reschedule WITH If-Match: "5" -> exactly 1 winner (200), 3 stale losers (412)
    def _race_schedule_precond(idx: int):
        tc = TestClient(app)
        return tc.patch(
            f"/api/schedules/{sched_id}",
            headers={**off_h, "If-Match": '"5"'},
            json={"action": "reschedule", "scheduled_at": f"2027-07-0{idx+1}T10:00:00Z", "reason": f"Precond slot {idx}"},
        ).status_code

    with ThreadPoolExecutor(max_workers=4) as pool:
        sched_pre_codes = list(pool.map(_race_schedule_precond, range(4)))
    assert sched_pre_codes.count(200) == 1, f"Expected single schedule winner, got {sched_pre_codes}"
    assert sched_pre_codes.count(412) == 3

    # 2c. Parallel cancel WITHOUT If-Match -> state guard + BEGIN IMMEDIATE gives 1 winner (200), 3 state conflicts (409)
    def _race_schedule_cancel(idx: int):
        tc = TestClient(app)
        return tc.patch(
            f"/api/schedules/{sched_id}",
            headers=off_h,
            json={"action": "cancel", "reason": f"Cancel race #{idx} on interview"},
        ).status_code

    with ThreadPoolExecutor(max_workers=3) as pool:
        cancel_codes = list(pool.map(_race_schedule_cancel, range(3)))
    assert cancel_codes.count(200) == 1
    assert cancel_codes.count(409) == 2

    # 3. Parallel advance_application_stage racing from offer_issued -> rejected with expected_version
    cur_app_ver = [a for a in c.get("/api/applications", headers=off_h).json() if a["id"] == app_id][0]["row_version"]
    def _race_stage(idx: int):
        tc = TestClient(app)
        return tc.post(
            f"/api/applications/{app_id}/stage",
            headers=off_h,
            json={"to_stage": "rejected", "student_visible_note": f"Concurrent decision {idx}", "expected_version": cur_app_ver},
        ).status_code

    with ThreadPoolExecutor(max_workers=3) as pool:
        stage_codes = list(pool.map(_race_stage, range(3)))
    assert stage_codes.count(200) == 1, f"Expected single stage winner, got {stage_codes}"
    assert stage_codes.count(412) == 2

    # 4. Parallel correct_offer racing on row_version 1
    def _race_offer(idx: int):
        tc = TestClient(app)
        return tc.post(
            f"/api/offers/{offer_id}/correct",
            headers={**off_h, "If-Match": '"1"'},
            json={"new_offer_status": "superseded", "reason": f"Concurrent correction pass #{idx} on offer."},
        ).status_code

    with ThreadPoolExecutor(max_workers=3) as pool:
        offer_codes = list(pool.map(_race_offer, range(3)))
    assert offer_codes.count(200) == 1
    assert offer_codes.count(412) == 2


def test_reviewer_coi_lifecycle_enforcement_confidentiality_and_history(m11_client):
    c, _ = m11_client
    rahul_h = _auth(c, "rahul@northstar.demo")
    rev_h = _auth(c, "reviewer@northstar.demo")
    off_h = _auth(c, "officer@northstar.demo")
    adm_h = _auth(c, "admin@northstar.demo")
    rec_h = _auth(c, "recruiter@northstar.demo")
    harbor_off_h = _auth(c, "officer@harbor.demo")
    plat_h = _auth(c, "platform@skillgraph.demo")

    # Student completes a mock practice reflection so we can test BOTH evidence & mock COI paths
    qs = c.get("/api/mock/questions?role=fullstack", headers=rahul_h).json()["questions"]
    assert len(qs) == 32
    mock_id = c.post(
        "/api/mock/submit",
        headers=rahul_h,
        json={"role": "fullstack", "answers": {}, "interview_reflection": "Explained CSRF double-submit & HttpOnly separation clearly."},
    ).json()["id"]

    # Historical assessment BEFORE COI/policy events: verify Evidence #2 right now
    hist_rev = c.post(
        "/api/evidence/2/review",
        headers=rev_h,
        json={
            "decision": "verified", "method": "practical_challenge",
            "note": "Historical verification before COI rules changed.",
            "technical_understanding": 4, "independent_execution": 4, "validation": 4,
            "coi_attestation": "no_known_conflict",
        },
    )
    assert hist_rev.status_code == 200
    assert hist_rev.json()["coi_status"] == "no_known_conflict"

    # Self-review & self-COI prevention
    assert c.post(
        "/api/coi/declarations",
        headers=rahul_h,
        json={"target_type": "evidence", "target_id": 1, "declaration_status": "no_known_conflict"},
    ).status_code == 403

    # Reviewer cannot declare COI on unresolved institutional policy silently
    assert c.post(
        "/api/coi/declarations",
        headers=rev_h,
        json={
            "target_type": "evidence", "target_id": 1,
            "declaration_status": "no_known_conflict", "conflict_reason_code": "unresolved_policy",
        },
    ).status_code == 403

    # Reviewer declares conflict on Evidence #1 AND declines review on Mock #mock_id
    secret_rationale = "Confidential COI rationale: directly supervised student thesis"
    d_ev = c.post(
        "/api/coi/declarations",
        headers=rev_h,
        json={
            "target_type": "evidence", "target_id": 1,
            "declaration_status": "conflict_declared",
            "conflict_reason_code": "mentor_or_supervisor",
            "rationale": secret_rationale,
        },
    )
    assert d_ev.status_code == 201
    ev_decl_id = d_ev.json()["id"]

    d_mk = c.post(
        "/api/coi/declarations",
        headers=rev_h,
        json={
            "target_type": "mock", "target_id": mock_id,
            "declaration_status": "review_declined",
            "conflict_reason_code": "personal_or_family",
            "rationale": "Confidential COI rationale: family acquaintance",
        },
    )
    assert d_mk.status_code == 201
    mk_decl_id = d_mk.json()["id"]

    # Conflicted reviewer CANNOT self-clear declaration back to no_known_conflict
    assert c.post(
        "/api/coi/declarations",
        headers=rev_h,
        json={"target_type": "evidence", "target_id": 1, "declaration_status": "no_known_conflict"},
    ).status_code == 409

    # Server-side enforcement: conflicted reviewer BLOCKED on both review_evidence and review_mock (even if sending inline attestation!)
    blk_ev = c.post(
        "/api/evidence/1/review",
        headers=rev_h,
        json={
            "decision": "verified", "method": "practical_challenge",
            "note": "Attempted review despite declared COI.",
            "technical_understanding": 4, "independent_execution": 4, "validation": 4,
            "coi_attestation": "no_known_conflict",
        },
    )
    assert blk_ev.status_code == 403

    blk_mk = c.post(
        f"/api/mocks/{mock_id}/review",
        headers=rev_h,
        json={"feedback": "Attempted mock feedback despite decline.", "readiness_rating": 4, "coi_attestation": "no_known_conflict"},
    )
    assert blk_mk.status_code == 403

    # Officer puts Evidence COI in reassigned_pending -> blocks even other reviewers fail-closed until named assignee chosen
    pend_r = c.post(
        f"/api/coi/declarations/{ev_decl_id}/reassign",
        headers={**off_h, "If-Match": '"1"'},
        json={"action": "mark_pending", "note": "Placing under reassigned_pending pending panel choice"},
    )
    assert pend_r.status_code == 200
    assert pend_r.json()["declaration_status"] == "reassigned_pending"
    assert c.post(
        "/api/evidence/1/review",
        headers=adm_h,
        json={
            "decision": "verified", "method": "practical_challenge",
            "note": "Attempt while reassigned_pending must fail closed.",
            "technical_understanding": 4, "independent_execution": 4, "validation": 4,
        },
    ).status_code == 409

    # Reassignment validation: cannot reassign to student (409), conflicted reviewer (409), or Harbor user (404)
    assert c.post(
        f"/api/coi/declarations/{ev_decl_id}/reassign",
        headers={**off_h, "If-Match": '"2"'},
        json={"action": "reassign", "reassigned_to_reviewer_id": 1, "note": "Self assignment invalid"},
    ).status_code == 409
    assert c.post(
        f"/api/coi/declarations/{ev_decl_id}/reassign",
        headers={**off_h, "If-Match": '"2"'},
        json={"action": "reassign", "reassigned_to_reviewer_id": 7, "note": "Back to conflicted reviewer invalid"},
    ).status_code == 409
    assert c.post(
        f"/api/coi/declarations/{ev_decl_id}/reassign",
        headers={**off_h, "If-Match": '"2"'},
        json={"action": "reassign", "reassigned_to_reviewer_id": 6, "note": "Cross-tenant assignment invalid"},
    ).status_code == 404
    assert c.post(
        f"/api/coi/declarations/{ev_decl_id}/reassign",
        headers=harbor_off_h,
        json={"action": "reassign", "reassigned_to_reviewer_id": 6, "note": "Cross-tenant caller invalid"},
    ).status_code == 404

    # Reassign Evidence #1 to Officer (#3) & Mock #mock_id to College Admin (#8)
    re_ev = c.post(
        f"/api/coi/declarations/{ev_decl_id}/reassign",
        headers={**off_h, "If-Match": '"2"'},
        json={"action": "reassign", "reassigned_to_reviewer_id": 3, "note": "Reassigned to independent placement officer."},
    )
    assert re_ev.status_code == 200
    assert re_ev.json()["declaration_status"] == "reassigned"

    re_mk = c.post(
        f"/api/coi/declarations/{mk_decl_id}/reassign",
        headers={**off_h, "If-Match": '"1"'},
        json={"action": "reassign", "reassigned_to_reviewer_id": 8, "note": "Reassigned mock reflection to college admin."},
    )
    assert re_mk.status_code == 200

    # Original conflicted reviewer STILL blocked; unassigned College Admin #8 blocked on Evidence #1
    assert c.post(
        "/api/evidence/1/review",
        headers=rev_h,
        json={
            "decision": "verified", "method": "practical_challenge",
            "note": "Conflicted reviewer must stay blocked post-reassign.",
            "technical_understanding": 4, "independent_execution": 4, "validation": 4,
        },
    ).status_code == 403
    assert c.post(
        "/api/evidence/1/review",
        headers=adm_h,
        json={
            "decision": "verified", "method": "practical_challenge",
            "note": "Unassigned assessor cannot intercept reassigned evidence.",
            "technical_understanding": 4, "independent_execution": 4, "validation": 4,
        },
    ).status_code == 403

    # Assigned Officer (#3) completes Evidence #1 review & assigned Admin (#8) completes Mock review
    assert c.post(
        "/api/evidence/1/review",
        headers=off_h,
        json={
            "decision": "verified", "method": "practical_challenge",
            "note": "Verified cleanly after authorized COI reassignment.",
            "technical_understanding": 4, "independent_execution": 4, "validation": 4,
            "coi_attestation": "no_known_conflict",
        },
    ).status_code == 200
    assert c.post(
        f"/api/mocks/{mock_id}/review",
        headers=adm_h,
        json={"feedback": "Constructive mock reflection feedback after COI reassignment.", "readiness_rating": 3, "coi_attestation": "no_known_conflict"},
    ).status_code == 200

    # Confidentiality guarantees: students & recruiters never see COI records or rationales; audit logs never expose raw rationale
    assert c.get("/api/coi/declarations", headers=rahul_h).status_code == 403
    assert c.get("/api/coi/declarations", headers=rec_h).status_code == 403
    rahul_export = str(c.get("/api/me/data-export", headers=rahul_h).json())
    assert secret_rationale not in rahul_export
    aud_str = str(c.get("/api/audit", headers=off_h).json())
    assert secret_rationale not in aud_str
    sec_fails = str(c.get("/api/admin/security-failures?limit=50", headers=plat_h).json())
    assert "COI_REVIEW_BLOCKED" in sec_fails
    assert secret_rationale not in sec_fails

    # Historical Evidence #2 verification remained untouched throughout
    ev2_hist = [e for e in c.get("/api/reviews/evidence?status=verified", headers=off_h).json() if e["id"] == 2][0]
    assert ev2_hist["status"] == "verified"
    assert int(ev2_hist["verified_by"]) == 7

    # DB-level trigger check on mock_reviews self-review
    with store.connection() as conn:
        with pytest.raises(sqlite3.IntegrityError, match="SELF_REVIEW_PROHIBITED"):
            conn.execute(
                "INSERT INTO mock_reviews(tenant_id, mock_id, reviewer_id, feedback, readiness_rating, reviewed_at) "
                "VALUES (1, ?, 1, 'Bypass API self-review attempt', 4, '2027-01-01T00:00:00Z')",
                (mock_id,),
            )


def test_migration_009_upgrade_from_008_preserves_existing_rows():
    with tempfile.TemporaryDirectory() as folder:
        dbp = Path(folder) / "upgrade008.db"
        conn = sqlite3.connect(str(dbp))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        ensure_migrations_table(conn)
        for ver, name, fn in MIGRATIONS[:8]:
            fn(conn)
            conn.execute(
                "INSERT OR IGNORE INTO schema_migrations(version, name, checksum, applied_at) VALUES (?, ?, ?, '2026-01-01T00:00:00Z')",
                (ver, name, "pre009"),
            )
        conn.execute("INSERT INTO tenants(id, name, slug, status, created_at) VALUES (1, 'T1', 't1', 'active', '2026-01-01T00:00:00Z')")
        conn.execute(
            "INSERT INTO users(id, tenant_id, name, email, password_hash, role, created_at, updated_at) "
            "VALUES (1, 1, 'Stu', 's@t1.demo', 'h', 'student', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')"
        )
        conn.execute(
            "INSERT INTO jobs(id, tenant_id, company, title, role_type, min_cgpa, max_backlogs, required_skills, date_text, rule_version) "
            "VALUES (1, 1, 'Co', 'Eng', 'backend', 7.0, 0, '[\"Python\"]', '2027-01-01', 3)"
        )
        conn.commit()

        ran = apply_migrations(conn)
        assert ran == [
            "009_concurrency_and_reviewer_coi",
            "010_shared_rate_limits_and_storage_meta",
            "011_product_completion_and_workflows",
            "012_product_intelligence_layer",
            "013_security_privacy_integrity_remediation",
            "014_four_engines_rise_and_agent_runtime",
            "015_batch81_remediation",
        ]
        job_row = conn.execute("SELECT rule_version, row_version FROM jobs WHERE id=1").fetchone()
        assert job_row["rule_version"] == 3
        assert job_row["row_version"] == 1
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
        conn.close()
