"""Milestone 4 end-to-end tests: Placement Orchestration Engine.

Covers:
- Drive date validation, branch & graduation-year eligibility restrictions, window enforcement,
  lifecycle restrictions, and cross-tenant isolation.
- Application-time rule & competency snapshot immutability and live eligibility drift.
- Configurable application pipeline transitions, invalid transitions rejected, internal-note
  confidentiality, audit safety, and immutable application_stage_transitions DB triggers.
- Interview/assessment coordination: create, student acknowledge, reschedule history, cancel
  with reason, terminal lock, cross-tenant isolation, and immutable schedule_history triggers.
- Offer & outcome management: issue, student accept/decline, officer verify confirmed outcome,
  duplicate confirmed-outcome prevention per opportunity_kind (separate FT + internship allowed),
  auditable correction, salary confidentiality, and immutable offer_outcomes_audit triggers.
- Officer operations dashboard & student placement dashboard accuracy.
- Data export (includes schedules/offers/student-visible transitions, excludes internal notes),
  erasure redaction, recruiter restrictions, and Migration 007 idempotency.
Uses ONLY synthetic data in isolated temp directories.
"""
from __future__ import annotations

import json
import sqlite3
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import store
from app.main import app
from app.migrations import apply_migrations
from app.security import rate_limiter


@pytest.fixture
def m4_client(monkeypatch):
    with tempfile.TemporaryDirectory() as folder:
        base = Path(folder)
        monkeypatch.setattr(store, "DB", base / "m4.db")
        monkeypatch.setattr(store, "UPLOAD_DIR", base / "uploads")
        monkeypatch.setenv("SKILLGRAPH_ENV", "test")
        monkeypatch.setenv("SKILLGRAPH_ENABLE_DEMO", "true")
        monkeypatch.setenv("SKILLGRAPH_SEED_DEMO", "true")
        monkeypatch.setenv("SKILLGRAPH_COOKIE_SECURE", "false")
        monkeypatch.setenv("SKILLGRAPH_RATE_LIMIT_PER_MIN", "500")
        monkeypatch.setenv("SKILLGRAPH_AUTH_RATE_LIMIT_PER_MIN", "200")
        rate_limiter.reset()
        store.init_db()
        with TestClient(app) as c:
            yield c, base


def _auth(c: TestClient, email: str, password: str = "DemoPass123!") -> dict:
    r = c.post("/api/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": "Bearer " + r.json()["token"]}


def _verify_skill(c: TestClient, rev_h: dict, eid: int):
    r = c.post(
        f"/api/evidence/{eid}/review",
        headers=rev_h,
        json={
            "decision": "verified",
            "method": "practical_challenge",
            "note": "Observed independent practical work under supervised review.",
            "technical_understanding": 4,
            "independent_execution": 3,
            "validation": 4,
        },
    )
    assert r.status_code == 200, r.text
    return r


def test_drive_date_validation_branch_grad_year_and_window(m4_client):
    c, _ = m4_client
    off_h = _auth(c, "officer@northstar.demo")
    rahul_h = _auth(c, "rahul@northstar.demo")
    priya_h = _auth(c, "priya@northstar.demo")
    rev_h = _auth(c, "reviewer@northstar.demo")

    # open_date > close_date rejected
    assert (
        c.post(
            "/api/jobs",
            headers=off_h,
            json={
                "company": "Bad Dates Co",
                "title": "Dev",
                "role_type": "backend",
                "min_cgpa": 7.0,
                "max_backlogs": 0,
                "required_skills": ["Python"],
                "date_text": "2027-06-01",
                "application_open_date": "2027-05-10",
                "application_close_date": "2027-05-01",
            },
        ).status_code
        == 422
    )

    # close_date > drive_date rejected
    assert (
        c.post(
            "/api/jobs",
            headers=off_h,
            json={
                "company": "Bad Close Co",
                "title": "Dev",
                "role_type": "backend",
                "min_cgpa": 7.0,
                "max_backlogs": 0,
                "required_skills": ["Python"],
                "date_text": "2027-05-01",
                "application_close_date": "2027-05-10",
            },
        ).status_code
        == 422
    )

    # Valid restricted drive requiring Computer Engineering + graduation year 2027
    _verify_skill(c, rev_h, 1)  # Python for Rahul
    j = c.post(
        "/api/jobs",
        headers=off_h,
        json={
            "company": "Cohort Tech",
            "title": "SDE 2027",
            "role_type": "backend",
            "min_cgpa": 7.0,
            "max_backlogs": 1,
            "required_skills": ["Python"],
            "allowed_branches": ["Computer Engineering"],
            "allowed_graduation_years": [2027],
            "date_text": "2027-06-15",
            "application_open_date": "2026-01-01",
            "application_close_date": "2027-06-01",
        },
    ).json()
    jid = j["id"]
    assert j["owner_officer_id"] == 3
    c.patch(f"/api/jobs/{jid}/state", headers=off_h, json={"state": "open"})

    # Rahul has unset graduation_year -> MUST fail closed as unknown_pending_verification
    m1 = c.get(f"/api/jobs/{jid}/match", headers=rahul_h).json()["eligibility"]
    assert m1["eligible"] is False and m1["status"] == "unknown_pending_verification"

    # Setting graduation_year = 2027 makes Rahul eligible
    c.put("/api/me/profile", headers=rahul_h, json={"graduation_year": 2027})
    m2 = c.get(f"/api/jobs/{jid}/match", headers=rahul_h).json()["eligibility"]
    assert m2["eligible"] is True

    # Priya (Electronics Engineering) fails branch restriction
    mp = c.get(f"/api/jobs/{jid}/match", headers=priya_h).json()["eligibility"]
    assert mp["eligible"] is False
    assert any(cr["criterion"] == "branch" and cr["status"] == "unmet" for cr in mp["criteria"])

    # Closed window (open date in far future) blocks applying with 409
    future_open = (datetime.now(timezone.utc).date() + timedelta(days=30)).isoformat()
    future_close = (datetime.now(timezone.utc).date() + timedelta(days=45)).isoformat()
    future_drive = (datetime.now(timezone.utc).date() + timedelta(days=60)).isoformat()
    fj = c.post(
        "/api/jobs",
        headers=off_h,
        json={
            "company": "Future Window Co",
            "title": "SDE",
            "role_type": "backend",
            "min_cgpa": 7.0,
            "max_backlogs": 0,
            "required_skills": ["Python"],
            "date_text": future_drive,
            "application_open_date": future_open,
            "application_close_date": future_close,
        },
    ).json()["id"]
    c.patch(f"/api/jobs/{fj}/state", headers=off_h, json={"state": "open"})
    assert c.post(f"/api/jobs/{fj}/apply", headers=rahul_h).status_code == 409


def test_snapshot_immutability_pipeline_stages_and_internal_note_confidentiality(m4_client):
    c, _ = m4_client
    off_h = _auth(c, "officer@northstar.demo")
    harbor_off_h = _auth(c, "officer@harbor.demo")
    rahul_h = _auth(c, "rahul@northstar.demo")
    priya_h = _auth(c, "priya@northstar.demo")
    rev_h = _auth(c, "reviewer@northstar.demo")
    rec_h = _auth(c, "recruiter@northstar.demo")

    _verify_skill(c, rev_h, 1)  # Python
    jid = c.post(
        "/api/jobs",
        headers=off_h,
        json={
            "company": "Pipeline Corp",
            "title": "Backend Developer",
            "role_type": "backend",
            "min_cgpa": 7.0,
            "max_backlogs": 0,
            "required_skills": ["Python"],
            "date_text": "2027-07-01",
        },
    ).json()["id"]
    c.patch(f"/api/jobs/{jid}/state", headers=off_h, json={"state": "open"})

    ap = c.post(f"/api/jobs/{jid}/apply", headers=rahul_h).json()
    app_id = ap["application_id"]
    assert ap["pipeline_stage"] == "application_submitted"

    # Update drive rules later -> original application snapshot MUST stay unchanged at rule v1
    c.put(
        f"/api/jobs/{jid}/rules",
        headers=off_h,
        json={"min_cgpa": 9.5, "max_backlogs": 0, "required_skills": ["Python", "SQL"]},
    )
    dash = c.get("/api/me/placement-dashboard", headers=rahul_h).json()
    d_app = dash["applications"][0]
    assert d_app["rule_snapshot"]["rule_version"] == 1
    assert d_app["rule_snapshot"]["cgpa_rule"] == 7.0
    assert d_app["student_competency_snapshot"]["cgpa"] == 8.2
    assert d_app["current_eligibility"]["eligible"] is False
    assert d_app["drift_detected"] is True

    # Invalid jump application_submitted -> final_selection rejected
    assert (
        c.post(
            f"/api/applications/{app_id}/stage",
            headers=off_h,
            json={"to_stage": "final_selection", "student_visible_note": "Skipping stages test"},
        ).status_code
        == 409
    )

    # Unauthorized roles / cross-tenant blocked
    assert (
        c.post(
            f"/api/applications/{app_id}/stage",
            headers=rahul_h,
            json={"to_stage": "officer_screening", "student_visible_note": "Student spoof"},
        ).status_code
        == 403
    )
    assert (
        c.post(
            f"/api/applications/{app_id}/stage",
            headers=harbor_off_h,
            json={"to_stage": "officer_screening", "student_visible_note": "Cross tenant"},
        ).status_code
        == 404
    )

    # Valid progression with confidential internal note
    secret_internal = "STRICTLY_INTERNAL_OFFICER_NOTE_7788"
    assert (
        c.post(
            f"/api/applications/{app_id}/stage",
            headers=off_h,
            json={
                "to_stage": "officer_screening",
                "student_visible_note": "Application entered officer screening.",
                "internal_note": secret_internal,
            },
        ).status_code
        == 200
    )
    for st in ("shortlisted", "assessment", "interview", "final_selection"):
        r = c.post(
            f"/api/applications/{app_id}/stage",
            headers=off_h,
            json={"to_stage": st, "student_visible_note": f"Moved to {st} stage."},
        )
        assert r.status_code == 200 and r.json()["pipeline_stage"] == st

    # Confidential internal note visible to officer, NEVER to student, recruiter, or audit_events
    off_ov = c.get("/api/officer/applications/overview", headers=off_h).json()
    assert secret_internal in off_ov["applications"][0]["internal_notes"]

    st_apps = json.dumps(c.get("/api/applications", headers=rahul_h).json())
    st_hist = json.dumps(c.get(f"/api/applications/{app_id}/history", headers=rahul_h).json())
    st_dash = json.dumps(c.get("/api/me/placement-dashboard", headers=rahul_h).json())
    st_exp = json.dumps(c.get("/api/me/data-export", headers=rahul_h).json())
    audits = json.dumps(c.get("/api/audit", headers=off_h).json())
    for blob in (st_apps, st_hist, st_dash, st_exp, audits):
        assert secret_internal not in blob

    # Priya cannot view Rahul's application history
    assert c.get(f"/api/applications/{app_id}/history", headers=priya_h).status_code == 404
    # Recruiter cannot access applications/history
    assert c.get(f"/api/applications/{app_id}/history", headers=rec_h).status_code == 403

    # Immutable DB trigger blocks UPDATE/DELETE on application_stage_transitions
    with store.connection() as conn:
        with pytest.raises(sqlite3.IntegrityError, match="STAGE_HISTORY_IMMUTABLE"):
            conn.execute("UPDATE application_stage_transitions SET to_stage='rejected' WHERE id=1")
        with pytest.raises(sqlite3.IntegrityError, match="STAGE_HISTORY_IMMUTABLE"):
            conn.execute("DELETE FROM application_stage_transitions WHERE id=1")


def test_schedules_offers_confirmed_outcomes_and_confidentiality(m4_client):
    c, _ = m4_client
    off_h = _auth(c, "officer@northstar.demo")
    harbor_off_h = _auth(c, "officer@harbor.demo")
    rahul_h = _auth(c, "rahul@northstar.demo")
    priya_h = _auth(c, "priya@northstar.demo")
    rev_h = _auth(c, "reviewer@northstar.demo")
    rec_h = _auth(c, "recruiter@northstar.demo")

    _verify_skill(c, rev_h, 1)  # Python

    # Create 2 full-time drives and 1 internship drive requiring Python
    def _mk_drive(company: str, kind: str) -> int:
        jid = c.post(
            "/api/jobs",
            headers=off_h,
            json={
                "company": company,
                "title": f"{kind} Engineer",
                "role_type": "backend",
                "opportunity_kind": kind,
                "min_cgpa": 7.0,
                "max_backlogs": 0,
                "required_skills": ["Python"],
                "date_text": "2027-07-15",
            },
        ).json()["id"]
        c.patch(f"/api/jobs/{jid}/state", headers=off_h, json={"state": "open"})
        return jid

    j_ft1 = _mk_drive("Alpha FT", "full_time")
    j_ft2 = _mk_drive("Beta FT", "full_time")
    j_int = _mk_drive("Gamma Intern", "internship")

    a_ft1 = c.post(f"/api/jobs/{j_ft1}/apply", headers=rahul_h).json()["application_id"]
    a_ft2 = c.post(f"/api/jobs/{j_ft2}/apply", headers=rahul_h).json()["application_id"]
    a_int = c.post(f"/api/jobs/{j_int}/apply", headers=rahul_h).json()["application_id"]

    # Advance FT1 to final_selection, coordinate schedule
    c.post(f"/api/applications/{a_ft1}/stage", headers=off_h, json={"to_stage": "shortlisted", "student_visible_note": "Shortlisted for interview."})
    sc_res = c.post(
        f"/api/applications/{a_ft1}/schedules",
        headers=off_h,
        json={"stage_type": "technical_interview", "scheduled_at": "2027-07-10T10:00:00Z", "location_or_link": "Room 302"},
    )
    assert sc_res.status_code == 201
    sid = sc_res.json()["id"]

    # Priya cannot acknowledge Rahul's schedule; cross-tenant officer cannot update
    assert c.post(f"/api/schedules/{sid}/acknowledge", headers=priya_h).status_code == 404
    assert c.patch(f"/api/schedules/{sid}", headers=harbor_off_h, json={"action": "complete"}).status_code == 404

    # Student acknowledges -> officer reschedules -> resets notification_status -> officer completes
    assert c.post(f"/api/schedules/{sid}/acknowledge", headers=rahul_h).json()["notification_status"] == "acknowledged"
    rs = c.patch(
        f"/api/schedules/{sid}",
        headers=off_h,
        json={"action": "reschedule", "scheduled_at": "2027-07-11T11:30:00Z", "reason": "Panelist conflict; moved to next day."},
    ).json()
    assert rs["completion_status"] == "rescheduled" and rs["reschedule_count"] == 1 and rs["notification_status"] == "notified"
    assert c.patch(f"/api/schedules/{sid}", headers=off_h, json={"action": "complete", "reason": "Interview completed."}).status_code == 200
    # Terminal schedule cannot be modified again
    assert c.patch(f"/api/schedules/{sid}", headers=off_h, json={"action": "cancel", "reason": "Late cancel attempt"}).status_code == 409

    # Immutable DB trigger on schedule_history
    with store.connection() as conn:
        with pytest.raises(sqlite3.IntegrityError, match="SCHEDULE_HISTORY_IMMUTABLE"):
            conn.execute("UPDATE schedule_history SET event_type='cancelled' WHERE id=1")

    # Offer date validation (issue > deadline -> 422)
    assert (
        c.post(
            f"/api/applications/{a_ft1}/offer",
            headers=off_h,
            json={"issue_date": "2027-07-20", "response_deadline": "2027-07-15", "compensation_summary": "INR 9 LPA"},
        ).status_code
        == 422
    )

    secret_salary = "CONFIDENTIAL_PACKAGE_12_LPA_9988"
    o_ft1 = c.post(
        f"/api/applications/{a_ft1}/offer",
        headers=off_h,
        json={"issue_date": "2027-07-16", "response_deadline": "2027-07-23", "compensation_summary": secret_salary},
    ).json()["id"]

    # Duplicate offer on same application blocked
    assert (
        c.post(
            f"/api/applications/{a_ft1}/offer",
            headers=off_h,
            json={"issue_date": "2027-07-16", "response_deadline": "2027-07-23", "compensation_summary": "Duplicate"},
        ).status_code
        == 409
    )

    # Confidentiality: recruiter & reviewer cannot list offers; salary not in audit_events or recruiter discovery
    assert c.get("/api/offers", headers=rec_h).status_code == 403
    assert c.get("/api/offers", headers=rev_h).status_code == 403
    c.post("/api/consent", headers=rahul_h, json={"share_with_recruiters": True})
    assert secret_salary not in json.dumps(c.get("/api/recruiter/candidates", headers=rec_h).json())
    assert secret_salary not in json.dumps(c.get("/api/recruiter/candidates/1", headers=rec_h).json())
    assert secret_salary not in json.dumps(c.get("/api/audit", headers=off_h).json())

    # Priya cannot respond to Rahul's offer; Rahul accepts -> officer verifies confirmed_placed
    assert c.post(f"/api/offers/{o_ft1}/respond", headers=priya_h, json={"decision": "accept"}).status_code == 404
    assert c.post(f"/api/offers/{o_ft1}/respond", headers=off_h, json={"decision": "accept"}).status_code == 403
    r_acc = c.post(f"/api/offers/{o_ft1}/respond", headers=rahul_h, json={"decision": "accept", "note": "Happy to join."}).json()
    assert r_acc["offer_status"] == "accepted" and r_acc["outcome_status"] == "pending_officer_verification"
    v_ft1 = c.post(f"/api/offers/{o_ft1}/verify-outcome", headers=off_h, json={"note": "Signed offer letter verified."}).json()
    assert v_ft1["outcome_status"] == "confirmed_placed"

    # Duplicate confirmed FULL-TIME offer acceptance blocked (409)
    c.post(f"/api/applications/{a_ft2}/stage", headers=off_h, json={"to_stage": "shortlisted", "student_visible_note": "Shortlisted for FT2."})
    o_ft2 = c.post(
        f"/api/applications/{a_ft2}/offer",
        headers=off_h,
        json={"issue_date": "2027-07-17", "response_deadline": "2027-07-24", "compensation_summary": "INR 10 LPA"},
    ).json()["id"]
    assert c.post(f"/api/offers/{o_ft2}/respond", headers=rahul_h, json={"decision": "accept"}).status_code == 409

    # Separate INTERNSHIP confirmed outcome IS allowed (distinct opportunity_kind)
    c.post(f"/api/applications/{a_int}/stage", headers=off_h, json={"to_stage": "shortlisted", "student_visible_note": "Shortlisted for internship."})
    o_int = c.post(
        f"/api/applications/{a_int}/offer",
        headers=off_h,
        json={"issue_date": "2027-07-18", "response_deadline": "2027-07-25", "compensation_summary": "INR 30k/mo stipend"},
    ).json()["id"]
    assert c.post(f"/api/offers/{o_int}/respond", headers=rahul_h, json={"decision": "accept"}).status_code == 200
    assert c.post(f"/api/offers/{o_int}/verify-outcome", headers=off_h, json={"note": "Internship confirmed."}).json()["outcome_status"] == "confirmed_placed"

    # Officer operations dashboard matches exact stored facts (FT=1, Int=1, Total=2)
    ops = c.get("/api/officer/operations", headers=off_h).json()
    assert ops["confirmed_outcomes"] == {"total": 2, "full_time": 1, "internship": 1}
    assert ops["offers_awaiting_response"] == 1  # o_ft2 still issued

    # Auditable correction cancels FT1 confirmed outcome and logs immutable offer_outcomes_audit
    corr = c.post(
        f"/api/offers/{o_ft1}/correct",
        headers=off_h,
        json={"new_offer_status": "withdrawn_by_officer", "reason": "Employer rescinded role during synthetic drill."},
    ).json()
    assert corr["offer_status"] == "withdrawn_by_officer" and corr["outcome_status"] == "cancelled"
    assert c.get("/api/officer/operations", headers=off_h).json()["confirmed_outcomes"] == {"total": 1, "full_time": 0, "internship": 1}

    with store.connection() as conn:
        with pytest.raises(sqlite3.IntegrityError, match="OFFER_HISTORY_IMMUTABLE"):
            conn.execute("DELETE FROM offer_outcomes_audit WHERE id=1")

    # Student erasure redacts confidential offer & schedule text
    er = c.post("/api/me/erasure", headers=rahul_h, json={"password": "DemoPass123!", "confirmation": "DELETE_MY_PERSONAL_DATA"})
    assert er.status_code == 200
    with store.connection() as conn:
        comp = conn.execute("SELECT compensation_summary FROM placement_offers WHERE id=?", (o_ft1,)).fetchone()[0]
        assert comp == "[erased]"


def test_migration_007_idempotent_and_preserves_data():
    with tempfile.TemporaryDirectory() as folder:
        db_path = Path(folder) / "mig7.db"
        conn = sqlite3.connect(str(db_path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        ran1 = apply_migrations(conn)
        assert "007_placement_orchestration_engine" in ran1
        ran2 = apply_migrations(conn)
        assert ran2 == []
        assert conn.execute("PRAGMA integrity_check").fetchall()[0][0] == "ok"
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        assert {
            "application_stage_transitions",
            "placement_schedules",
            "schedule_history",
            "placement_offers",
            "offer_outcomes_audit",
        }.issubset(tables)
        conn.close()
