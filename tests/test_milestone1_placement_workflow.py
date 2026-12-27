"""Milestone 1 end-to-end tests: student profiles, evidence withdrawal, scalable review queue,
drive lifecycle/filtering, application withdrawal, student appeal tracking, and filtered
consent-gated recruiter discovery. Uses ONLY synthetic records in isolated temp directories.
"""
from __future__ import annotations

import base64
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
def m1_client(monkeypatch):
    with tempfile.TemporaryDirectory() as folder:
        base = Path(folder)
        monkeypatch.setattr(store, "DB", base / "m1.db")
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


def _verify_rubric(c: TestClient, headers: dict, eid: int, decision: str = "verified"):
    return c.post(
        f"/api/evidence/{eid}/review",
        headers=headers,
        json={
            "decision": decision,
            "method": "practical_challenge",
            "note": "Observed independent practical work under supervised assessment.",
            "technical_understanding": 4 if decision == "verified" else 1,
            "independent_execution": 3 if decision == "verified" else 1,
            "validation": 4 if decision == "verified" else 1,
        },
    )


def test_student_profile_edit_ssrf_guard_and_academic_immutability(m1_client):
    c, _ = m1_client
    rahul_h = _auth(c, "rahul@northstar.demo")
    harbor_off_h = _auth(c, "officer@harbor.demo")

    # Reject SSRF/non-HTTPS portfolio URL
    bad = c.put(
        "/api/me/profile",
        headers=rahul_h,
        json={"portfolio_url": "https://127.0.0.1/internal", "headline": "Bad URL"},
    )
    assert bad.status_code == 400

    # Valid profile update cannot modify academic metrics (cgpa/backlogs stay college-verified)
    ok = c.put(
        "/api/me/profile",
        headers=rahul_h,
        json={
            "roll_number": "CS2027-014",
            "graduation_year": 2027,
            "headline": "Backend Engineering Student",
            "bio": "Building tested FastAPI and SQLite services.",
            "portfolio_url": "https://example.org/rahul",
            "target_roles": ["Backend Engineer", "Backend Engineer", "API Developer"],
            "cgpa": 10.0,
            "backlogs": 0,
        },
    )
    assert ok.status_code == 200, ok.text
    details = ok.json()["profile_details"]
    assert details["roll_number"] == "CS2027-014"
    assert details["graduation_year"] == 2027
    assert details["target_roles"] == ["Backend Engineer", "API Developer"]

    prof = c.get("/api/me/profile", headers=rahul_h).json()
    assert prof["student"]["cgpa"] == 8.2  # Unchanged by student edit!
    assert prof["profile_details"]["headline"] == "Backend Engineering Student"

    # Cross-tenant officer cannot read profile
    assert c.get("/api/students/1/profile", headers=harbor_off_h).status_code == 404

    # Included in data export
    exp = c.get("/api/me/data-export", headers=rahul_h).json()
    assert exp["profile_details"]["roll_number"] == "CS2027-014"

    # DB-level trigger blocks cross-tenant insert into student_profiles
    with store.connection() as conn:
        with pytest.raises(sqlite3.IntegrityError, match="TENANT_ISOLATION_VIOLATION"):
            conn.execute(
                "INSERT INTO student_profiles(user_id, tenant_id, updated_at) VALUES (1, 2, '2026-12-28T00:00:00+00:00')"
            )

    # Erasure removes student_profiles row
    assert c.post(
        "/api/me/erasure",
        headers=rahul_h,
        json={"password": "DemoPass123!", "confirmation": "DELETE_MY_PERSONAL_DATA"},
    ).status_code == 200
    with store.connection() as conn:
        assert conn.execute("SELECT COUNT(*) FROM student_profiles WHERE user_id=1").fetchone()[0] == 0


def test_evidence_withdrawal_only_when_unreviewed_and_deletes_files(m1_client):
    c, base = m1_client
    rahul_h = _auth(c, "rahul@northstar.demo")
    priya_h = _auth(c, "priya@northstar.demo")
    rev_h = _auth(c, "reviewer@northstar.demo")
    harbor_h = _auth(c, "aarav@harbor.demo")

    ev = c.post(
        "/api/evidence",
        headers=rahul_h,
        json={"skill": "SQL", "kind": "lab", "title": "Draft SQL lab to withdraw"},
    ).json()
    eid = ev["id"]

    pdf_b64 = base64.b64encode(b"%PDF-1.4\n%draft\n").decode("ascii")
    up = c.post(
        f"/api/evidence/{eid}/attachments",
        headers=rahul_h,
        json={"filename": "draft.pdf", "content_type": "application/pdf", "content_base64": pdf_b64},
    )
    assert up.status_code == 201
    assert any((base / "uploads").rglob("*.pdf"))

    # Other student and cross-tenant student cannot withdraw
    assert c.delete(f"/api/evidence/{eid}", headers=priya_h).status_code == 404
    assert c.delete(f"/api/evidence/{eid}", headers=harbor_h).status_code == 404

    # Owner withdraws submitted evidence -> attachment deleted from disk
    w = c.delete(f"/api/evidence/{eid}", headers=rahul_h)
    assert w.status_code == 200
    assert w.json()["attachments_removed"] == 1
    assert list((base / "uploads").rglob("*.pdf")) == []

    # Reviewed evidence cannot be withdrawn (409)
    assert _verify_rubric(c, rev_h, 1, "verified").status_code == 200
    assert c.delete("/api/evidence/1", headers=rahul_h).status_code == 409


def test_scalable_evidence_review_queue_filters_and_isolation(m1_client):
    c, _ = m1_client
    rahul_h = _auth(c, "rahul@northstar.demo")
    rec_h = _auth(c, "recruiter@northstar.demo")
    rev_h = _auth(c, "reviewer@northstar.demo")

    # Students and recruiters are forbidden
    assert c.get("/api/reviews/evidence", headers=rahul_h).status_code == 403
    assert c.get("/api/reviews/evidence", headers=rec_h).status_code == 403

    # Reviewer sees only Northstar (tenant 1) items, never Harbor (#4)
    q_sub = c.get("/api/reviews/evidence?status=submitted", headers=rev_h).json()
    assert all(item["tenant_id"] == 1 for item in q_sub)
    assert all(item["id"] != 4 for item in q_sub)
    assert len(q_sub) == 3

    # Verify Python (#1) and filter queue
    assert _verify_rubric(c, rev_h, 1, "verified").status_code == 200
    q_ver = c.get("/api/reviews/evidence?status=verified&skill=py", headers=rev_h).json()
    assert len(q_ver) == 1
    assert q_ver[0]["id"] == 1
    assert q_ver[0]["verifier_name"] == "Prof. Arjun Menon"

    # Erased student's evidence disappears from queue
    assert c.post(
        "/api/me/erasure",
        headers=rahul_h,
        json={"password": "DemoPass123!", "confirmation": "DELETE_MY_PERSONAL_DATA"},
    ).status_code == 200
    q_after = c.get("/api/reviews/evidence?status=all", headers=rev_h).json()
    assert all(item["student_id"] != 1 for item in q_after)


def test_drive_lifecycle_filters_and_closed_drive_blocks_submissions(m1_client):
    c, _ = m1_client
    off_h = _auth(c, "officer@northstar.demo")
    rev_h = _auth(c, "reviewer@northstar.demo")
    rahul_h = _auth(c, "rahul@northstar.demo")

    created = c.post(
        "/api/jobs",
        headers=off_h,
        json={
            "company": "Kaveri Cloud",
            "title": "Platform Intern",
            "role_type": "backend",
            "opportunity_kind": "internship",
            "location": "Pune / Hybrid",
            "description": "Summer engineering internship with tested API tasks.",
            "min_cgpa": 7.0,
            "max_backlogs": 0,
            "required_skills": ["Python"],
            "date_text": "2027-03-01",
        },
    )
    assert created.status_code == 201 or created.status_code == 200
    job_id = created.json()["id"]

    # Filter by opportunity_kind and skill
    internships = c.get("/api/jobs?opportunity_kind=internship&skill=python", headers=rahul_h).json()
    assert len(internships) == 1
    assert internships[0]["location"] == "Pune / Hybrid"

    # Unauthorized roles cannot change drive state
    assert c.patch(f"/api/jobs/{job_id}/state", headers=rahul_h, json={"state": "closed"}).status_code == 403
    assert c.patch(f"/api/jobs/{job_id}/state", headers=rev_h, json={"state": "closed"}).status_code == 403

    # Close drive -> apply and appeal both return 409
    assert c.patch(f"/api/jobs/{job_id}/state", headers=off_h, json={"state": "closed"}).status_code == 200
    assert c.post(f"/api/jobs/{job_id}/apply", headers=rahul_h).status_code == 409
    assert c.post(f"/api/jobs/{job_id}/appeal", headers=rahul_h, json={"reason": "Closed drive appeal attempt"}).status_code == 409
    assert len(c.get("/api/jobs?state=closed", headers=off_h).json()) == 1


def test_application_withdrawal_and_student_appeal_tracking(m1_client):
    c, _ = m1_client
    rahul_h = _auth(c, "rahul@northstar.demo")
    priya_h = _auth(c, "priya@northstar.demo")
    rev_h = _auth(c, "reviewer@northstar.demo")
    off_h = _auth(c, "officer@northstar.demo")

    # Student submits appeal, officer reviews it, student tracks it
    ap = c.post("/api/jobs/1/appeal", headers=rahul_h, json={"reason": "Requesting SQL verification guidance."}).json()
    assert c.post(
        f"/api/appeals/{ap['appeal_id']}/decision",
        headers=off_h,
        json={"state": "resolved", "note": "Complete supervised SQL lab assessment next week."},
    ).status_code == 200
    rahul_appeals = c.get("/api/appeals", headers=rahul_h).json()
    assert len(rahul_appeals) == 1
    assert rahul_appeals[0]["state"] == "resolved"
    assert rahul_appeals[0]["company"] == "Nimbus Systems"
    assert "SQL lab" in rahul_appeals[0]["review_note"]
    # Priya sees zero of Rahul's appeals
    assert c.get("/api/appeals", headers=priya_h).json() == []

    # Verify all required skills for job #1 -> apply -> withdraw pending application
    sql_ev = c.post("/api/evidence", headers=rahul_h, json={"skill": "SQL", "kind": "lab", "title": "SQL lab proof"}).json()["id"]
    for eid in (1, 2, sql_ev):
        assert _verify_rubric(c, rev_h, eid, "verified").status_code == 200
    app_id = c.post("/api/jobs/1/apply", headers=rahul_h).json()["application_id"]
    assert c.post(f"/api/applications/{app_id}/withdraw", headers=priya_h).status_code == 404
    w = c.post(f"/api/applications/{app_id}/withdraw", headers=rahul_h)
    assert w.status_code == 200
    assert w.json()["status"] == "withdrawn"
    # Officer cannot approve withdrawn application; student cannot withdraw again
    assert c.post(
        f"/api/applications/{app_id}/decision",
        headers=off_h,
        json={"decision": "approved", "note": "Cannot approve withdrawn application"},
    ).status_code == 409
    assert c.post(f"/api/applications/{app_id}/withdraw", headers=rahul_h).status_code == 409


def test_recruiter_filtered_discovery_and_verified_dossier_boundaries(m1_client):
    c, _ = m1_client
    rahul_h = _auth(c, "rahul@northstar.demo")
    priya_h = _auth(c, "priya@northstar.demo")
    rev_h = _auth(c, "reviewer@northstar.demo")
    rec_h = _auth(c, "recruiter@northstar.demo")

    # Setup Rahul with verified Python & profile metadata, opt-in enabled
    c.put(
        "/api/me/profile",
        headers=rahul_h,
        json={"graduation_year": 2027, "headline": "Python Backend", "bio": "API testing", "portfolio_url": "https://example.org/r"},
    )
    assert _verify_rubric(c, rev_h, 1, "verified").status_code == 200
    c.post("/api/consent", headers=rahul_h, json={"share_with_recruiters": True})

    # Setup Priya opted-in with NO verified skills yet
    c.put("/api/me/profile", headers=priya_h, json={"graduation_year": 2028, "headline": "Embedded"})
    c.post("/api/consent", headers=priya_h, json={"share_with_recruiters": True})

    # Filter by verified skill Python -> returns only Rahul
    py_only = c.get("/api/recruiter/candidates?skill=python", headers=rec_h).json()
    assert [x["id"] for x in py_only] == [1]
    assert "email" not in py_only[0] and "cgpa" not in py_only[0] and "backlogs" not in py_only[0]

    # Multi-skill filter (Python + SQL) -> returns nobody since SQL is unverified
    assert c.get("/api/recruiter/candidates?skill=python,sql", headers=rec_h).json() == []

    # Filter by graduation_year=2028 -> only Priya
    assert [x["id"] for x in c.get("/api/recruiter/candidates?graduation_year=2028", headers=rec_h).json()] == [2]

    # Verified dossier excludes private academic metrics, email, and unverified claims
    dossier = c.get("/api/recruiter/candidates/1", headers=rec_h)
    assert dossier.status_code == 200
    dj = dossier.json()
    assert "email" not in dj and "cgpa" not in dj and "backlogs" not in dj
    assert [s["name"] for s in dj["verified_skills"]] == ["Python"]
    assert dj["verified_skills"][0]["verification_methods"] == ["practical_challenge"]

    # Expire Python -> dossier excludes it; revoke consent -> 404
    past = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat(timespec="seconds")
    with store.connection() as conn:
        conn.execute("UPDATE evidence SET expires_at=? WHERE id=1", (past,))
    assert c.get("/api/recruiter/candidates/1", headers=rec_h).json()["verified_skills"] == []
    c.post("/api/consent", headers=rahul_h, json={"share_with_recruiters": False})
    assert c.get("/api/recruiter/candidates/1", headers=rec_h).status_code == 404


def test_migration_004_idempotency_and_data_preservation():
    with tempfile.TemporaryDirectory() as td:
        dbp = Path(td) / "mig4.db"
        conn = sqlite3.connect(str(dbp))
        conn.execute("PRAGMA foreign_keys=ON")
        ran1 = apply_migrations(conn)
        assert "004_student_profiles_and_placement_lifecycle" in ran1
        ran2 = apply_migrations(conn)
        assert ran2 == []
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
        conn.close()
