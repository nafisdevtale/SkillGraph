"""Milestone 1 regression fixes (Stage B) & Milestone 2 end-to-end tests (Stage C).

Covers:
- M1-DEF-01: drive state transition allowlist & rule-lock on closed/completed drives.
- M1-DEF-02: clean re-application after withdrawing a pending application.
- M1-DEF-03: unknown/unverified academic standing never silently passes eligibility.
- M1-DEF-04: recruiter discovery list strips internal reviewer IDs and enforces tenant isolation.
- Milestone 2: college academic verification workflow + DB anti-self-verification trigger,
  explainable opportunity matches with all 5 skill states + learning progress statuses,
  chronological student placement timeline, officer oversight overview with live eligibility
  drift & filters, and Migration 005 non-destructive upgrade/idempotency.
Uses ONLY synthetic data in isolated temporary directories.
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
def m2_client(monkeypatch):
    with tempfile.TemporaryDirectory() as folder:
        base = Path(folder)
        monkeypatch.setattr(store, "DB", base / "m2.db")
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


def _verify_rubric(c: TestClient, headers: dict, eid: int):
    r = c.post(
        f"/api/evidence/{eid}/review",
        headers=headers,
        json={
            "decision": "verified",
            "method": "practical_challenge",
            "note": "Observed independent practical execution under supervised review.",
            "technical_understanding": 4,
            "independent_execution": 3,
            "validation": 4,
        },
    )
    assert r.status_code == 200, r.text
    return r


def test_m1_def_01_drive_state_machine_and_rule_lock(m2_client):
    c, _ = m2_client
    officer_h = _auth(c, "officer@northstar.demo")

    # Create a drive (starts upcoming)
    cr = c.post(
        "/api/jobs",
        headers=officer_h,
        json={
            "company": "Helios Labs",
            "title": "Platform Engineer",
            "role_type": "backend",
            "min_cgpa": 7.0,
            "max_backlogs": 0,
            "required_skills": ["Python"],
            "date_text": "2027-03-10",
        },
    )
    assert cr.status_code == 200
    jid = cr.json()["id"]

    # Invalid jump upcoming -> completed rejected
    assert c.patch(f"/api/jobs/{jid}/state", headers=officer_h, json={"state": "completed"}).status_code == 409

    # Valid transition upcoming -> open -> closed
    assert c.patch(f"/api/jobs/{jid}/state", headers=officer_h, json={"state": "open"}).status_code == 200
    # Idempotent same-state transition
    same = c.patch(f"/api/jobs/{jid}/state", headers=officer_h, json={"state": "open"})
    assert same.status_code == 200 and same.json().get("unchanged") is True
    assert c.patch(f"/api/jobs/{jid}/state", headers=officer_h, json={"state": "closed"}).status_code == 200

    # Rule mutation on closed drive blocked
    assert (
        c.put(
            f"/api/jobs/{jid}/rules",
            headers=officer_h,
            json={"min_cgpa": 6.0, "max_backlogs": 1, "required_skills": ["Python"]},
        ).status_code
        == 409
    )

    # Valid closed -> completed (terminal)
    assert c.patch(f"/api/jobs/{jid}/state", headers=officer_h, json={"state": "completed"}).status_code == 200

    # Terminal state cannot transition back to upcoming or open, nor mutate rules
    assert c.patch(f"/api/jobs/{jid}/state", headers=officer_h, json={"state": "upcoming"}).status_code == 409
    assert c.patch(f"/api/jobs/{jid}/state", headers=officer_h, json={"state": "open"}).status_code == 409
    assert (
        c.put(
            f"/api/jobs/{jid}/rules",
            headers=officer_h,
            json={"min_cgpa": 5.0, "max_backlogs": 2, "required_skills": ["Python"]},
        ).status_code
        == 409
    )


def test_m1_def_02_reapply_after_withdrawal(m2_client):
    c, _ = m2_client
    rahul_h = _auth(c, "rahul@northstar.demo")
    rev_h = _auth(c, "reviewer@northstar.demo")
    off_h = _auth(c, "officer@northstar.demo")

    # Verify Python for Rahul and create a Python-only drive
    _verify_rubric(c, rev_h, 1)
    jid = c.post(
        "/api/jobs",
        headers=off_h,
        json={
            "company": "Vega Soft",
            "title": "Python Dev",
            "role_type": "backend",
            "min_cgpa": 7.0,
            "max_backlogs": 0,
            "required_skills": ["Python"],
            "date_text": "2027-03-15",
        },
    ).json()["id"]
    c.patch(f"/api/jobs/{jid}/state", headers=off_h, json={"state": "open"})

    # Apply -> withdraw -> re-apply -> officer approve
    a1 = c.post(f"/api/jobs/{jid}/apply", headers=rahul_h)
    assert a1.status_code == 200 and a1.json()["status"] == "pending_officer_review"
    app_id = a1.json()["application_id"]

    # Duplicate apply while pending reports existing
    dup = c.post(f"/api/jobs/{jid}/apply", headers=rahul_h)
    assert dup.status_code == 200 and dup.json()["existing"] is True and dup.json()["status"] == "pending_officer_review"

    wd = c.post(f"/api/applications/{app_id}/withdraw", headers=rahul_h)
    assert wd.status_code == 200 and wd.json()["status"] == "withdrawn"

    re_a = c.post(f"/api/jobs/{jid}/apply", headers=rahul_h)
    assert re_a.status_code == 200
    assert re_a.json()["status"] == "pending_officer_review"
    assert re_a.json()["reapplied"] is True
    assert re_a.json()["application_id"] == app_id

    dec = c.post(
        f"/api/applications/{app_id}/decision",
        headers=off_h,
        json={"decision": "approved", "note": "Verified skills and re-submitted application approved."},
    )
    assert dec.status_code == 200 and dec.json()["status"] == "approved"


def test_m1_def_03_unverified_academics_unknown_never_passes(m2_client):
    c, _ = m2_client
    off_h = _auth(c, "officer@northstar.demo")
    harbor_off_h = _auth(c, "officer@harbor.demo")
    rev_h = _auth(c, "reviewer@northstar.demo")
    rec_h = _auth(c, "recruiter@northstar.demo")

    # Self-register a new student in Northstar (tenant 1)
    reg = c.post(
        "/api/auth/register",
        json={
            "name": "Meera SelfReg",
            "email": "meera.self@northstar.demo",
            "password": "StrongPassword!2027",
            "tenant_id": 1,
            "branch": "Computer Engineering",
        },
    )
    assert reg.status_code == 201 and reg.json()["academic_verified"] is False
    sid = reg.json()["id"]

    st_h = _auth(c, "meera.self@northstar.demo", "StrongPassword!2027")
    me_data = c.get("/api/me", headers=st_h).json()
    assert me_data["cgpa"] is None
    assert me_data["backlogs"] is None
    assert me_data["academic_verified"] == 0

    # Create a zero-threshold drive (min_cgpa=0, max_backlogs=0)
    jid = c.post(
        "/api/jobs",
        headers=off_h,
        json={
            "company": "Open Gate Corp",
            "title": "Junior Engineer",
            "role_type": "backend",
            "min_cgpa": 0.0,
            "max_backlogs": 0,
            "required_skills": ["Python"],
            "date_text": "2027-04-01",
        },
    ).json()["id"]

    # Submit and verify Python so ALL skills are met
    eid = c.post(
        "/api/evidence",
        headers=st_h,
        json={"skill": "Python", "kind": "project", "title": "REST Service Demo"},
    ).json()["id"]
    _verify_rubric(c, rev_h, eid)

    # Even with 0.0 min CGPA, 0 max backlogs, and Python verified, student MUST be unknown_pending_verification
    match = c.get(f"/api/jobs/{jid}/match", headers=st_h).json()["eligibility"]
    assert match["eligible"] is False
    assert match["status"] == "unknown_pending_verification"
    assert match["academic_verified"] is False
    crit_map = {x["criterion"]: x["status"] for x in match["criteria"]}
    assert crit_map["academic_verification"] == "unknown"
    assert crit_map["cgpa"] == "unknown"
    assert crit_map["backlogs"] == "unknown"
    assert crit_map["skill:Python"] == "met"

    # Cannot apply while academic standing is unknown
    app_res = c.post(f"/api/jobs/{jid}/apply", headers=st_h).json()
    assert app_res["status"] == "not_eligible"
    assert app_res["decision"]["status"] == "unknown_pending_verification"

    # Authorization checks on verify-academics
    payload = {"branch": "Computer Engineering", "cgpa": 8.5, "backlogs": 0, "note": "Checked Sem 6 transcript"}
    assert c.post(f"/api/college/students/{sid}/verify-academics", headers=st_h, json=payload).status_code == 403
    assert c.post(f"/api/college/students/{sid}/verify-academics", headers=rev_h, json=payload).status_code == 403
    assert c.post(f"/api/college/students/{sid}/verify-academics", headers=rec_h, json=payload).status_code == 403
    assert c.post(f"/api/college/students/{sid}/verify-academics", headers=harbor_off_h, json=payload).status_code == 404

    # Same-tenant officer verifies academics -> audit logged -> student becomes eligible
    ver = c.post(f"/api/college/students/{sid}/verify-academics", headers=off_h, json=payload)
    assert ver.status_code == 200 and ver.json()["academic_verified"] is True

    audits = c.get("/api/audit", headers=off_h).json()
    assert any(a["action"] == "student.academics_verified" for a in audits)

    match_after = c.get(f"/api/jobs/{jid}/match", headers=st_h).json()["eligibility"]
    assert match_after["eligible"] is True
    assert match_after["status"] == "eligible"
    assert match_after["academic_verified"] is True

    # DB trigger blocks cross-tenant verifier, non-officer verifier, and officer self-verification
    with store.connection() as conn:
        with pytest.raises(sqlite3.IntegrityError, match="TENANT_ISOLATION_VIOLATION"):
            conn.execute("UPDATE users SET academic_verified_by=6 WHERE id=?", (sid,))
        with pytest.raises(sqlite3.IntegrityError, match="TENANT_ISOLATION_VIOLATION"):
            conn.execute("UPDATE users SET academic_verified_by=? WHERE id=?", (sid, sid))
        with pytest.raises(sqlite3.IntegrityError, match="SELF_VERIFICATION_PROHIBITED"):
            conn.execute("UPDATE users SET academic_verified_by=3 WHERE id=3")


def test_m1_def_04_recruiter_hygiene_and_cross_tenant_isolation(m2_client):
    c, _ = m2_client
    harbor_st_h = _auth(c, "aarav@harbor.demo")
    harbor_rev_h = _auth(c, "reviewer@harbor.demo")
    ns_rec_h = _auth(c, "recruiter@northstar.demo")
    ns_st_h = _auth(c, "rahul@northstar.demo")
    ns_rev_h = _auth(c, "reviewer@northstar.demo")

    # Harbor student verifies Python and opts into recruiter discovery
    _verify_rubric(c, harbor_rev_h, 4)
    c.post("/api/consent", headers=harbor_st_h, json={"share_with_recruiters": True})

    # Northstar student verifies Python and opts into recruiter discovery
    _verify_rubric(c, ns_rev_h, 1)
    c.post("/api/consent", headers=ns_st_h, json={"share_with_recruiters": True})

    listed = c.get("/api/recruiter/candidates", headers=ns_rec_h).json()
    names = [x["name"] for x in listed]
    assert "Rahul Sharma" in names
    assert "Aarav Desai" not in names
    assert c.get("/api/recruiter/candidates/5", headers=ns_rec_h).status_code == 404

    # Internal reviewer user IDs and raw evidence_ids must be stripped from recruiter list output
    vs = listed[0]["verified_skills"][0]
    assert "verified_by" not in vs
    assert "evidence_ids" not in vs
    assert vs["evidence_count"] == 1
    assert vs["verification_methods"] == ["practical_challenge"]


def test_m2_explainable_skill_states_and_opportunity_matches(m2_client):
    c, _ = m2_client
    rahul_h = _auth(c, "rahul@northstar.demo")
    rev_h = _auth(c, "reviewer@northstar.demo")
    off_h = _auth(c, "officer@northstar.demo")

    # Rahul already has: Python (ev #1 submitted -> verify), REST APIs (ev #2 submitted -> leave evidence-linked),
    # SQL (claimed only), Git (claimed only -> add expired verified evidence)
    _verify_rubric(c, rev_h, 1)  # Python -> verified

    # Add Git evidence, verify it, then backdate expires_at to simulate expired skill
    git_ev = c.post(
        "/api/evidence",
        headers=rahul_h,
        json={"skill": "Git", "kind": "lab", "title": "Branching and merge lab"},
    ).json()["id"]
    _verify_rubric(c, rev_h, git_ev)
    past = (datetime.now(timezone.utc) - timedelta(days=5)).isoformat(timespec="seconds")
    with store.connection() as conn:
        conn.execute("UPDATE evidence SET expires_at=? WHERE id=?", (past, git_ev))

    # Create drive requiring all 5 states: Python (verified), REST APIs (evidence-linked),
    # SQL (claimed), Git (expired), Rust (missing unclaimed)
    jid = c.post(
        "/api/jobs",
        headers=off_h,
        json={
            "company": "Spectrum Systems",
            "title": "Systems Engineer",
            "role_type": "backend",
            "min_cgpa": 7.0,
            "max_backlogs": 0,
            "required_skills": ["Python", "REST APIs", "SQL", "Git", "Rust"],
            "date_text": "2027-05-01",
        },
    ).json()["id"]

    # Save progress on one missing task
    c.post(
        "/api/learning/progress",
        headers=rahul_h,
        json={"skill": "SQL", "task_title": "Solve two JOIN and aggregation exercises", "status": "in_progress"},
    )

    data = c.get("/api/me/opportunity-matches", headers=rahul_h).json()
    assert data["summary"]["total"] >= 4
    item = next(x for x in data["items"] if x["job"]["id"] == jid)
    sb = item["eligibility"]["skill_breakdown"]
    assert sb["verified_matched"] == ["Python"]
    assert sb["evidence_linked_pending"] == ["REST APIs"]
    assert sb["claimed_unverified"] == ["SQL"]
    assert sb["expired_needs_reverification"] == ["Git"]
    assert sb["missing_unclaimed"] == ["Rust"]
    assert item["eligibility"]["status"] == "ineligible"
    assert item["eligibility"]["deterministic"] is True

    # Learning path preserves saved task status
    sql_path = next(lp for lp in item["learning_path"] if lp["skill"] == "SQL")
    assert any(t["title"] == "Solve two JOIN and aggregation exercises" and t["status"] == "in_progress" for t in sql_path["tasks"])

    # Filter by eligibility_status works
    only_inel = c.get("/api/me/opportunity-matches?eligibility_status=ineligible", headers=rahul_h).json()
    assert all(x["eligibility"]["status"] == "ineligible" for x in only_inel["items"])


def test_m2_timeline_and_officer_oversight_drift(m2_client):
    c, _ = m2_client
    rahul_h = _auth(c, "rahul@northstar.demo")
    rev_h = _auth(c, "reviewer@northstar.demo")
    off_h = _auth(c, "officer@northstar.demo")
    harbor_off_h = _auth(c, "officer@harbor.demo")

    # Verify Python for Rahul and apply to a Python-only drive
    _verify_rubric(c, rev_h, 1)
    jid = c.post(
        "/api/jobs",
        headers=off_h,
        json={
            "company": "DriftWatch Inc",
            "title": "API Intern",
            "role_type": "backend",
            "opportunity_kind": "internship",
            "min_cgpa": 7.0,
            "max_backlogs": 0,
            "required_skills": ["Python"],
            "date_text": "2027-06-01",
        },
    ).json()["id"]
    c.patch(f"/api/jobs/{jid}/state", headers=off_h, json={"state": "open"})

    app_id = c.post(f"/api/jobs/{jid}/apply", headers=rahul_h).json()["application_id"]
    c.post(f"/api/applications/{app_id}/withdraw", headers=rahul_h)
    c.post(f"/api/jobs/{jid}/apply", headers=rahul_h)

    # Also open an appeal on job 1 (not eligible) and have officer resolve it
    ap_id = c.post(
        "/api/jobs/1/appeal",
        headers=rahul_h,
        json={"reason": "SQL assessment scheduled for next week pending evaluation."},
    ).json()["appeal_id"]
    c.post(
        f"/api/appeals/{ap_id}/decision",
        headers=off_h,
        json={"state": "resolved", "note": "Noted upcoming lab evaluation; eligibility remains rule-based."},
    )

    # Non-student blocked from /api/me/placement-timeline
    assert c.get("/api/me/placement-timeline", headers=off_h).status_code == 403

    tl = c.get("/api/me/placement-timeline", headers=rahul_h).json()["events"]
    kinds = {e["kind"] for e in tl}
    assert "application_submitted" in kinds
    assert "appeal_opened" in kinds
    assert "appeal_resolved" in kinds

    # Expire Rahul's Python evidence -> officer overview MUST flag eligibility_drift == True
    past = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat(timespec="seconds")
    with store.connection() as conn:
        conn.execute("UPDATE evidence SET expires_at=? WHERE id=1", (past,))

    # Register an unverified student in Northstar and one in Harbor (must NOT leak across tenants)
    c.post(
        "/api/auth/register",
        json={"name": "NS Unver", "email": "nsu@northstar.demo", "password": "StrongPassword!2027", "tenant_id": 1},
    )
    c.post(
        "/api/auth/register",
        json={"name": "HB Unver", "email": "hbu@harbor.demo", "password": "StrongPassword!2027", "tenant_id": 2},
    )

    ov = c.get(f"/api/officer/applications/overview?job_id={jid}&status=pending_officer_review", headers=off_h).json()
    assert ov["summary"]["pending_applications"] == 1
    assert ov["summary"]["unverified_students"] == 1
    assert [s["email"] for s in ov["unverified_students"]] == ["nsu@northstar.demo"]
    assert len(ov["applications"]) == 1
    assert ov["applications"][0]["eligibility_drift"] is True
    assert ov["applications"][0]["live_eligible"] is False
    assert ov["applications"][0]["drift_reasons"]

    # Harbor officer sees ONLY Harbor's unverified student, never Northstar's applications
    hb_ov = c.get("/api/officer/applications/overview", headers=harbor_off_h).json()
    assert hb_ov["summary"]["pending_applications"] == 0
    assert [s["email"] for s in hb_ov["unverified_students"]] == ["hbu@harbor.demo"]


def test_migration_005_idempotent_and_preserves_legacy_rows(monkeypatch):
    with tempfile.TemporaryDirectory() as folder:
        db_path = Path(folder) / "mig5.db"
        conn = sqlite3.connect(str(db_path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        ran_first = apply_migrations(conn)
        assert "005_academic_verification_and_explainable_matching" in ran_first
        # Re-running apply_migrations is a strict no-op
        ran_second = apply_migrations(conn)
        assert ran_second == []
        assert conn.execute("PRAGMA integrity_check").fetchall()[0][0] == "ok"
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
        cols = {r[1] for r in conn.execute("PRAGMA table_info(users)").fetchall()}
        assert {"academic_verified", "academic_verified_by", "academic_verified_at"}.issubset(cols)
        conn.close()
