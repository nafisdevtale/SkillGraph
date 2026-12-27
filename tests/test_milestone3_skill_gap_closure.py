"""Milestone 3 end-to-end tests: Verified Skill-Gap Closure Engine.

Covers:
- Cross-tenant learning-action access & student ownership restrictions.
- Structured learning action creation, update, local references, and non-self-verification.
- Evidence submission validation, SSRF/consent guards, linking existing same-skill evidence,
  withdrawal restrictions (reverts action status when last linked evidence is withdrawn).
- Reviewer authorization, self-verification prevention, invalid rubric scores & validity bounds,
  rejection reason & resubmission via supersedes_evidence_id (+ DB trigger enforcement).
- Full 8-step verified skill-gap closure flow -> deterministic eligibility recalculation ->
  pending application NEVER auto-approved (officer approval required).
- Competency expiry & recalculation decision history.
- Immutable eligibility_decisions & audit integrity (no raw free-text notes in audit payload).
- Recruiter visibility isolation (no learning actions, unverified claims, or reviewer notes).
- Migration 006 non-destructive upgrade & idempotency.
Uses ONLY synthetic records in isolated temp directories.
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
def m3_client(monkeypatch):
    with tempfile.TemporaryDirectory() as folder:
        base = Path(folder)
        monkeypatch.setattr(store, "DB", base / "m3.db")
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


def _verify(
    c: TestClient,
    headers: dict,
    eid: int,
    decision: str = "verified",
    rubric_code: str = "code_modification_v1",
    validity_days: int = 180,
    scores: tuple[int, int, int] = (4, 3, 4),
    note: str = "Private assessor observation: independent live debug completed.",
    reverification_note: str = "Private re-verify note: reassess after capstone project.",
):
    return c.post(
        f"/api/evidence/{eid}/review",
        headers=headers,
        json={
            "decision": decision,
            "method": "practical_challenge",
            "rubric_code": rubric_code,
            "validity_days": validity_days,
            "note": note,
            "reverification_note": reverification_note,
            "technical_understanding": scores[0],
            "independent_execution": scores[1],
            "validation": scores[2],
        },
    )


def test_learning_action_ownership_and_cross_tenant_isolation(m3_client):
    c, _ = m3_client
    rahul_h = _auth(c, "rahul@northstar.demo")
    priya_h = _auth(c, "priya@northstar.demo")
    harbor_st_h = _auth(c, "aarav@harbor.demo")
    rev_h = _auth(c, "reviewer@northstar.demo")
    rec_h = _auth(c, "recruiter@northstar.demo")

    # Non-students blocked
    assert c.get("/api/learning/actions", headers=rev_h).status_code == 403
    assert c.get("/api/learning/actions", headers=rec_h).status_code == 403
    assert c.get("/api/me/skill-gaps", headers=rec_h).status_code == 403
    assert c.get("/api/me/decision-history", headers=rec_h).status_code == 403

    # Cross-tenant job_id rejected (job 4 belongs to Harbor tenant 2)
    bad_job = c.post(
        "/api/learning/actions",
        headers=rahul_h,
        json={
            "skill": "SQL",
            "objective": "Practice JOIN queries for backend drive",
            "job_id": 4,
        },
    )
    assert bad_job.status_code == 404

    # Rahul creates valid SQL learning action -> auto-populates local resources
    created = c.post(
        "/api/learning/actions",
        headers=rahul_h,
        json={
            "skill": "SQL",
            "objective": "Complete JOIN and GROUP BY exercises",
            "job_id": 1,
            "target_date": "2027-02-01",
        },
    )
    assert created.status_code == 201
    act = created.json()
    aid = act["id"]
    assert act["suggested_activity"]
    assert act["reference_resources"]

    # Completing an action does NOT verify SQL
    upd = c.patch(
        f"/api/learning/actions/{aid}",
        headers=rahul_h,
        json={"status": "completed", "completion_notes": "Finished local SQL workbook"},
    )
    assert upd.status_code == 200 and upd.json()["status"] == "completed"
    prof = c.get("/api/me/profile", headers=rahul_h).json()
    sql_skill = next(s for s in prof["skills"] if s["name"] == "SQL")
    assert sql_skill["state"] == "claimed"

    # Other student (same tenant) and Harbor student (other tenant) cannot read/modify/submit/link
    assert c.patch(f"/api/learning/actions/{aid}", headers=priya_h, json={"status": "in_progress"}).status_code == 404
    assert c.patch(f"/api/learning/actions/{aid}", headers=harbor_st_h, json={"status": "in_progress"}).status_code == 404
    assert c.post(f"/api/learning/actions/{aid}/link-evidence", headers=priya_h, json={"evidence_id": 1}).status_code == 404
    assert c.post(
        f"/api/learning/actions/{aid}/submit-evidence",
        headers=harbor_st_h,
        json={"kind": "lab", "title": "Cross tenant attempt"},
    ).status_code == 404
    assert c.get("/api/learning/actions", headers=priya_h).json()["actions"] == []


def test_evidence_validation_linking_and_withdrawal_reverts_action(m3_client):
    c, _ = m3_client
    rahul_h = _auth(c, "rahul@northstar.demo")
    priya_h = _auth(c, "priya@northstar.demo")

    aid = c.post(
        "/api/learning/actions",
        headers=rahul_h,
        json={"skill": "SQL", "objective": "Build normalized schema and tested queries"},
    ).json()["id"]

    # SSRF URL rejected on submit-evidence
    assert (
        c.post(
            f"/api/learning/actions/{aid}/submit-evidence",
            headers=rahul_h,
            json={"kind": "project", "title": "Bad URL evidence", "source_url": "https://127.0.0.1/secret"},
        ).status_code
        == 400
    )

    # GitHub consent required
    assert (
        c.post(
            f"/api/learning/actions/{aid}/submit-evidence",
            headers=rahul_h,
            json={"kind": "github", "title": "GitHub SQL Repo", "source_url": "https://github.com/example/sql"},
        ).status_code
        == 400
    )

    # Mismatched skill evidence link rejected (ev #1 is Python, action is SQL)
    assert c.post(f"/api/learning/actions/{aid}/link-evidence", headers=rahul_h, json={"evidence_id": 1}).status_code == 400

    # Cross-student evidence link rejected (ev #3 belongs to Priya)
    assert c.post(f"/api/learning/actions/{aid}/link-evidence", headers=rahul_h, json={"evidence_id": 3}).status_code == 404

    # Submit valid SQL evidence via action -> status becomes evidence_submitted
    sub = c.post(
        f"/api/learning/actions/{aid}/submit-evidence",
        headers=rahul_h,
        json={"kind": "lab", "title": "SQLite Joins and Aggregations Lab", "details": "Ran 10 query tests"},
    )
    assert sub.status_code == 201
    eid = sub.json()["evidence_id"]
    assert sub.json()["action_status"] == "evidence_submitted"

    # Priya cannot withdraw Rahul's evidence
    assert c.delete(f"/api/evidence/{eid}", headers=priya_h).status_code == 404

    # Rahul withdraws unreviewed evidence -> link removed, action reverts to in_progress
    wd = c.delete(f"/api/evidence/{eid}", headers=rahul_h)
    assert wd.status_code == 200 and wd.json()["deleted"] is True
    actions = c.get("/api/learning/actions", headers=rahul_h).json()["actions"]
    assert actions[0]["status"] == "in_progress"
    assert actions[0]["linked_evidence"] == []


def test_reviewer_rubric_validation_rejection_and_resubmission(m3_client):
    c, _ = m3_client
    rahul_h = _auth(c, "rahul@northstar.demo")
    priya_h = _auth(c, "priya@northstar.demo")
    rev_h = _auth(c, "reviewer@northstar.demo")
    harbor_rev_h = _auth(c, "reviewer@harbor.demo")
    rec_h = _auth(c, "recruiter@northstar.demo")

    rubrics = c.get("/api/reviews/rubrics", headers=rev_h).json()["rubrics"]
    assert len(rubrics) == 4

    # Authorization checks
    assert _verify(c, rahul_h, 1).status_code == 403
    assert _verify(c, rec_h, 1).status_code == 403
    assert _verify(c, harbor_rev_h, 1).status_code == 404

    # Invalid rubric score (< 3) rejected for verified decision
    assert _verify(c, rev_h, 1, decision="verified", scores=(2, 4, 4)).status_code == 422

    # Invalid validity_days bounds rejected
    assert _verify(c, rev_h, 1, decision="verified", validity_days=10).status_code == 422
    assert _verify(c, rev_h, 1, decision="verified", validity_days=900).status_code == 422

    # Reject ev #1 (Python) with clear reason
    rej = _verify(
        c,
        rev_h,
        1,
        decision="rejected",
        scores=(2, 2, 2),
        note="Insufficient independent debugging demonstrated during live review.",
    )
    assert rej.status_code == 200 and rej.json()["status"] == "rejected"

    # Cannot withdraw reviewed/rejected evidence
    assert c.delete("/api/evidence/1", headers=rahul_h).status_code == 409

    # Cross-student supersedes_evidence_id blocked
    assert (
        c.post(
            "/api/evidence",
            headers=priya_h,
            json={"skill": "Python", "kind": "project", "title": "Spoofed resubmission", "supersedes_evidence_id": 1},
        ).status_code
        == 404
    )

    # Wrong skill supersedes blocked
    assert (
        c.post(
            "/api/evidence",
            headers=rahul_h,
            json={"skill": "SQL", "kind": "project", "title": "Wrong skill resubmit", "supersedes_evidence_id": 1},
        ).status_code
        == 400
    )

    # DB trigger blocks cross-user supersedes directly
    with store.connection() as conn:
        with pytest.raises(sqlite3.IntegrityError, match="TENANT_ISOLATION_VIOLATION"):
            conn.execute(
                "INSERT INTO evidence(tenant_id, user_id, skill, kind, title, status, supersedes_evidence_id, created_at) "
                "VALUES (1, 2, 'Python', 'lab', 'Bad trigger test', 'submitted', 1, '2026-12-28T00:00:00+00:00')"
            )

    # Valid resubmission referencing rejected #1 succeeds
    resub = c.post(
        "/api/evidence",
        headers=rahul_h,
        json={
            "skill": "Python",
            "kind": "project",
            "title": "Refactored Python API with unit tests",
            "supersedes_evidence_id": 1,
        },
    )
    assert resub.status_code == 200 and resub.json()["supersedes_evidence_id"] == 1
    eid2 = resub.json()["id"]

    # Review queue shows resubmission metadata
    queue = c.get("/api/reviews/evidence?status=submitted&skill=Python", headers=rev_h).json()
    assert any(x["id"] == eid2 and x["supersedes_evidence_id"] == 1 for x in queue)


def test_full_8_step_skill_gap_closure_and_no_auto_approval(m3_client):
    c, _ = m3_client
    rahul_h = _auth(c, "rahul@northstar.demo")
    rev_h = _auth(c, "reviewer@northstar.demo")
    off_h = _auth(c, "officer@northstar.demo")
    rec_h = _auth(c, "recruiter@northstar.demo")
    harbor_off_h = _auth(c, "officer@harbor.demo")

    # 1. Identify real competency gaps on Job #1 (Python, SQL, REST APIs)
    gaps = c.get("/api/me/skill-gaps?job_id=1", headers=rahul_h).json()
    assert gaps["summary"]["total_gap_entries"] == 3
    states = {gi["skill"]: gi["state"] for gi in gaps["opportunities"][0]["gap_items"]}
    assert states == {"Python": "evidence-linked", "SQL": "claimed", "REST APIs": "evidence-linked"}

    # Verify Python (#1) and REST APIs (#2) first -> SQL remains the sole gap
    v_py = _verify(c, rev_h, 1, decision="verified", rubric_code="code_modification_v1", validity_days=200)
    assert v_py.status_code == 200
    assert v_py.json()["rubric_code"] == "code_modification_v1"
    assert v_py.json()["validity_days"] == 200
    _verify(c, rev_h, 2, decision="verified", rubric_code="lab_demonstration_v1", validity_days=180)

    # 2. Create learning action addressing SQL gap
    act_id = c.post(
        "/api/learning/actions",
        headers=rahul_h,
        json={"skill": "SQL", "objective": "Build relational schema and aggregation report", "job_id": 1},
    ).json()["id"]

    # 3. Submit relevant SQL evidence linked to the action
    sub = c.post(
        f"/api/learning/actions/{act_id}/submit-evidence",
        headers=rahul_h,
        json={"kind": "lab", "title": "SQL Aggregation and Indexing Lab", "details": "Documented 5 queries with tests"},
    ).json()
    sql_ev_id = sub["evidence_id"]

    # 4. Reviewer verifies SQL with explicit rubric & validity window
    secret_note = "CONFIDENTIAL_REVIEWER_NOTE_DO_NOT_EXPOSE_9876"
    secret_reverify = "PRIVATE_REVERIFY_MEMO_5432"
    v_sql = _verify(
        c,
        rev_h,
        sql_ev_id,
        decision="verified",
        rubric_code="mentor_viva_v1",
        validity_days=120,
        note=secret_note,
        reverification_note=secret_reverify,
    )
    assert v_sql.status_code == 200
    updates = v_sql.json()["eligibility_updates"]
    job1_update = next(u for u in updates if u["job_id"] == 1)
    assert job1_update["previous_status"] == "ineligible"
    assert job1_update["new_status"] == "eligible"
    assert job1_update["eligible"] is True
    assert any(ch["criterion"] == "skill:SQL" and ch["from_status"] == "unmet" and ch["to_status"] == "met" for ch in job1_update["changed_criteria"])

    # 5. Skill graph reflects SQL verified; Job #1 now eligible
    match = c.get("/api/jobs/1/match", headers=rahul_h).json()["eligibility"]
    assert match["eligible"] is True and match["status"] == "eligible"

    # 6. No auto-created or auto-approved application exists
    assert c.get("/api/applications", headers=rahul_h).json() == []

    # 7. Student submits application -> stays pending_officer_review (officer decision mandatory)
    ap_res = c.post("/api/jobs/1/apply", headers=rahul_h).json()
    assert ap_res["status"] == "pending_officer_review"

    # 8. Decision history traceable for student and same-tenant officer, blocked cross-tenant
    dh = c.get("/api/me/decision-history?job_id=1", headers=rahul_h).json()
    triggers = {d["trigger_event"] for d in dh["decisions"]}
    assert "evidence_verified" in triggers
    assert "application_submitted" in triggers

    off_dh = c.get("/api/officer/students/1/decision-history", headers=off_h).json()
    assert len(off_dh["decisions"]) >= 3
    assert c.get("/api/officer/students/1/decision-history", headers=harbor_off_h).status_code == 404

    # Audit log integrity matches and does NOT leak raw reviewer note text
    ver_audit = c.get("/api/audit/verify", headers=off_h).json()
    assert ver_audit["integrity"] == "chain_matches"
    audits_text = json.dumps(c.get("/api/audit", headers=off_h).json())
    assert secret_note not in audits_text
    assert secret_reverify not in audits_text

    # Immutable DB triggers block UPDATE/DELETE on eligibility_decisions
    with store.connection() as conn:
        with pytest.raises(sqlite3.IntegrityError, match="DECISION_HISTORY_IMMUTABLE"):
            conn.execute("UPDATE eligibility_decisions SET eligible=0 WHERE id=1")
        with pytest.raises(sqlite3.IntegrityError, match="DECISION_HISTORY_IMMUTABLE"):
            conn.execute("DELETE FROM eligibility_decisions WHERE id=1")

    # Recruiter sees verified skills only — NO unverified claims, learning actions, or private reviewer notes
    c.post("/api/consent", headers=rahul_h, json={"share_with_recruiters": True})
    listed = json.dumps(c.get("/api/recruiter/candidates", headers=rec_h).json())
    dossier = json.dumps(c.get("/api/recruiter/candidates/1", headers=rec_h).json())
    for blob in (listed, dossier):
        assert secret_note not in blob
        assert secret_reverify not in blob
        assert "learning_actions" not in blob
        assert "eligibility_decisions" not in blob
        assert "Git" not in blob  # unverified claimed skill excluded


def test_competency_expiry_recalculation_and_history(m3_client):
    c, _ = m3_client
    rahul_h = _auth(c, "rahul@northstar.demo")
    rev_h = _auth(c, "reviewer@northstar.demo")
    off_h = _auth(c, "officer@northstar.demo")

    _verify(c, rev_h, 1, decision="verified", validity_days=90)
    _verify(c, rev_h, 2, decision="verified", validity_days=90)
    sql_ev = c.post(
        "/api/evidence",
        headers=rahul_h,
        json={"skill": "SQL", "kind": "lab", "title": "SQL Verified Lab"},
    ).json()["id"]
    _verify(c, rev_h, sql_ev, decision="verified", validity_days=90)

    assert c.get("/api/jobs/1/match", headers=rahul_h).json()["eligibility"]["eligible"] is True

    # Expire SQL evidence -> manual recalculate records competency_expired decision & audit event
    past = (datetime.now(timezone.utc) - timedelta(days=3)).isoformat(timespec="seconds")
    with store.connection() as conn:
        conn.execute("UPDATE evidence SET expires_at=? WHERE id=?", (past, sql_ev))

    recalc = c.post("/api/me/eligibility/recalculate", headers=rahul_h, json={"job_id": 1}).json()
    assert recalc["trigger_event"] == "competency_expired"
    assert "SQL" in recalc["expired_skills"]
    dec = recalc["decisions"][0]
    assert dec["previous_status"] == "eligible"
    assert dec["new_status"] == "ineligible"
    assert dec["eligible"] is False
    assert any(ch["criterion"] == "skill:SQL" and ch["from_status"] == "met" and ch["to_status"] == "unmet" for ch in dec["changed_criteria"])

    audits = c.get("/api/audit", headers=off_h).json()
    assert any(a["action"] == "competency.expired" for a in audits)


def test_data_export_includes_m3_and_migration_006_idempotent(m3_client):
    c, _ = m3_client
    rahul_h = _auth(c, "rahul@northstar.demo")
    c.post(
        "/api/learning/actions",
        headers=rahul_h,
        json={"skill": "SQL", "objective": "Export check action item"},
    )
    export = c.get("/api/me/data-export", headers=rahul_h).json()
    assert len(export["learning_actions"]) == 1
    assert "eligibility_decisions" in export

    with tempfile.TemporaryDirectory() as folder:
        db_path = Path(folder) / "mig6.db"
        conn = sqlite3.connect(str(db_path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        ran1 = apply_migrations(conn)
        assert "006_skill_gap_closure_and_decision_history" in ran1
        ran2 = apply_migrations(conn)
        assert ran2 == []
        assert conn.execute("PRAGMA integrity_check").fetchall()[0][0] == "ok"
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        assert {"learning_actions", "learning_action_evidence", "eligibility_decisions"}.issubset(tables)
        conn.close()
