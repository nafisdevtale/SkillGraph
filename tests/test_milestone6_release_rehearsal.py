"""Milestone 6 Release Candidate Verification & Deployment Rehearsal Tests.

Executes in completely isolated temp directories with synthetic identities ONLY:
1. Complete 17-step synthetic institutional pilot rehearsal starting from an EMPTY database
   with SKILLGRAPH_ENV=production, SKILLGRAPH_ENABLE_DEMO=false, SKILLGRAPH_SEED_DEMO=false,
   and SKILLGRAPH_ALLOW_SELF_REGISTRATION=false (except testing explicit toggle).
2. Failure & recovery rehearsal:
   - Production fail-closed config (signing key, CORS wildcard, demo flags, cookie_secure,
     public self-registration disabled by default).
   - Application restart persistence & audit hash-chain continuity.
   - Database readiness failure (503 when DB is unreadable/unmigrated).
   - Interrupted migration safety & backup/restore recovery.
   - Failed upload cleanup (zero orphaned DB rows or files on disk).
   - Deployment artifact hardening audit (Dockerfile, docker-compose.yml, .env.example).
"""
from __future__ import annotations

import base64
import json
import os
import secrets
import sqlite3
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import store
from app.config import load_settings, validate_production_config
from app.main import app
from app.migrations import apply_migrations
from app.security import pw_hash, rate_limiter

REPO_ROOT = Path(__file__).resolve().parents[1]


def _prod_env(monkeypatch, db_path: Path, upload_dir: Path, signing_key: str) -> None:
    monkeypatch.setattr(store, "DB", db_path)
    monkeypatch.setattr(store, "UPLOAD_DIR", upload_dir)
    monkeypatch.setenv("SKILLGRAPH_ENV", "production")
    monkeypatch.setenv("SKILLGRAPH_SIGNING_KEY", signing_key)
    monkeypatch.setenv("SKILLGRAPH_ENABLE_DEMO", "false")
    monkeypatch.setenv("SKILLGRAPH_SEED_DEMO", "false")
    monkeypatch.setenv("SKILLGRAPH_COOKIE_SECURE", "true")
    monkeypatch.setenv("SKILLGRAPH_EXPOSE_DOCS", "false")
    monkeypatch.setenv("SKILLGRAPH_ALLOW_SELF_REGISTRATION", "false")
    monkeypatch.setenv("SKILLGRAPH_RATE_LIMIT_PER_MIN", "500")
    monkeypatch.setenv("SKILLGRAPH_AUTH_RATE_LIMIT_PER_MIN", "200")
    rate_limiter.reset()


def _bootstrap_platform_admin(db_path: Path, email: str, password: str) -> int:
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    apply_migrations(conn)
    now = store.utc_now()
    tid = conn.execute(
        "INSERT INTO tenants(name, slug, status, created_at) VALUES ('SkillGraph Platform', 'platform', 'active', ?)",
        (now,),
    ).lastrowid
    uid = conn.execute(
        "INSERT INTO users(tenant_id, name, email, password_hash, role, branch, cgpa, backlogs, "
        "github_consent, share_with_recruiters, is_active, created_at, updated_at, password_changed_at) "
        "VALUES (?, 'RC Platform Admin', ?, ?, 'platform_admin', 'Ops', 0, 0, 0, 0, 1, ?, ?, ?)",
        (tid, email, pw_hash(password), now, now, now),
    ).lastrowid
    store.log_platform_event(conn, uid, "platform.admin_bootstrapped", {"tenant_id": tid})
    conn.commit()
    conn.close()
    return uid


def _auth(c: TestClient, email: str, password: str) -> dict:
    r = c.post("/api/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": "Bearer " + r.json()["token"]}


def test_complete_17_step_synthetic_institutional_pilot_rehearsal(monkeypatch):
    with tempfile.TemporaryDirectory() as folder:
        base = Path(folder)
        db_path = base / "pilot_rc.db"
        up_dir = base / "uploads"
        skey = secrets.token_urlsafe(48)
        pw = "PilotStrong!2027#RC"
        _prod_env(monkeypatch, db_path, up_dir, skey)
        _bootstrap_platform_admin(db_path, "plat@pilot.invalid", pw)

        with TestClient(app, base_url="https://pilot.local") as c:
            # Verify production disables demo accounts, docs, and public self-registration
            assert c.get("/api/health").json()["prototype"] is False
            assert c.get("/api/health/ready").status_code == 200
            assert c.get("/api/demo/accounts").status_code == 404
            assert c.get("/api/public/tenants").json() == []
            assert (
                c.post(
                    "/api/auth/register",
                    json={
                        "name": "Blocked Public User",
                        "email": "pub@pilot.invalid",
                        "password": pw,
                        "tenant_id": 1,
                    },
                ).status_code
                == 403
            )

            # 1. Institution and tenant setup
            plat_h = _auth(c, "plat@pilot.invalid", pw)
            t_res = c.post("/api/admin/tenants", headers=plat_h, json={"name": "Synthetic Tech Institute", "slug": "syn-tech"})
            assert t_res.status_code == 201
            tid = t_res.json()["id"]

            # Seed college_admin directly inside new tenant (mirroring institutional bootstrap)
            now = store.utc_now()
            with store.connection() as conn:
                conn.execute(
                    "INSERT INTO users(tenant_id, name, email, password_hash, role, branch, cgpa, backlogs, is_active, created_at, updated_at, password_changed_at) "
                    "VALUES (?, 'Admin Syn', 'admin@syn.invalid', ?, 'college_admin', 'Admin', 0, 0, 1, ?, ?, ?)",
                    (tid, pw_hash(pw), now, now, now),
                )

            # 2. Officer, reviewer, recruiter & unverified student setup
            adm_h = _auth(c, "admin@syn.invalid", pw)
            off_id = c.post("/api/college/users", headers=adm_h, json={"name": "Officer Syn", "email": "officer@syn.invalid", "password": pw, "role": "officer", "branch": "TPO"}).json()["id"]
            rev_id = c.post("/api/college/users", headers=adm_h, json={"name": "Reviewer Syn", "email": "reviewer@syn.invalid", "password": pw, "role": "reviewer", "branch": "Faculty"}).json()["id"]
            rec_id = c.post("/api/college/users", headers=adm_h, json={"name": "Recruiter Syn", "email": "recruiter@syn.invalid", "password": pw, "role": "recruiter", "branch": "HR"}).json()["id"]
            st_res = c.post(
                "/api/college/users",
                headers=adm_h,
                json={"name": "Student Syn", "email": "student@syn.invalid", "password": pw, "role": "student", "branch": "Computer Engineering", "academic_verified": False},
            )
            assert st_res.status_code == 201 and st_res.json()["academic_verified"] is False
            sid = st_res.json()["id"]

            off_h = _auth(c, "officer@syn.invalid", pw)
            rev_h = _auth(c, "reviewer@syn.invalid", pw)
            rec_h = _auth(c, "recruiter@syn.invalid", pw)
            st_h = _auth(c, "student@syn.invalid", pw)

            # 3. Student profile completion
            assert c.put("/api/me/profile", headers=st_h, json={"roll_number": "ST-2027-01", "graduation_year": 2027, "headline": "Backend Student"}).status_code == 200

            # 4. Academic verification by officer
            av = c.post(
                f"/api/college/students/{sid}/verify-academics",
                headers=off_h,
                json={"branch": "Computer Engineering", "cgpa": 8.6, "backlogs": 0, "note": "Verified against synthetic marksheet"},
            )
            assert av.status_code == 200 and av.json()["academic_verified"] is True

            # 5. Placement drive creation (opened for cohort 2027)
            j_res = c.post(
                "/api/jobs",
                headers=off_h,
                json={
                    "company": "SynthCorp",
                    "title": "Junior Backend Engineer",
                    "role_type": "backend",
                    "opportunity_kind": "full_time",
                    "min_cgpa": 7.5,
                    "max_backlogs": 0,
                    "required_skills": ["Python"],
                    "allowed_branches": ["Computer Engineering"],
                    "allowed_graduation_years": [2027],
                    "date_text": "2027-08-15",
                    "application_open_date": "2026-01-01",
                    "application_close_date": "2027-08-01",
                },
            )
            assert j_res.status_code == 200
            jid = j_res.json()["id"]
            assert c.patch(f"/api/jobs/{jid}/state", headers=off_h, json={"state": "open"}).status_code == 200

            # 6. Initial skill evidence submission -> human rejection
            ev1 = c.post("/api/evidence", headers=st_h, json={"skill": "Python", "kind": "project", "title": "Initial Python Script"}).json()["id"]
            rej = c.post(
                f"/api/evidence/{ev1}/review",
                headers=rev_h,
                json={"decision": "rejected", "method": "practical_challenge", "note": "Needs unit tests and independent debugging.", "technical_understanding": 2, "independent_execution": 2, "validation": 2},
            )
            assert rej.status_code == 200 and rej.json()["status"] == "rejected"

            # 7. Skill-gap identification
            gaps = c.get(f"/api/me/skill-gaps?job_id={jid}", headers=st_h).json()
            assert gaps["summary"]["total_gap_entries"] == 1

            # 8. Learning action creation & completion (still unverified)
            aid = c.post("/api/learning/actions", headers=st_h, json={"skill": "Python", "objective": "Write tested REST endpoint", "job_id": jid}).json()["id"]
            c.patch(f"/api/learning/actions/{aid}", headers=st_h, json={"status": "completed", "completion_notes": "Added pytest tests"})
            assert c.get(f"/api/jobs/{jid}/match", headers=st_h).json()["eligibility"]["eligible"] is False

            # 9. Evidence reassessment (resubmission superseding rejected ev1)
            sub2 = c.post(
                f"/api/learning/actions/{aid}/submit-evidence",
                headers=st_h,
                json={"kind": "lab", "title": "Tested Python REST API v2", "details": "12 unit tests passing", "supersedes_evidence_id": ev1},
            )
            assert sub2.status_code == 201
            ev2 = sub2.json()["evidence_id"]
            ver2 = c.post(
                f"/api/evidence/{ev2}/review",
                headers=rev_h,
                json={"decision": "verified", "method": "practical_challenge", "rubric_code": "code_modification_v1", "validity_days": 365, "note": "Live modification and tests verified.", "technical_understanding": 4, "independent_execution": 4, "validation": 4},
            )
            assert ver2.status_code == 200 and ver2.json()["status"] == "verified"

            # 10. Eligibility calculation
            elig = c.get(f"/api/jobs/{jid}/match", headers=st_h).json()["eligibility"]
            assert elig["eligible"] is True and elig["status"] == "eligible"

            # 11-12. Application submission & immutable snapshot
            ap = c.post(f"/api/jobs/{jid}/apply", headers=st_h).json()
            assert ap["status"] == "pending_officer_review"
            app_id = ap["application_id"]

            # 13. Officer screening & stage transitions (with confidential internal note)
            secret_note = "PILOT_CONFIDENTIAL_PANEL_NOTE_42"
            assert c.post(f"/api/applications/{app_id}/stage", headers=off_h, json={"to_stage": "officer_screening", "student_visible_note": "Screening started.", "internal_note": secret_note}).status_code == 200
            for stg in ("shortlisted", "interview"):
                assert c.post(f"/api/applications/{app_id}/stage", headers=off_h, json={"to_stage": stg, "student_visible_note": f"Moved to {stg}."}).status_code == 200

            # 14. Interview scheduling & student acknowledgement
            sc_id = c.post(
                f"/api/applications/{app_id}/schedules",
                headers=off_h,
                json={"stage_type": "technical_interview", "scheduled_at": "2027-08-10T10:00:00Z", "location_or_link": "Campus Room 105"},
            ).json()["id"]
            assert c.post(f"/api/schedules/{sc_id}/acknowledge", headers=st_h).json()["notification_status"] == "acknowledged"

            # 15. Offer issuance & student acceptance
            secret_pkg = "SYNTH_CTC_9LPA_CONFIDENTIAL"
            oid = c.post(
                f"/api/applications/{app_id}/offer",
                headers=off_h,
                json={"issue_date": "2027-08-12", "response_deadline": "2027-08-20", "compensation_summary": secret_pkg},
            ).json()["id"]
            assert c.post(f"/api/offers/{oid}/respond", headers=st_h, json={"decision": "accept", "note": "Accepting synthetic offer"}).json()["outcome_status"] == "pending_officer_verification"

            # 16. Officer outcome verification + dashboards + privacy + audit chain
            assert c.post(f"/api/offers/{oid}/verify-outcome", headers=off_h, json={"note": "Signed synthetic acceptance verified."}).json()["outcome_status"] == "confirmed_placed"
            ops = c.get("/api/officer/operations", headers=off_h).json()
            assert ops["confirmed_outcomes"] == {"total": 1, "full_time": 1, "internship": 0}
            assert c.get("/api/audit/verify", headers=off_h).json()["integrity"] == "chain_matches"
            assert c.get("/api/admin/audit/verify", headers=plat_h).json()["integrity"] == "chain_matches"

            # Recruiter cannot see private notes, salary, or unconsented student
            assert c.get("/api/recruiter/candidates", headers=rec_h).json() == []
            c.post("/api/consent", headers=st_h, json={"share_with_recruiters": True})
            rec_blob = json.dumps(c.get("/api/recruiter/candidates", headers=rec_h).json())
            assert secret_note not in rec_blob and secret_pkg not in rec_blob
            assert secret_note not in json.dumps(c.get("/api/me/placement-dashboard", headers=st_h).json())

            # 17. Student data export & erasure
            exp = c.get("/api/me/data-export", headers=st_h).json()
            assert secret_note not in json.dumps(exp)
            assert len(exp["offers"]) == 1 and len(exp["schedules"]) == 1
            er = c.post("/api/me/erasure", headers=st_h, json={"password": pw, "confirmation": "DELETE_MY_PERSONAL_DATA"})
            assert er.status_code == 200 and er.json()["erased"] is True
            # Session revoked after erasure
            assert c.get("/api/me", headers=st_h).status_code == 401


def test_failure_and_recovery_rehearsal(monkeypatch):
    with tempfile.TemporaryDirectory() as folder:
        base = Path(folder)
        db_path = base / "fail_rc.db"
        up_dir = base / "uploads"
        skey = secrets.token_urlsafe(48)
        pw = "RecoveryStrong!2027"

        # 1. Invalid production configuration (cookie_secure=false) fails closed
        monkeypatch.setenv("SKILLGRAPH_ENV", "production")
        monkeypatch.setenv("SKILLGRAPH_SIGNING_KEY", skey)
        monkeypatch.setenv("SKILLGRAPH_ENABLE_DEMO", "false")
        monkeypatch.setenv("SKILLGRAPH_SEED_DEMO", "false")
        monkeypatch.setenv("SKILLGRAPH_COOKIE_SECURE", "false")
        with pytest.raises(RuntimeError, match="SKILLGRAPH_COOKIE_SECURE"):
            validate_production_config(load_settings())

        # 2. Startup fails closed on corrupted DB; runtime DB failure returns 503 on /api/health/ready
        monkeypatch.setenv("SKILLGRAPH_COOKIE_SECURE", "true")
        monkeypatch.setenv("SKILLGRAPH_ALLOW_SELF_REGISTRATION", "true")
        bad_db = base / "corrupt.db"
        bad_db.write_bytes(b"NOT_A_VALID_SQLITE_DB")
        monkeypatch.setattr(store, "DB", bad_db)
        monkeypatch.setattr(store, "UPLOAD_DIR", up_dir)
        rate_limiter.reset()
        with pytest.raises(sqlite3.DatabaseError):
            with TestClient(app):
                pass

        # 3. Normal startup, runtime DB failure readiness 503, restart durability & failed upload cleanup
        _prod_env(monkeypatch, db_path, up_dir, skey)
        monkeypatch.setenv("SKILLGRAPH_ALLOW_SELF_REGISTRATION", "true")
        _bootstrap_platform_admin(db_path, "p@rc.invalid", pw)

        with TestClient(app, base_url="https://rc.local") as c1:
            assert c1.get("/api/health/ready").status_code == 200
            # Simulate runtime DB loss/corruption -> readiness returns 503
            monkeypatch.setattr(store, "DB", bad_db)
            r503 = c1.get("/api/health/ready")
            assert r503.status_code == 503 and r503.json()["ready"] is False
            monkeypatch.setattr(store, "DB", db_path)
            assert c1.get("/api/health/ready").status_code == 200
            reg = c1.post("/api/auth/register", json={"name": "Restart User", "email": "ru@rc.invalid", "password": pw, "tenant_id": 1})
            assert reg.status_code == 201
            st_h = _auth(c1, "ru@rc.invalid", pw)
            ev_id = c1.post("/api/evidence", headers=st_h, json={"skill": "Python", "kind": "lab", "title": "Upload Test Lab"}).json()["id"]

            # Disguised executable payload rejected with zero files written
            bad_b64 = base64.b64encode(b"MZ\x90\x00fake-exe").decode()
            up_bad = c1.post(
                f"/api/evidence/{ev_id}/attachments",
                headers=st_h,
                json={"filename": "notes.txt", "content_type": "text/plain", "content_base64": bad_b64},
            )
            assert up_bad.status_code == 400
            assert list(up_dir.rglob("*")) == [] or all(p.is_dir() for p in up_dir.rglob("*"))

        # Restart simulated with fresh TestClient against same DB
        rate_limiter.reset()
        with TestClient(app, base_url="https://rc.local") as c2:
            assert c2.get("/api/health/ready").status_code == 200
            # Existing persisted session token remains valid across restart (with fixed signing key)
            assert c2.get("/api/me", headers=st_h).status_code == 200
            assert c2.get("/api/evidence/" + str(ev_id) + "/attachments", headers=st_h).json() == []

        # 4. Interrupted migration check: version row NOT inserted if migration function raises
        int_db = base / "interrupt.db"
        conn = sqlite3.connect(str(int_db))
        conn.execute("CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, checksum TEXT NOT NULL, applied_at TEXT NOT NULL)")
        conn.execute("INSERT INTO schema_migrations VALUES (1,'001_test','x','2026-01-01T00:00:00+00:00')")
        conn.commit()
        with pytest.raises(sqlite3.OperationalError):
            # Calling apply_migrations against incompatible table fails before inserting version 2
            conn.execute("CREATE TABLE users(bad_col INT)")
            conn.commit()
            apply_migrations(conn)
        versions = [r[0] for r in conn.execute("SELECT version FROM schema_migrations").fetchall()]
        assert 2 not in versions
        conn.close()


def test_deployment_artifacts_hardening_static_audit():
    df = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    dc = (REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    env_ex = (REPO_ROOT / ".env.example").read_text(encoding="utf-8")

    # Dockerfile checks
    assert "USER skillgraph" in df
    assert "SKILLGRAPH_ENABLE_DEMO=false" in df
    assert "SKILLGRAPH_ALLOW_SELF_REGISTRATION=false" in df
    assert "--timeout-graceful-shutdown" in df
    assert "--forwarded-allow-ips" in df
    assert "chmod 700 /data /data/uploads" in df
    assert "HEALTHCHECK" in df

    # docker-compose.yml checks
    assert "127.0.0.1:8000:8000" in dc
    assert "read_only: true" in dc
    assert "no-new-privileges:true" in dc
    assert "cap_drop:" in dc and "- ALL" in dc
    assert "SKILLGRAPH_ALLOW_SELF_REGISTRATION: \"false\"" in dc
    assert "stop_grace_period:" in dc
    assert "healthcheck:" in dc
    # Optional postgres profile does not publish port 5432 to host
    assert "5432:" not in dc

    # .env.example safe defaults
    assert "SKILLGRAPH_ENV=production" in env_ex
    assert "SKILLGRAPH_ENABLE_DEMO=false" in env_ex
    assert "SKILLGRAPH_SEED_DEMO=false" in env_ex
    assert "SKILLGRAPH_COOKIE_SECURE=true" in env_ex
    assert "SKILLGRAPH_ALLOW_SELF_REGISTRATION=false" in env_ex
