"""Comprehensive production-readiness, security, 5-role, DB-trigger, migration, and backup tests.

Uses ONLY synthetic records inside isolated temporary directories.
"""
from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import store
from app.config import load_settings, validate_production_config
from app.main import app
from app.migrations import apply_migrations
from app.security import (
    LEGACY_PBKDF2_ITERATIONS,
    RateLimiter,
    pw_check,
    pw_hash,
    pw_needs_rehash,
    validate_https_url,
    validate_password_strength,
    validate_upload,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def env_client(monkeypatch):
    with tempfile.TemporaryDirectory() as folder:
        base = Path(folder)
        monkeypatch.setattr(store, "DB", base / "prod_test.db")
        monkeypatch.setattr(store, "UPLOAD_DIR", base / "uploads")
        monkeypatch.setenv("SKILLGRAPH_ENV", "test")
        monkeypatch.setenv("SKILLGRAPH_ENABLE_DEMO", "true")
        monkeypatch.setenv("SKILLGRAPH_SEED_DEMO", "true")
        monkeypatch.setenv("SKILLGRAPH_COOKIE_SECURE", "false")
        monkeypatch.setenv("SKILLGRAPH_AUTH_RATE_LIMIT_PER_MIN", "200")
        monkeypatch.setenv("SKILLGRAPH_RATE_LIMIT_PER_MIN", "500")
        monkeypatch.setenv("SKILLGRAPH_LOCKOUT_THRESHOLD", "3")
        monkeypatch.setenv("SKILLGRAPH_LOCKOUT_SECONDS", "300")
        from app.security import rate_limiter
        rate_limiter.reset()
        store.init_db()
        with TestClient(app) as c:
            yield c, base


def _login(c: TestClient, email: str, password: str = "DemoPass123!") -> tuple[dict, str, dict]:
    res = c.post("/api/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200, res.text
    body = res.json()
    return {"Authorization": "Bearer " + body["token"]}, body["csrf_token"], body["user"]


# ---------- Unit Tests: Security Controls ----------

def test_password_policy_and_legacy_rehash():
    assert validate_password_strength("weak") != []
    assert validate_password_strength("NoDigitsOrSym!!") != []
    assert validate_password_strength("Password123!") != []  # common password
    assert validate_password_strength("ValidStr0ng!Pass#99") == []

    # Legacy hash (<salt>$<hash> at 310k) verifies and flags rehash
    salt = b"\x01" * 16
    legacy_key = hashlib.pbkdf2_hmac("sha256", b"LegacyPass123!", salt, LEGACY_PBKDF2_ITERATIONS)
    legacy_stored = f"{salt.hex()}${legacy_key.hex()}"
    assert pw_check("LegacyPass123!", legacy_stored) is True
    assert pw_check("WrongPass!", legacy_stored) is False
    assert pw_needs_rehash(legacy_stored) is True

    modern = pw_hash("ModernStr0ng!Pass#1")
    assert modern.startswith("pbkdf2_sha256$600000$")
    assert pw_check("ModernStr0ng!Pass#1", modern) is True
    assert pw_needs_rehash(modern) is False


def test_ssrf_and_https_url_validation():
    assert validate_https_url("") == ""
    assert validate_https_url("https://github.com/org/repo") == "https://github.com/org/repo"
    for bad in (
        "http://example.com/file",
        "javascript:alert(1)",
        "https://user:pass@example.com/a",
        "https://localhost/secret",
        "https://127.0.0.1/admin",
        "https://169.254.169.254/latest/meta-data",
        "https://10.0.0.1/internal",
        "https://[::1]/loopback",
        "https://internal.local/x",
        "https://svc.internal/x",
        "https://intranet/path",
    ):
        with pytest.raises(ValueError):
            validate_https_url(bad)


def test_upload_validation_and_magic_bytes():
    ok_pdf = validate_upload("../../report.pdf", "application/pdf", b"%PDF-1.4\nhello", 1024)
    assert ok_pdf["display_name"] == "report.pdf"
    assert ok_pdf["safe_ext"] == ".pdf"

    ok_png = validate_upload("shot.png", "image/png", b"\x89PNG\r\n\x1a\nPNGDATA", 1024)
    assert ok_png["safe_ext"] == ".png"

    # Spoofed PDF
    with pytest.raises(ValueError):
        validate_upload("fake.pdf", "application/pdf", b"not a real pdf", 1024)
    # Disallowed extensions
    for bad_name, mime in (("evil.html", "text/html"), ("xss.svg", "image/svg+xml"), ("run.exe", "application/octet-stream"), ("s.sh", "text/plain")):
        with pytest.raises(ValueError):
            validate_upload(bad_name, mime, b"data", 1024)
    # XSS / HTML inside .txt
    with pytest.raises(ValueError):
        validate_upload("notes.txt", "text/plain", b"<script>alert(1)</script>", 1024)
    # Executable header inside .txt
    with pytest.raises(ValueError):
        validate_upload("notes.txt", "text/plain", b"MZ\x90\x00binary", 1024)
    # Oversized
    with pytest.raises(OverflowError):
        validate_upload("big.txt", "text/plain", b"a" * 200, 100)


def test_rate_limiter_sliding_window():
    rl = RateLimiter()
    assert rl.allow("api", "1.2.3.4", 2, 60)[0] is True
    assert rl.allow("api", "1.2.3.4", 2, 60)[0] is True
    allowed, retry = rl.allow("api", "1.2.3.4", 2, 60)
    assert allowed is False and retry >= 1


# ---------- Production Config Fail-Closed & Security Headers ----------

def test_production_config_fails_closed(monkeypatch):
    monkeypatch.setenv("SKILLGRAPH_ENV", "production")
    monkeypatch.setenv("SKILLGRAPH_SIGNING_KEY", "")
    monkeypatch.setenv("SKILLGRAPH_ENABLE_DEMO", "false")
    monkeypatch.setenv("SKILLGRAPH_SEED_DEMO", "false")
    with pytest.raises(RuntimeError, match="SKILLGRAPH_SIGNING_KEY"):
        validate_production_config(load_settings())

    monkeypatch.setenv("SKILLGRAPH_SIGNING_KEY", "replace-with-a-long-cryptographically-random-secret")
    with pytest.raises(RuntimeError, match="placeholder|SKILLGRAPH_SIGNING_KEY"):
        validate_production_config(load_settings())

    monkeypatch.setenv("SKILLGRAPH_SIGNING_KEY", "A" * 40)
    monkeypatch.setenv("SKILLGRAPH_ALLOWED_ORIGINS", "*")
    with pytest.raises(RuntimeError, match="wildcard"):
        validate_production_config(load_settings())

    monkeypatch.setenv("SKILLGRAPH_ALLOWED_ORIGINS", "https://skillgraph.example.org")
    cfg = validate_production_config(load_settings())
    assert cfg.is_production is True


def test_demo_disabled_and_security_headers(env_client, monkeypatch):
    c, _ = env_client
    monkeypatch.setenv("SKILLGRAPH_ENABLE_DEMO", "false")
    monkeypatch.setenv("SKILLGRAPH_COOKIE_SECURE", "true")
    monkeypatch.setenv("SKILLGRAPH_ENV", "production")
    assert c.get("/api/demo/accounts").status_code == 404
    h = c.get("/api/health")
    assert h.status_code == 200
    assert h.json()["ai_model_in_use"] is False
    assert h.json()["agents_implemented"] is False
    assert h.json()["prototype"] is False
    assert h.headers["X-Content-Type-Options"] == "nosniff"
    assert h.headers["X-Frame-Options"] == "DENY"
    assert "default-src 'self'" in h.headers["Content-Security-Policy"]
    assert h.headers["Cache-Control"] == "no-store"
    assert "max-age=31536000" in h.headers["Strict-Transport-Security"]

    ready = c.get("/api/health/ready")
    assert ready.status_code == 200
    assert ready.json()["ready"] is True
    assert ready.json()["checks"]["migrations_current"] is True


# ---------- Auth, Registration, Cookie CSRF, Revocation & Lockout ----------

def test_registration_privilege_safety_and_login(env_client):
    c, _ = env_client
    # Attempt to escalate role via extra JSON field — ignored/hardcoded student
    res = c.post(
        "/api/auth/register",
        json={
            "name": "New Student",
            "email": "new.student@northstar.demo",
            "password": "UniqueStr0ng!Pass#42",
            "tenant_id": 1,
            "branch": "IT",
            "role": "platform_admin",
        },
    )
    assert res.status_code == 201, res.text
    assert res.json()["role"] == "student"
    # Duplicate email rejected
    dup = c.post(
        "/api/auth/register",
        json={
            "name": "Dup Student",
            "email": "new.student@northstar.demo",
            "password": "UniqueStr0ng!Pass#42",
            "tenant_id": 1,
        },
    )
    assert dup.status_code == 409
    hdr, _, user = _login(c, "new.student@northstar.demo", "UniqueStr0ng!Pass#42")
    assert user["role"] == "student"
    assert c.get("/api/admin/overview", headers=hdr).status_code == 403


def test_cookie_csrf_and_session_revocation(env_client):
    c, _ = env_client
    res = c.post("/api/auth/login", json={"email": "rahul@northstar.demo", "password": "DemoPass123!"})
    assert res.status_code == 200
    csrf = res.json()["csrf_token"]
    assert "sg_session" in c.cookies

    # Cookie-only GET works
    assert c.get("/api/me").status_code == 200
    # Cookie-only POST without CSRF header MUST fail with 403
    assert c.post("/api/skills/claim", json={"skill": "Docker"}).status_code == 403
    # Cookie-only POST with bad CSRF MUST fail with 403
    assert c.post("/api/skills/claim", json={"skill": "Docker"}, headers={"X-CSRF-Token": "wrong"}).status_code == 403
    # Valid CSRF succeeds
    ok = c.post("/api/skills/claim", json={"skill": "Docker"}, headers={"X-CSRF-Token": csrf})
    assert ok.status_code == 200

    # Logout revokes session server-side even if token is reused via Bearer
    bearer = {"Authorization": "Bearer " + res.json()["token"]}
    assert c.post("/api/auth/logout", headers={"X-CSRF-Token": csrf}).status_code == 200
    assert c.get("/api/me", headers=bearer).status_code == 401


def test_password_change_revokes_other_sessions_and_lockout(env_client):
    c, _ = env_client
    h1, _, _ = _login(c, "rahul@northstar.demo")
    h2, _, _ = _login(c, "rahul@northstar.demo")
    assert c.post(
        "/api/auth/change-password",
        headers=h1,
        json={"current_password": "DemoPass123!", "new_password": "BrandNew!Str0ng#Pass9"},
    ).status_code == 200
    # Session 2 revoked, session 1 stays valid
    assert c.get("/api/me", headers=h2).status_code == 401
    assert c.get("/api/me", headers=h1).status_code == 200

    # Lockout after threshold (3 in fixture) failed attempts on priya
    for i in range(2):
        assert c.post("/api/auth/login", json={"email": "priya@northstar.demo", "password": "wrong"}).status_code == 401
    locked = c.post("/api/auth/login", json={"email": "priya@northstar.demo", "password": "wrong"})
    assert locked.status_code == 429
    # Even right password is blocked while locked
    assert c.post("/api/auth/login", json={"email": "priya@northstar.demo", "password": "DemoPass123!"}).status_code == 429


# ---------- Full 5-Role Workflows & Privacy ----------

def test_five_role_acceptance_and_boundaries(env_client):
    c, _ = env_client
    student_h, _, _ = _login(c, "rahul@northstar.demo")
    reviewer_h, _, _ = _login(c, "reviewer@northstar.demo")
    college_admin_h, _, _ = _login(c, "admin@northstar.demo")
    recruiter_h, _, _ = _login(c, "recruiter@northstar.demo")
    platform_h, _, _ = _login(c, "platform@skillgraph.demo")
    harbor_reviewer_h, _, _ = _login(c, "reviewer@harbor.demo")

    # Student submits mock + tracks learning progress
    m = c.post(
        "/api/mock/submit",
        headers=student_h,
        json={"role": "backend", "answers": {}, "interview_reflection": "I would verify edge cases with automated tests."},
    )
    assert m.status_code == 200
    mock_id = m.json()["id"]
    lp = c.post(
        "/api/learning/progress",
        headers=student_h,
        json={"skill": "SQL", "task_title": "Solve two JOIN and aggregation exercises", "status": "in_progress"},
    )
    assert lp.status_code == 200
    assert c.get("/api/learning/progress", headers=student_h).json()[0]["status"] == "in_progress"

    # Reviewer reviews student evidence AND mock reflection (same tenant only)
    pending_mocks = c.get("/api/mocks/pending-reviews", headers=reviewer_h).json()
    assert any(x["id"] == mock_id for x in pending_mocks)
    assert c.post(
        f"/api/mocks/{mock_id}/review",
        headers=harbor_reviewer_h,
        json={"feedback": "Cross-tenant review attempt should fail.", "readiness_rating": 2},
    ).status_code == 404
    mr = c.post(
        f"/api/mocks/{mock_id}/review",
        headers=reviewer_h,
        json={"feedback": "Solid debugging instinct; practice SQL JOINs next.", "readiness_rating": 3},
    )
    assert mr.status_code == 200
    # Reviewer cannot provision users or view audit
    assert c.get("/api/college/users", headers=reviewer_h).status_code == 403
    assert c.get("/api/audit", headers=reviewer_h).status_code == 403

    # Reviewer verifies Python evidence
    assert c.post(
        "/api/evidence/1/review",
        headers=reviewer_h,
        json={
            "decision": "verified",
            "method": "practical_challenge",
            "note": "Independently explained and modified API handler.",
            "technical_understanding": 4,
            "independent_execution": 3,
            "validation": 3,
        },
    ).status_code == 200

    # College admin provisions a new student (cannot provision platform_admin)
    prov = c.post(
        "/api/college/users",
        headers=college_admin_h,
        json={
            "name": "Meera Nair",
            "email": "meera@northstar.demo",
            "password": "Campus!Str0ng#User7",
            "role": "student",
            "branch": "Data Science",
            "cgpa": 8.4,
        },
    )
    assert prov.status_code == 201
    assert c.post(
        "/api/college/users",
        headers=college_admin_h,
        json={
            "name": "Bad Admin",
            "email": "bad@northstar.demo",
            "password": "Campus!Str0ng#User7",
            "role": "platform_admin",
        },
    ).status_code == 422

    # Recruiter sees zero candidates without consent
    assert c.get("/api/recruiter/candidates", headers=recruiter_h).json() == []
    # Platform admin sees tenant aggregates with zero PII, CANNOT access student profiles
    ov = c.get("/api/admin/overview", headers=platform_h)
    assert ov.status_code == 200
    assert ov.json()["pii_exposed"] is False
    assert all(t["audit_integrity"] == "chain_matches" for t in ov.json()["tenants"])
    assert c.get("/api/students/1/profile", headers=platform_h).status_code == 404
    # Platform admin creates & suspends a new tenant
    nt = c.post("/api/admin/tenants", headers=platform_h, json={"name": "Cedar Tech", "slug": "cedar-tech"})
    assert nt.status_code == 201
    assert c.patch(f"/api/admin/tenants/{nt.json()['id']}", headers=platform_h, json={"status": "suspended"}).status_code == 200


# ---------- File Upload Security, Expiry, Export & Erasure ----------

def test_file_attachment_upload_security_and_download(env_client):
    c, _ = env_client
    student_h, _, _ = _login(c, "rahul@northstar.demo")
    other_student_h, _, _ = _login(c, "priya@northstar.demo")
    reviewer_h, _, _ = _login(c, "reviewer@northstar.demo")
    recruiter_h, _, _ = _login(c, "recruiter@northstar.demo")
    harbor_off_h, _, _ = _login(c, "officer@harbor.demo")

    pdf_b64 = base64.b64encode(b"%PDF-1.4\n%synthetic\n").decode()
    up = c.post(
        "/api/evidence/1/attachments",
        headers=student_h,
        json={"filename": "../../lab_report.pdf", "content_type": "application/pdf", "content_base64": pdf_b64},
    )
    assert up.status_code == 201, up.text
    att_id = up.json()["id"]
    assert up.json()["original_filename"] == "lab_report.pdf"

    # Spoofed PDF rejected
    bad = c.post(
        "/api/evidence/1/attachments",
        headers=student_h,
        json={"filename": "fake.pdf", "content_type": "application/pdf", "content_base64": base64.b64encode(b"<html>bad</html>").decode()},
    )
    assert bad.status_code == 400

    # Download allowed for owner & same-tenant reviewer with safe headers
    dl = c.get(f"/api/evidence/1/attachments/{att_id}", headers=reviewer_h)
    assert dl.status_code == 200
    assert dl.headers["X-Content-Type-Options"] == "nosniff"
    assert "attachment" in dl.headers["Content-Disposition"]
    assert dl.headers["Cache-Control"] == "no-store"

    # Blocked for other student, recruiter, and cross-tenant officer
    assert c.get(f"/api/evidence/1/attachments/{att_id}", headers=other_student_h).status_code == 404
    assert c.get(f"/api/evidence/1/attachments/{att_id}", headers=recruiter_h).status_code == 403
    assert c.get(f"/api/evidence/1/attachments/{att_id}", headers=harbor_off_h).status_code == 404


def test_expired_skill_excluded_and_data_export_erasure(env_client):
    c, _ = env_client
    student_h, _, _ = _login(c, "rahul@northstar.demo")
    recruiter_h, _, _ = _login(c, "recruiter@northstar.demo")
    officer_h, _, _ = _login(c, "officer@northstar.demo")

    # Verify Python then backdate expiry to yesterday directly in DB
    assert c.post(
        "/api/evidence/1/review",
        headers=officer_h,
        json={
            "decision": "verified",
            "method": "lab_assessment",
            "note": "Initial assessment completed under supervision.",
            "technical_understanding": 4,
            "independent_execution": 4,
            "validation": 4,
        },
    ).status_code == 200
    past = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat(timespec="seconds")
    with store.connection() as conn:
        conn.execute("UPDATE evidence SET expires_at=? WHERE id=1", (past,))

    c.post("/api/consent", headers=student_h, json={"share_with_recruiters": True})
    listed = c.get("/api/recruiter/candidates", headers=recruiter_h).json()
    assert listed[0]["verified_skills"] == []  # Expired skills never exposed as verified!
    assert "Python" in c.get("/api/jobs/1/match", headers=student_h).json()["eligibility"]["missing_skills"]

    # Data export includes consent history & skills
    exp = c.get("/api/me/data-export", headers=student_h)
    assert exp.status_code == 200
    assert len(exp.json()["consent_history"]) >= 1

    # Upload an attachment then erase account -> file removed, PII anonymized, audit intact
    pdf_b64 = base64.b64encode(b"%PDF-1.4\nerase-me").decode()
    up = c.post(
        "/api/evidence/2/attachments",
        headers=student_h,
        json={"filename": "to_erase.pdf", "content_type": "application/pdf", "content_base64": pdf_b64},
    )
    assert up.status_code == 201
    erased = c.post(
        "/api/me/erasure",
        headers=student_h,
        json={"password": "DemoPass123!", "confirmation": "DELETE_MY_PERSONAL_DATA"},
    )
    assert erased.status_code == 200
    assert erased.json()["files_removed"] == 1
    assert c.get("/api/me", headers=student_h).status_code == 401
    assert c.get("/api/recruiter/candidates", headers=recruiter_h).json() == []
    assert c.get("/api/audit/verify", headers=officer_h).json()["integrity"] == "chain_matches"


# ---------- DB-Level Triggers, Legacy Migration & Backup/Restore ----------

def test_db_triggers_enforce_tenant_isolation_and_audit_immutability(env_client):
    with store.connection() as conn:
        # Cross-tenant claim rejected at DB layer
        with pytest.raises(sqlite3.IntegrityError, match="TENANT_ISOLATION_VIOLATION"):
            conn.execute("INSERT INTO claims(tenant_id, user_id, skill, created_at) VALUES (2, 1, 'Rust', '2026-12-27T00:00:00+00:00')")
        # Self-verification rejected at DB layer
        with pytest.raises(sqlite3.IntegrityError, match="SELF_VERIFICATION_PROHIBITED"):
            conn.execute("UPDATE evidence SET verified_by=user_id, status='verified' WHERE id=1")
        # Audit log UPDATE/DELETE rejected at DB layer
        with pytest.raises(sqlite3.IntegrityError, match="AUDIT_LOG_IMMUTABLE"):
            conn.execute("UPDATE audit_events SET action='tampered' WHERE id=1")
        with pytest.raises(sqlite3.IntegrityError, match="AUDIT_LOG_IMMUTABLE"):
            conn.execute("DELETE FROM audit_events WHERE id=1")


def test_legacy_migration_idempotency_and_backup_restore():
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        legacy_db = tmp / "legacy.db"
        c = sqlite3.connect(str(legacy_db))
        c.executescript(
            """
            CREATE TABLE tenants (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
            CREATE TABLE users (id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL REFERENCES tenants(id), name TEXT NOT NULL, email TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('student','officer','recruiter')), branch TEXT, cgpa REAL DEFAULT 0, backlogs INTEGER DEFAULT 0, github_consent INTEGER NOT NULL DEFAULT 0, share_with_recruiters INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE claims (id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, user_id INTEGER NOT NULL, skill TEXT NOT NULL, created_at TEXT NOT NULL, UNIQUE(tenant_id,user_id,skill));
            CREATE TABLE evidence (id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, user_id INTEGER NOT NULL, skill TEXT NOT NULL, kind TEXT NOT NULL, title TEXT NOT NULL, source_url TEXT NOT NULL DEFAULT '', details TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'submitted', created_at TEXT NOT NULL, verified_at TEXT, expires_at TEXT, verified_by INTEGER, review_note TEXT NOT NULL DEFAULT '', verification_method TEXT NOT NULL DEFAULT '', rubric_json TEXT NOT NULL DEFAULT '{}');
            CREATE TABLE jobs (id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, company TEXT NOT NULL, title TEXT NOT NULL, role_type TEXT NOT NULL, min_cgpa REAL NOT NULL, max_backlogs INTEGER NOT NULL, required_skills TEXT NOT NULL, date_text TEXT NOT NULL, rule_version INTEGER NOT NULL DEFAULT 1, state TEXT NOT NULL DEFAULT 'upcoming');
            CREATE TABLE applications (id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, user_id INTEGER NOT NULL, job_id INTEGER NOT NULL, status TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '', rule_snapshot TEXT NOT NULL, applied_at TEXT NOT NULL, reviewed_by INTEGER, UNIQUE(tenant_id,user_id,job_id));
            CREATE TABLE appeals (id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, user_id INTEGER NOT NULL, job_id INTEGER NOT NULL, reason TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'open', created_at TEXT NOT NULL, reviewed_by INTEGER, review_note TEXT NOT NULL DEFAULT '');
            CREATE TABLE mocks (id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, user_id INTEGER NOT NULL, role TEXT NOT NULL, aptitude_score INTEGER NOT NULL, coding_score INTEGER NOT NULL, interview_status TEXT NOT NULL, weak_topics TEXT NOT NULL, created_at TEXT NOT NULL);
            CREATE TABLE audit_events (id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, actor_id INTEGER NOT NULL, action TEXT NOT NULL, payload TEXT NOT NULL, created_at TEXT NOT NULL, prev_digest TEXT NOT NULL, digest TEXT NOT NULL);
            INSERT INTO tenants(id, name) VALUES (1, 'Legacy College');
            """
        )
        salt = b"\x02" * 16
        lhash = f"{salt.hex()}${hashlib.pbkdf2_hmac('sha256', b'LegacyPass123!', salt, LEGACY_PBKDF2_ITERATIONS).hex()}"
        c.execute(
            "INSERT INTO users(id, tenant_id, name, email, password_hash, role, branch, cgpa, backlogs, github_consent, share_with_recruiters) "
            "VALUES (1, 1, 'Legacy Student', 'legacy@college.edu', ?, 'student', 'CS', 8.0, 0, 0, 0)",
            (lhash,),
        )
        c.commit()

        # Run migrations twice to verify idempotency and preservation
        first = apply_migrations(c)
        assert "002_production_hardening_and_triggers" in first
        second = apply_migrations(c)
        assert second == []
        assert c.execute("SELECT email FROM users WHERE id=1").fetchone()[0] == "legacy@college.edu"
        assert c.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert c.execute("PRAGMA foreign_key_check").fetchall() == []
        c.close()

        # Backup, verify, and restore round-trip
        bk_dir = tmp / "backups"
        res_b = subprocess.run(
            [sys.executable, str(REPO_ROOT / "scripts/backup_restore.py"), "backup", "--db", str(legacy_db), "--out", str(bk_dir)],
            capture_output=True, text=True,
        )
        assert res_b.returncode == 0, res_b.stderr
        bk_file = Path(json.loads(res_b.stdout)["backup_file"])
        res_v = subprocess.run(
            [sys.executable, str(REPO_ROOT / "scripts/backup_restore.py"), "verify", "--backup", str(bk_file)],
            capture_output=True, text=True,
        )
        assert res_v.returncode == 0, res_v.stderr
        restored = tmp / "restored.db"
        res_r = subprocess.run(
            [sys.executable, str(REPO_ROOT / "scripts/backup_restore.py"), "restore", "--backup", str(bk_file), "--target", str(restored)],
            capture_output=True, text=True,
        )
        assert res_r.returncode == 0, res_r.stderr
        rc = sqlite3.connect(str(restored))
        assert rc.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 1
        rc.close()


def test_sqli_and_ssrf_rejected_at_api(env_client):
    c, _ = env_client
    student_h, _, _ = _login(c, "rahul@northstar.demo")
    # SQLi string in login fails cleanly without error
    sqli = c.post("/api/auth/login", json={"email": "' OR '1'='1", "password": "x"})
    assert sqli.status_code == 401
    # SSRF URL in evidence rejected
    ssrf = c.post(
        "/api/evidence",
        headers=student_h,
        json={"skill": "Python", "kind": "project", "title": "SSRF attempt", "source_url": "https://127.0.0.1/secret"},
    )
    assert ssrf.status_code == 400


# ---------- Regression Tests for All 9 Adversarial Defects ----------

def test_regression_case_insensitive_skill_no_cohort_inflation(env_client):
    c, _ = env_client
    rahul_h, _, _ = _login(c, "rahul@northstar.demo")
    rev_h, _, _ = _login(c, "reviewer@northstar.demo")
    off_h, _, _ = _login(c, "officer@northstar.demo")

    assert c.post("/api/skills/claim", headers=rahul_h, json={"skill": "python"}).status_code == 200
    assert c.post("/api/skills/claim", headers=rahul_h, json={"skill": "PYTHON"}).status_code == 200
    assert c.post(
        "/api/evidence/1/review",
        headers=rev_h,
        json={
            "decision": "verified",
            "method": "lab_assessment",
            "note": "Verified Python competence via practical task.",
            "technical_understanding": 4,
            "independent_execution": 4,
            "validation": 4,
        },
    ).status_code == 200

    prof = c.get("/api/me/profile", headers=rahul_h).json()
    py_entries = [s for s in prof["skills"] if s["name"].strip().casefold() == "python"]
    assert len(py_entries) == 1
    assert py_entries[0]["state"] == "verified"

    analytics = c.get("/api/analytics", headers=off_h).json()
    assert analytics["evidence_verified"] == 1
    demand = c.get("/api/market/skill-demand", headers=off_h).json()
    py_demand = next(x for x in demand["items"] if x["skill"].casefold() == "python")
    assert py_demand["verified_students"] == 1
    assert py_demand["verified_students"] <= demand["students"]


def test_regression_platform_admin_audit_isolated_from_tenants(env_client):
    c, _ = env_client
    plat_h, _, _ = _login(c, "platform@skillgraph.demo")
    off_h, _, _ = _login(c, "officer@northstar.demo")

    created = c.post("/api/admin/tenants", headers=plat_h, json={"name": "Private College", "slug": "private-college"})
    assert created.status_code == 201

    north_audit = c.get("/api/audit", headers=off_h).json()
    assert not any(e["action"].startswith("platform.") for e in north_audit)
    assert c.get("/api/audit/verify", headers=off_h).json()["integrity"] == "chain_matches"

    plat_audit = c.get("/api/admin/audit", headers=plat_h).json()
    assert any(e["action"] == "platform.tenant_created" for e in plat_audit)
    assert c.get("/api/admin/audit/verify", headers=plat_h).json()["integrity"] == "chain_matches"
    assert c.get("/api/admin/audit", headers=off_h).status_code == 403


def test_regression_stale_eligibility_blocked_on_approval(env_client):
    c, _ = env_client
    rahul_h, _, _ = _login(c, "rahul@northstar.demo")
    rev_h, _, _ = _login(c, "reviewer@northstar.demo")
    off_h, _, _ = _login(c, "officer@northstar.demo")

    sql_ev = c.post("/api/evidence", headers=rahul_h, json={"skill": "SQL", "kind": "lab", "title": "SQL assessment"}).json()["id"]
    for eid in (1, 2, sql_ev):
        assert c.post(
            f"/api/evidence/{eid}/review",
            headers=rev_h,
            json={
                "decision": "verified",
                "method": "lab_assessment",
                "note": "Supervised practical assessment passed.",
                "technical_understanding": 4,
                "independent_execution": 4,
                "validation": 4,
            },
        ).status_code == 200

    app_id = c.post("/api/jobs/1/apply", headers=rahul_h).json()["application_id"]
    past = (datetime.now(timezone.utc) - timedelta(days=5)).isoformat(timespec="seconds")
    with store.connection() as conn:
        conn.execute("UPDATE evidence SET expires_at=? WHERE id=?", (past, sql_ev))

    blocked = c.post(
        f"/api/applications/{app_id}/decision",
        headers=off_h,
        json={"decision": "approved", "note": "Attempt to approve expired skill"},
    )
    assert blocked.status_code == 409


def test_regression_frontend_uses_httponly_cookie_no_sessionstorage_token(env_client):
    js_text = (REPO_ROOT / "web/app.js").read_text(encoding="utf-8")
    assert "sessionStorage" not in js_text
    assert "sg_session_token" not in js_text
    assert "Authorization" not in js_text

    # Cookie-only full workflow (login -> GET /api/me -> POST with X-CSRF-Token -> logout)
    c, _ = env_client
    r = c.post("/api/auth/login", json={"email": "rahul@northstar.demo", "password": "DemoPass123!"})
    assert r.status_code == 200
    csrf = r.json()["csrf_token"]
    assert "sg_session" in c.cookies
    assert c.get("/api/me").status_code == 200
    assert c.post("/api/skills/claim", json={"skill": "TypeScript"}).status_code == 403
    assert c.post("/api/skills/claim", json={"skill": "TypeScript"}, headers={"X-CSRF-Token": csrf}).status_code == 200
    assert c.post("/api/auth/logout", headers={"X-CSRF-Token": csrf}).status_code == 200
    assert c.get("/api/me").status_code == 401


def test_regression_sqlite_triggers_block_cross_tenant_sessions_consent_audit(env_client):
    with store.connection() as conn:
        with pytest.raises(sqlite3.IntegrityError, match="TENANT_ISOLATION_VIOLATION"):
            conn.execute(
                "INSERT INTO sessions(jti, user_id, tenant_id, csrf_token, created_at, expires_at) VALUES (?, 1, 2, 'c', '2026-12-28T00:00:00+00:00', '2026-12-29T00:00:00+00:00')",
                ("cross-tenant-jti",),
            )
        with pytest.raises(sqlite3.IntegrityError, match="TENANT_ISOLATION_VIOLATION"):
            conn.execute(
                "INSERT INTO consent_history(tenant_id, user_id, consent_type, granted, recorded_at) VALUES (2, 1, 'recruiter_share', 1, '2026-12-28T00:00:00+00:00')"
            )
        with pytest.raises(sqlite3.IntegrityError, match="TENANT_ISOLATION_VIOLATION"):
            conn.execute(
                "INSERT INTO audit_events(tenant_id, actor_id, action, payload, created_at, prev_digest, digest) VALUES (2, 1, 'fake', '{}', '2026-12-28T00:00:00+00:00', 'GENESIS', 'abc')"
            )
        conn.execute(
            "INSERT INTO platform_audit_events(actor_id, action, payload, created_at, prev_digest, digest) VALUES (9, 'platform.test', '{}', '2026-12-28T00:00:00+00:00', 'GENESIS', 'abc')"
        )
        with pytest.raises(sqlite3.IntegrityError, match="AUDIT_LOG_IMMUTABLE"):
            conn.execute("UPDATE platform_audit_events SET action='tampered' WHERE actor_id=9")
        with pytest.raises(sqlite3.IntegrityError, match="AUDIT_LOG_IMMUTABLE"):
            conn.execute("DELETE FROM platform_audit_events WHERE actor_id=9")


def test_regression_duplicate_open_appeal_rejected(env_client):
    c, _ = env_client
    rahul_h, _, _ = _login(c, "rahul@northstar.demo")
    off_h, _, _ = _login(c, "officer@northstar.demo")

    ap1 = c.post("/api/jobs/1/appeal", headers=rahul_h, json={"reason": "First appeal for eligibility review"})
    assert ap1.status_code == 200
    ap2 = c.post("/api/jobs/1/appeal", headers=rahul_h, json={"reason": "Duplicate appeal attempt while open"})
    assert ap2.status_code == 409

    # After closing the first appeal, a fresh appeal is permitted
    assert c.post(
        f"/api/appeals/{ap1.json()['appeal_id']}/decision",
        headers=off_h,
        json={"state": "rejected", "note": "SQL verification still missing for this drive"},
    ).status_code == 200
    ap3 = c.post("/api/jobs/1/appeal", headers=rahul_h, json={"reason": "Follow-up appeal after new lab work"})
    assert ap3.status_code == 200


def test_regression_oversized_upload_rejected_before_full_buffer(env_client, monkeypatch):
    c, _ = env_client
    monkeypatch.setenv("SKILLGRAPH_MAX_UPLOAD_BYTES", "1024")
    rahul_h, _, _ = _login(c, "rahul@northstar.demo")

    # Oversized raw binary upload
    big_raw = b"%PDF-1.4\n" + (b"X" * 2048)
    r_bin = c.post(
        "/api/evidence/1/attachments",
        headers={**rahul_h, "Content-Type": "application/pdf", "X-Filename": "big.pdf"},
        content=big_raw,
    )
    assert r_bin.status_code == 413

    # Oversized JSON base64 upload
    big_b64 = base64.b64encode(big_raw).decode("ascii")
    r_json = c.post(
        "/api/evidence/1/attachments",
        headers=rahul_h,
        json={"filename": "big.pdf", "content_type": "application/pdf", "content_base64": big_b64},
    )
    assert r_json.status_code == 413


def test_regression_login_no_account_status_enumeration(env_client):
    c, _ = env_client
    adm_h, _, _ = _login(c, "admin@northstar.demo")
    rahul_h, _, _ = _login(c, "rahul@northstar.demo")

    # Deactivate priya, erase rahul
    assert c.patch("/api/college/users/2", headers=adm_h, json={"is_active": False}).status_code == 200
    assert c.post(
        "/api/me/erasure",
        headers=rahul_h,
        json={"password": "DemoPass123!", "confirmation": "DELETE_MY_PERSONAL_DATA"},
    ).status_code == 200

    r_nonexist = c.post("/api/auth/login", json={"email": "nobody@northstar.demo", "password": "WrongPassword1!"})
    r_inactive = c.post("/api/auth/login", json={"email": "priya@northstar.demo", "password": "DemoPass123!"})
    r_erased = c.post("/api/auth/login", json={"email": "rahul@northstar.demo", "password": "DemoPass123!"})

    assert r_nonexist.status_code == r_inactive.status_code == r_erased.status_code == 401
    assert r_nonexist.json()["detail"] == r_inactive.json()["detail"] == r_erased.json()["detail"] == "Invalid login"


def test_regression_erasure_redacts_free_text_notes_and_preserves_audit(env_client):
    c, _ = env_client
    rahul_h, _, _ = _login(c, "rahul@northstar.demo")
    rev_h, _, _ = _login(c, "reviewer@northstar.demo")
    off_h, _, _ = _login(c, "officer@northstar.demo")

    # Create evidence review note, appeal + review note, and mock + review feedback containing student's name
    assert c.post(
        "/api/evidence/1/review",
        headers=rev_h,
        json={
            "decision": "verified",
            "method": "lab_assessment",
            "note": "Rahul Sharma solved the Python task cleanly.",
            "technical_understanding": 4,
            "independent_execution": 4,
            "validation": 4,
        },
    ).status_code == 200
    ap_id = c.post("/api/jobs/1/appeal", headers=rahul_h, json={"reason": "Rahul Sharma requests SQL reconsideration."}).json()["appeal_id"]
    assert c.post(
        f"/api/appeals/{ap_id}/decision",
        headers=off_h,
        json={"state": "rejected", "note": "Rahul Sharma must submit SQL lab proof first."},
    ).status_code == 200
    mock_id = c.post(
        "/api/mock/submit",
        headers=rahul_h,
        json={"role": "backend", "answers": {}, "interview_reflection": "My reflection on debugging."},
    ).json()["id"]
    assert c.post(
        f"/api/mocks/{mock_id}/review",
        headers=rev_h,
        json={"feedback": "Good clarity from Rahul Sharma.", "readiness_rating": 3},
    ).status_code == 200

    # Erase account
    er = c.post(
        "/api/me/erasure",
        headers=rahul_h,
        json={"password": "DemoPass123!", "confirmation": "DELETE_MY_PERSONAL_DATA"},
    )
    assert er.status_code == 200

    with store.connection() as conn:
        ev_notes = [r[0] for r in conn.execute("SELECT review_note FROM evidence WHERE user_id=1")]
        ap_notes = [r[0] for r in conn.execute("SELECT review_note FROM appeals WHERE user_id=1")]
        mr_notes = [r[0] for r in conn.execute("SELECT feedback FROM mock_reviews WHERE mock_id=?", (mock_id,))]
        audit_payloads = " ".join(r[0] for r in conn.execute("SELECT payload FROM audit_events WHERE tenant_id=1"))
    assert all("Rahul" not in n for n in ev_notes)
    assert all("Rahul" not in n for n in ap_notes)
    assert all("Rahul" not in n for n in mr_notes)
    assert "Rahul Sharma" not in audit_payloads
    assert c.get("/api/audit/verify", headers=off_h).json()["integrity"] == "chain_matches"
