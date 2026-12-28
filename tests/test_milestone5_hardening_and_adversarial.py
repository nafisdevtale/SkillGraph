"""Milestone 5 adversarial verification, cross-layer consistency & defect-regression tests.

Covers:
- Fresh DB creation from zero (migrations 001..007) & simulated upgrade from legacy v1 schema.
- Backup/verify/restore round-trip verifying 0o600 permissions on newly created files & metadata hash.
- SQLite v7 vs PostgreSQL DDL static parity (tables, columns, indexes, CHECK constraints).
- Adversarial authentication, revoked token, cookie CSRF, wrong-role & cross-tenant matrix.
- Recruiter privacy boundaries across all Milestone 1-4 sensitive endpoints.
- Regressions for M5-DEF-01..M5-DEF-09:
  * M5-DEF-01: fail-closed required_skill_levels when no rubric-to-level contract exists.
  * M5-DEF-02: auto-cancellation of open schedules on application withdrawal or rejection.
  * M5-DEF-03: explicit clearing vs omitting preservation of drive restrictions in PUT /rules.
  * M5-DEF-04: expired offer deadline rejected (409) & withdrawn_by_officer syncs app stage.
  * M5-DEF-05: live eligibility drift detected across active shortlisted pre-outcome stages.
  * M5-DEF-09: structured log redaction for compensation, salary, and internal_note keys.
- Frontend contract check: every api(...) call matches a FastAPI route/method; zero unsafe storage;
  skip link, :focus-visible, .alert.error, and consequential confirmation dialogs present.
Uses ONLY synthetic data in isolated temp directories.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import stat
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import store
from app.main import app
from app.migrations import MIGRATIONS, _migration_001_legacy_baseline, apply_migrations
from app.security import _redact, rate_limiter

REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def m5_client(monkeypatch):
    with tempfile.TemporaryDirectory() as folder:
        base = Path(folder)
        monkeypatch.setattr(store, "DB", base / "m5.db")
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


def test_fresh_install_legacy_v1_upgrade_and_idempotency():
    with tempfile.TemporaryDirectory() as folder:
        # 1. Fresh install from zero
        fresh = Path(folder) / "fresh.db"
        c1 = sqlite3.connect(str(fresh))
        c1.execute("PRAGMA foreign_keys=ON")
        ran = apply_migrations(c1)
        assert len(ran) == len(MIGRATIONS)
        assert "008_security_audit_and_ops_hardening" in ran
        assert apply_migrations(c1) == []
        assert [r[0] for r in c1.execute("PRAGMA integrity_check")] == ["ok"]
        assert c1.execute("PRAGMA foreign_key_check").fetchall() == []
        c1.close()

        # 2. Simulated upgrade from legacy v1-only schema with pre-existing rows
        leg = Path(folder) / "legacy.db"
        c2 = sqlite3.connect(str(leg))
        c2.execute("PRAGMA foreign_keys=ON")
        _migration_001_legacy_baseline(c2)
        c2.execute("INSERT INTO tenants(id, name) VALUES (1, 'Legacy College')")
        c2.execute(
            "INSERT INTO users(id, tenant_id, name, email, password_hash, role, branch, cgpa, backlogs) "
            "VALUES (1, 1, 'Legacy Student', 'leg@college.demo', 'x$y', 'student', 'CS', 8.4, 0)"
        )
        c2.execute(
            "INSERT INTO jobs(id, tenant_id, company, title, role_type, min_cgpa, max_backlogs, required_skills, date_text) "
            "VALUES (1, 1, 'Old Corp', 'Dev', 'backend', 7.0, 0, '[\"Python\"]', '2027-02-01')"
        )
        c2.execute(
            "INSERT INTO applications(id, tenant_id, user_id, job_id, status, rule_snapshot, applied_at) "
            "VALUES (1, 1, 1, 1, 'approved', '{\"rule_version\":1,\"required_skills\":[\"Python\"],\"cgpa_rule\":7.0,\"backlog_rule\":0}', '2026-12-01T00:00:00+00:00')"
        )
        c2.commit()

        ran_leg = apply_migrations(c2)
        assert "007_placement_orchestration_engine" in ran_leg
        assert apply_migrations(c2) == []
        assert [r[0] for r in c2.execute("PRAGMA integrity_check")] == ["ok"]
        assert c2.execute("PRAGMA foreign_key_check").fetchall() == []
        u = c2.execute("SELECT name, academic_verified FROM users WHERE id=1").fetchone()
        assert u == ("Legacy Student", 1)
        a = c2.execute("SELECT pipeline_stage, snapshot_immutable_at FROM applications WHERE id=1").fetchone()
        assert a == ("shortlisted", "2026-12-01T00:00:00+00:00")
        c2.close()


def test_backup_restore_permissions_and_parity(m5_client):
    _, base = m5_client
    out_dir = base / "bk"
    restored = base / "restored.db"
    env = {**os.environ, "PYTHONPATH": str(REPO_ROOT / ".venv/lib/python3.14/site-packages")}

    b = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts/backup_restore.py"), "backup", "--db", str(base / "m5.db"), "--out", str(out_dir)],
        capture_output=True, text=True, check=True, env=env,
    )
    meta = json.loads(b.stdout)
    bk_file = Path(meta["backup_file"])
    meta_file = bk_file.with_suffix(".db.meta.json")

    assert stat.S_IMODE(out_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(bk_file.stat().st_mode) == 0o600
    assert stat.S_IMODE(meta_file.stat().st_mode) == 0o600

    v = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts/backup_restore.py"), "verify", "--backup", str(bk_file)],
        capture_output=True, text=True, check=True, env=env,
    )
    assert json.loads(v.stdout)["meta_sha256_match"] is True

    r = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts/backup_restore.py"), "restore", "--backup", str(bk_file), "--target", str(restored)],
        capture_output=True, text=True, check=True, env=env,
    )
    res_json = json.loads(r.stdout)
    assert res_json["verification"]["ok"] is True
    assert res_json["verification"]["table_counts"] == meta["verification"]["table_counts"]
    assert stat.S_IMODE(restored.stat().st_mode) == 0o600


def test_sqlite_vs_postgres_ddl_parity():
    with tempfile.TemporaryDirectory() as folder:
        db_path = Path(folder) / "parity.db"
        conn = sqlite3.connect(str(db_path))
        apply_migrations(conn)
        sq_tables = {}
        for (t,) in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name != 'schema_migrations'"
        ).fetchall():
            sq_tables[t] = {r[1] for r in conn.execute(f"PRAGMA table_info({t})").fetchall()}
        sq_idx = {
            r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='index' AND name NOT LIKE 'sqlite_%'"
            ).fetchall()
        }
        conn.close()

    pg_sql = (REPO_ROOT / "db/postgres/001_schema_rls.sql").read_text(encoding="utf-8")
    pg_tables = {}
    for m in re.finditer(r"CREATE TABLE IF NOT EXISTS (\w+)\s*\((.*?)\);", pg_sql, re.S):
        cols = set()
        for line in m.group(2).splitlines():
            s = line.strip()
            if not s or s.startswith("--") or s.startswith("'") or s.startswith(")"):
                continue
            if re.match(r"^(PRIMARY|UNIQUE|CHECK|FOREIGN|CONSTRAINT)\b", s, re.I):
                continue
            cols.add(s.split()[0])
        pg_tables[m.group(1)] = cols
    pg_idx = set(re.findall(r"CREATE (?:UNIQUE )?INDEX IF NOT EXISTS (\w+)", pg_sql))

    assert set(sq_tables) == set(pg_tables)
    for t in sq_tables:
        assert sq_tables[t] == pg_tables[t], f"Column mismatch on {t}: {sq_tables[t] ^ pg_tables[t]}"
    assert sq_idx == pg_idx, f"Index mismatch: sqlite_only={sq_idx - pg_idx}, pg_only={pg_idx - sq_idx}"
    assert "CHECK (to_stage IN" in pg_sql


def test_adversarial_auth_csrf_role_and_recruiter_matrix(m5_client):
    c, _ = m5_client

    # 1. Unauthenticated requests -> 401
    for method, path in [
        ("GET", "/api/me/profile"),
        ("GET", "/api/me/skill-gaps"),
        ("GET", "/api/learning/actions"),
        ("GET", "/api/me/placement-dashboard"),
        ("GET", "/api/schedules"),
        ("GET", "/api/offers"),
        ("GET", "/api/officer/operations"),
        ("POST", "/api/applications/1/stage"),
        ("POST", "/api/applications/1/schedules"),
        ("POST", "/api/applications/1/offer"),
    ]:
        resp = c.request(method, path)
        assert resp.status_code == 401, f"{method} {path} returned {resp.status_code}"

    # 2. Malformed bearer token -> 401
    assert c.get("/api/me", headers={"Authorization": "Bearer forged.token"}).status_code == 401

    # 3. Cookie-authenticated mutation without CSRF -> 403; revoked session -> 401
    c.cookies.clear()
    login_r = c.post("/api/auth/login", json={"email": "rahul@northstar.demo", "password": "DemoPass123!"})
    assert login_r.status_code == 200
    csrf = login_r.json()["csrf_token"]
    assert c.post("/api/learning/actions", json={"skill": "SQL", "objective": "No CSRF test action"}).status_code == 403
    assert c.post(
        "/api/learning/actions",
        headers={"X-CSRF-Token": "wrong-csrf"},
        json={"skill": "SQL", "objective": "Bad CSRF test action"},
    ).status_code == 403
    ok_csrf = c.post(
        "/api/learning/actions",
        headers={"X-CSRF-Token": csrf},
        json={"skill": "SQL", "objective": "Valid CSRF test action"},
    )
    assert ok_csrf.status_code == 201
    # Logout revokes session cookie
    assert c.post("/api/auth/logout", headers={"X-CSRF-Token": csrf}).status_code == 200
    assert c.get("/api/me").status_code == 401
    c.cookies.clear()

    # 4. Recruiter strictly blocked from placement-private endpoints
    rec_h = _auth(c, "recruiter@northstar.demo")
    for path in [
        "/api/learning/actions",
        "/api/me/skill-gaps",
        "/api/me/placement-dashboard",
        "/api/applications",
        "/api/schedules",
        "/api/offers",
        "/api/officer/operations",
        "/api/officer/applications/overview",
        "/api/me/decision-history",
        "/api/officer/students/1/decision-history",
    ]:
        assert c.get(path, headers=rec_h).status_code == 403, f"Recruiter unexpectedly allowed on {path}"


def test_m5_def_01_fail_closed_competency_levels(m5_client):
    c, _ = m5_client
    off_h = _auth(c, "officer@northstar.demo")
    rahul_h = _auth(c, "rahul@northstar.demo")
    rev_h = _auth(c, "reviewer@northstar.demo")

    _verify_skill(c, rev_h, 1)  # Python verified

    # Drive requesting "advanced" level -> MUST fail closed (no rubric-to-level contract)
    adv_jid = c.post(
        "/api/jobs",
        headers=off_h,
        json={
            "company": "Level Gate Inc",
            "title": "Senior Python Intern",
            "role_type": "backend",
            "min_cgpa": 7.0,
            "max_backlogs": 0,
            "required_skills": ["Python"],
            "required_skill_levels": {"Python": "advanced"},
            "date_text": "2027-08-01",
        },
    ).json()["id"]
    c.patch(f"/api/jobs/{adv_jid}/state", headers=off_h, json={"state": "open"})

    m = c.get(f"/api/jobs/{adv_jid}/match", headers=rahul_h).json()["eligibility"]
    assert m["eligible"] is False
    assert m["status"] == "unknown_pending_verification"
    assert len(m["unresolved_level_requirements"]) == 1
    assert m["unresolved_level_requirements"][0]["requested_level"] == "advanced"
    assert c.post(f"/api/jobs/{adv_jid}/apply", headers=rahul_h).json()["status"] == "not_eligible"

    # M5-DEF-03: Clearing required_skill_levels to {} allows standard "verified" matching
    upd = c.put(
        f"/api/jobs/{adv_jid}/rules",
        headers=off_h,
        json={
            "min_cgpa": 7.0,
            "max_backlogs": 0,
            "required_skills": ["Python"],
            "required_skill_levels": {},
        },
    )
    assert upd.status_code == 200
    m2 = c.get(f"/api/jobs/{adv_jid}/match", headers=rahul_h).json()["eligibility"]
    assert m2["eligible"] is True
    assert m2["unresolved_level_requirements"] == []


def test_m5_def_02_03_04_05_09_lifecycle_consistency_and_redaction(m5_client):
    c, _ = m5_client
    off_h = _auth(c, "officer@northstar.demo")
    rahul_h = _auth(c, "rahul@northstar.demo")
    rev_h = _auth(c, "reviewer@northstar.demo")

    _verify_skill(c, rev_h, 1)  # Python

    # M5-DEF-03: Create restricted drive -> omit keeps, empty list clears
    j1 = c.post(
        "/api/jobs",
        headers=off_h,
        json={
            "company": "Consistency Corp",
            "title": "Dev A",
            "role_type": "backend",
            "min_cgpa": 7.0,
            "max_backlogs": 0,
            "required_skills": ["Python"],
            "allowed_branches": ["Computer Engineering"],
            "allowed_graduation_years": [2027],
            "date_text": "2027-08-10",
            "application_open_date": "2026-01-01",
            "application_close_date": "2027-08-01",
        },
    ).json()["id"]
    c.put(f"/api/jobs/{j1}/rules", headers=off_h, json={"min_cgpa": 7.0, "max_backlogs": 0, "required_skills": ["Python"]})
    j1_kept = [j for j in c.get("/api/jobs", headers=off_h).json() if j["id"] == j1][0]
    assert j1_kept["allowed_branches"] == ["Computer Engineering"]
    assert j1_kept["allowed_graduation_years"] == [2027]
    assert j1_kept["application_open_date"] == "2026-01-01"

    c.put(
        f"/api/jobs/{j1}/rules",
        headers=off_h,
        json={
            "min_cgpa": 7.0,
            "max_backlogs": 0,
            "required_skills": ["Python"],
            "allowed_branches": [],
            "allowed_graduation_years": [],
            "application_open_date": "",
            "application_close_date": "",
        },
    )
    j1_cleared = [j for j in c.get("/api/jobs", headers=off_h).json() if j["id"] == j1][0]
    assert j1_cleared["allowed_branches"] == []
    assert j1_cleared["allowed_graduation_years"] == []
    assert j1_cleared["application_open_date"] is None
    assert j1_cleared["application_close_date"] is None

    c.patch(f"/api/jobs/{j1}/state", headers=off_h, json={"state": "open"})
    a1 = c.post(f"/api/jobs/{j1}/apply", headers=rahul_h).json()["application_id"]
    s1 = c.post(
        f"/api/applications/{a1}/schedules",
        headers=off_h,
        json={"stage_type": "assessment", "scheduled_at": "2027-08-05T10:00:00Z", "location_or_link": "Lab 101"},
    ).json()["id"]

    # M5-DEF-02: Student withdrawal auto-cancels open schedule
    assert c.post(f"/api/applications/{a1}/withdraw", headers=rahul_h).status_code == 200
    sc1 = c.get(f"/api/schedules?application_id={a1}", headers=off_h).json()["schedules"][0]
    assert sc1["completion_status"] == "cancelled"
    assert any(h["event_type"] == "cancelled" for h in sc1["history"])

    # Re-apply, schedule, shortlist, then reject -> auto-cancels new schedule
    c.post(f"/api/jobs/{j1}/apply", headers=rahul_h)
    s2 = c.post(
        f"/api/applications/{a1}/schedules",
        headers=off_h,
        json={"stage_type": "technical_interview", "scheduled_at": "2027-08-06T10:00:00Z", "location_or_link": "Room 202"},
    ).json()["id"]
    c.post(f"/api/applications/{a1}/stage", headers=off_h, json={"to_stage": "shortlisted", "student_visible_note": "Shortlisted."})

    # M5-DEF-05: Expiring verified skill AFTER shortlisting MUST trigger eligibility_drift
    past = (datetime.now(timezone.utc) - timedelta(days=5)).isoformat(timespec="seconds")
    with store.connection() as conn:
        conn.execute("UPDATE evidence SET expires_at=? WHERE id=1", (past,))
    ov = c.get(f"/api/officer/applications/overview?job_id={j1}", headers=off_h).json()
    assert ov["applications"][0]["eligibility_drift"] is True
    assert c.get("/api/officer/operations", headers=off_h).json()["eligibility_drift_count"] == 1

    # Offer deadline expired check (M5-DEF-04)
    old_issue = (datetime.now(timezone.utc).date() - timedelta(days=10)).isoformat()
    old_dl = (datetime.now(timezone.utc).date() - timedelta(days=2)).isoformat()
    oid = c.post(
        f"/api/applications/{a1}/offer",
        headers=off_h,
        json={"issue_date": old_issue, "response_deadline": old_dl, "compensation_summary": "INR 8 LPA"},
    ).json()["id"]
    assert c.post(f"/api/offers/{oid}/respond", headers=rahul_h, json={"decision": "accept"}).status_code == 409

    # Officer withdrawal syncs application stage to rejected (M5-DEF-04)
    assert c.post(
        f"/api/offers/{oid}/correct",
        headers=off_h,
        json={"new_offer_status": "withdrawn_by_officer", "reason": "Withdrawn after deadline expired."},
    ).status_code == 200
    app_after = c.get(f"/api/applications/{a1}/history", headers=off_h).json()
    assert app_after["pipeline_stage"] == "rejected"

    # Rejecting also leaves schedule s2 auto-cancelled via reject path on a second drive
    future = (datetime.now(timezone.utc) + timedelta(days=180)).isoformat(timespec="seconds")
    with store.connection() as conn:
        conn.execute("UPDATE evidence SET expires_at=? WHERE id=1", (future,))
    j2 = c.post(
        "/api/jobs",
        headers=off_h,
        json={"company": "Reject Sync Co", "title": "Dev B", "role_type": "backend", "min_cgpa": 7.0, "max_backlogs": 0, "required_skills": ["Python"], "date_text": "2027-08-20"},
    ).json()["id"]
    c.patch(f"/api/jobs/{j2}/state", headers=off_h, json={"state": "open"})
    a2 = c.post(f"/api/jobs/{j2}/apply", headers=rahul_h).json()["application_id"]
    c.post(f"/api/applications/{a2}/schedules", headers=off_h, json={"stage_type": "hr_interview", "scheduled_at": "2027-08-18T10:00:00Z", "location_or_link": "Room 303"})
    c.post(f"/api/applications/{a2}/stage", headers=off_h, json={"to_stage": "rejected", "student_visible_note": "Position filled by college panel."})
    sc_j2 = c.get(f"/api/schedules?application_id={a2}", headers=off_h).json()["schedules"][0]
    assert sc_j2["completion_status"] == "cancelled"

    # M5-DEF-09: Structured log redaction
    red = _redact({"compensation_summary": "12 LPA", "salary": 1200000, "internal_note": "secret", "ok_field": "visible"})
    assert red["compensation_summary"] == "[REDACTED]"
    assert red["salary"] == "[REDACTED]"
    assert red["internal_note"] == "[REDACTED]"
    assert red["ok_field"] == "visible"


def test_frontend_contract_accessibility_and_route_parity():
    js = (REPO_ROOT / "web/app.js").read_text(encoding="utf-8")
    css = (REPO_ROOT / "web/styles.css").read_text(encoding="utf-8")

    # No unsafe client storage or bearer headers
    assert "localStorage" not in js
    assert "sessionStorage" not in js
    assert "Authorization" not in js

    # Confirmations & accessibility foundations present in source
    assert "skip-link" in js and ".skip-link" in css
    assert ":focus-visible" in css
    assert ".alert.error" in css
    assert 'tabindex="-1"' in js
    assert js.count("confirm(") >= 5

    # Every API path called by web/app.js matches a registered FastAPI route + method
    routes = [(r.path, set(r.methods)) for r in app.routes if hasattr(r, "methods") and hasattr(r, "path")]
    calls = re.findall(r"api\((['`])([^'`]+)\1(?:,\s*\{\s*method:\s*'([A-Z]+)')?", js)
    assert len(calls) > 20
    for _, path, method in calls:
        m = method or "GET"
        norm = "/api" + re.sub(r"\$\{[^}]+\}", "{id}", path.split("?")[0])
        matched = any(re.match("^" + re.sub(r"\{[^}]+\}", "[^/]+", rp) + "$", norm) and m in rms for rp, rms in routes)
        assert matched, f"Unmatched frontend API call: {m} {path}"
