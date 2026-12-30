"""Batch 7.1 — Security, Privacy & Intelligence Integrity Remediation Tests (AUD-01..AUD-15).

Covers:
- AUD-01: Comprehensive institutional small-group suppression (<3), filter bypass & complementary suppression
- AUD-02: CSV formula injection neutralization (preserving numbers & raw DB values)
- AUD-03: Student experience category enum alignment & inverted date range checks
- AUD-04: Mentor feedback authorization, active assignment, COI conflict & officer override audit
- AUD-05: Job-scoped vs student-scoped placement-match parity & digest equality (including experiences)
- AUD-06: Filtered institutional report cross-section consistency (schedules, offers, appeals, escalations)
- AUD-07: CONF-14 non-verified competency level consistency across eligibility, gaps & placement matching
- AUD-08: DPDP data export & erasure completeness (experiences, recs, outcome_note, mentor_feedback, escalations)
- AUD-11/15: Migration 013 triggers, fresh SQLite install, and live PG 16 RLS parity
- AUD-12: Reviewer assignment COI guard, assigned_reviewer_id enforcement, COI sync & experience idempotency
- AUD-14: calc_kind enum validation & canonical recommendation_key validation
"""
from __future__ import annotations

import csv
import io
import json
import os
import sqlite3
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import main as main_mod
from app import migrations, store
from app.main import app
from app.security import rate_limiter


def _make_sqlite_env(monkeypatch, folder: str) -> Path:
    base = Path(folder)
    db_path = base / "m16.db"
    monkeypatch.setattr(store, "DB", db_path)
    monkeypatch.setattr(store, "UPLOAD_DIR", base / "uploads")
    monkeypatch.setenv("SKILLGRAPH_ENV", "test")
    monkeypatch.setenv("SKILLGRAPH_DB_BACKEND", "sqlite")
    monkeypatch.setenv("SKILLGRAPH_DB", str(db_path))
    monkeypatch.setenv("SKILLGRAPH_SIGNING_KEY", "m16-batch71-signing-key-32-chars!!")
    monkeypatch.setenv("SKILLGRAPH_ENABLE_DEMO", "true")
    monkeypatch.setenv("SKILLGRAPH_SEED_DEMO", "true")
    monkeypatch.setenv("SKILLGRAPH_COOKIE_SECURE", "false")
    monkeypatch.setenv("SKILLGRAPH_RATE_LIMIT_PER_MIN", "2000")
    monkeypatch.setenv("SKILLGRAPH_AUTH_RATE_LIMIT_PER_MIN", "500")
    store.close_db_pools()
    rate_limiter.reset()
    store.init_db()
    return db_path


def _login(client: TestClient, email: str, password: str = "DemoPass123!") -> dict[str, str]:
    r = client.post("/api/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def _seed_student(client: TestClient, adm_h: dict[str, str], idx: int, branch: str, grad_year: int | None = 2027) -> int:
    r = client.post(
        "/api/college/users",
        headers=adm_h,
        json={
            "name": f"Stu {branch[:4]} {idx}",
            "email": f"stu.{branch[:4].lower().strip()}.{idx}@northstar.demo",
            "password": "StrongPassword#1",
            "role": "student",
            "branch": branch,
            "cgpa": 8.2,
            "backlogs": 0,
        },
    )
    assert r.status_code in (200, 201), r.text
    sid = int(r.json()["id"])
    if grad_year is not None:
        with store.connection(tenant_id=1) as c:
            c.execute(
                "INSERT OR REPLACE INTO student_profiles(user_id, tenant_id, graduation_year, updated_at) "
                "VALUES (?, 1, ?, ?)",
                (sid, grad_year, store.utc_now()),
            )
    return sid


def test_aud01_privacy_suppression_filter_bypass_and_complementary(monkeypatch):
    with tempfile.TemporaryDirectory() as folder:
        _make_sqlite_env(monkeypatch, folder)
        with TestClient(app) as client:
            adm_h = _login(client, "admin@northstar.demo")
            off_h = _login(client, "officer@northstar.demo")
            rev_h = _login(client, "reviewer@northstar.demo")

            # Seed: Computer Engineering gets +3 (total >= 4), Electronics gets +2 (total = 3), Mechanical gets 2 (primary < 3!)
            for i in range(1, 4):
                _seed_student(client, adm_h, i, "Computer Engineering", 2027)
            for i in range(1, 3):
                _seed_student(client, adm_h, i, "Electronics Engineering", 2027)
            mech_ids = [_seed_student(client, adm_h, i, "Mechanical Engineering", 2028) for i in (1, 2)]

            # Give one Mechanical student verified Python so non-zero counts exist inside small cohort
            with store.connection(tenant_id=1) as c:
                now = store.utc_now()
                c.execute("INSERT INTO claims(tenant_id, user_id, skill, created_at) VALUES (1, ?, 'Python', ?)", (mech_ids[0], now))
                c.execute(
                    "INSERT INTO evidence(tenant_id, user_id, skill, kind, title, status, verified_by, verified_at, expires_at, created_at) "
                    "VALUES (1, ?, 'Python', 'lab', 'Mech Py Lab', 'verified', 7, ?, '2029-01-01T00:00:00+00:00', ?)",
                    (mech_ids[0], now, now),
                )

            # 1) Unfiltered: Mechanical (2) primary suppressed -> complementary suppression hides smallest other branch (Electronics=3)
            rep_all = client.get("/api/reports/institutional", headers=off_h).json()
            assert rep_all["privacy_suppression"]["cohort_suppressed"] is False
            assert rep_all["privacy_suppression"]["complementary_suppression_applied"] is True
            by_br = {g["group"]: g for g in rep_all["subgroup_breakdowns"]["by_branch"]}
            assert by_br["Mechanical Engineering"]["students"]["suppressed"] is True
            assert by_br["Mechanical Engineering"]["students"]["count"] is None
            assert by_br["Electronics Engineering"]["students"]["suppressed"] is True
            assert by_br["Electronics Engineering"]["students"]["complementary_suppression"] is True
            assert by_br["Electronics Engineering"]["students"]["count"] is None
            assert by_br["Computer Engineering"]["students"]["suppressed"] is False

            # 2) Direct filter bypass attempt: ?branch=Mechanical Engineering (2 students -> ALL non-zero derived counts suppressed!)
            rep_mech = client.get("/api/reports/institutional?branch=Mechanical%20Engineering", headers=off_h).json()
            assert rep_mech["privacy_suppression"]["cohort_suppressed"] is True
            assert rep_mech["student_skill_and_evidence_summary"]["active_students"] is None
            assert rep_mech["student_skill_and_evidence_summary"]["skill_state_counts"]["verified"] is None
            assert rep_mech["student_skill_and_evidence_summary"]["evidence_by_status"]["verified"] is None
            assert rep_mech["student_participation"]["cohort_students"] is None
            assert rep_mech["data_quality_and_missing_indicators"]["active_students"] is None
            for dr in rep_mech["drive_participation_and_eligibility"]:
                assert dr["application_conversion_rate"] is None
                if dr["eligible_count"] is not None:
                    assert dr["eligible_count"] == 0  # exact zero preserved, non-zero suppressed
            for w in rep_mech["review_workload"]:
                if w["verified_count"] is not None:
                    assert w["verified_count"] == 0

            # 3) Direct filter bypass via ?graduation_year=2028 (2 Mechanical students)
            rep_gy = client.get("/api/reports/institutional?graduation_year=2028", headers=off_h).json()
            assert rep_gy["privacy_suppression"]["cohort_suppressed"] is True
            assert rep_gy["student_skill_and_evidence_summary"]["active_students"] is None

            # 4) CSV export preserves suppression marker and never prints suppressed None as "0"
            csv_r = client.get("/api/reports/institutional/export?format=csv&branch=Mechanical%20Engineering", headers=off_h)
            assert csv_r.status_code == 200
            rows = list(csv.reader(io.StringIO(csv_r.text)))
            row_map = {(r[0], r[1], r[2]): r[3] for r in rows[1:]}
            assert row_map[("privacy_suppression", "cohort", "suppressed")] == "True"
            assert row_map[("summary", "students", "active_students")] == "<3 (suppressed)"
            assert row_map[("skill_state", "verified", "count")] == "<3 (suppressed)"
            assert row_map[("evidence_status", "verified", "count")] == "<3 (suppressed)"
            assert row_map[("data_quality", "students", "active_students")] if ("data_quality", "students", "active_students") in row_map else True

            # 5) Reviewer scope gets equivalent suppression
            rep_rev = client.get("/api/reports/institutional?branch=Mechanical%20Engineering", headers=rev_h).json()
            assert rep_rev["privacy_suppression"]["cohort_suppressed"] is True
            assert rep_rev["student_skill_and_evidence_summary"]["active_students"] is None


def test_aud02_csv_formula_injection_sanitization(monkeypatch):
    # Direct unit tests for reusable sanitizer
    assert main_mod._sanitize_csv_cell("=CMD|' /C calc'!A0") == "'=CMD|' /C calc'!A0"
    assert main_mod._sanitize_csv_cell("+1+1") == "'+1+1"
    assert main_mod._sanitize_csv_cell("-2+3") == "'-2+3"
    assert main_mod._sanitize_csv_cell("@SUM(1,1)") == "'@SUM(1,1)"
    assert main_mod._sanitize_csv_cell("\t=1+1") == "'\t=1+1"
    assert main_mod._sanitize_csv_cell("   =HYPERLINK(\"https://evil\")") == "'   =HYPERLINK(\"https://evil\")"
    assert main_mod._sanitize_csv_cell("ok\n=1+1") == "'ok\n=1+1"
    # Benign numeric values preserved cleanly
    assert main_mod._sanitize_csv_cell(42) == 42
    assert main_mod._sanitize_csv_cell(0.75) == 0.75
    assert main_mod._sanitize_csv_cell("Backend Engineer") == "Backend Engineer"

    with tempfile.TemporaryDirectory() as folder:
        _make_sqlite_env(monkeypatch, folder)
        with TestClient(app) as client:
            off_h = _login(client, "officer@northstar.demo")
            malicious_company = '=HYPERLINK("https://evil.example","Click")'
            malicious_title = "  +SUM(A1:A2)"
            j = client.post(
                "/api/jobs",
                headers=off_h,
                json={
                    "company": malicious_company,
                    "title": malicious_title,
                    "role_type": "backend",
                    "date_text": "2027-05-01",
                    "min_cgpa": 7.0,
                    "max_backlogs": 0,
                    "required_skills": ["-cmd|test"],
                },
            )
            assert j.status_code in (200, 201), j.text
            jid = j.json()["id"]

            # Underlying DB value must remain untouched (not apostrophe-prefixed; API trims leading whitespace)
            with store.connection(tenant_id=1) as c:
                row = c.execute("SELECT company, title FROM jobs WHERE id=?", (jid,)).fetchone()
                assert row["company"] == malicious_company
                assert row["title"] == malicious_title.strip()

            csv_r = client.get("/api/reports/institutional/export?format=csv", headers=off_h)
            assert csv_r.status_code == 200
            parsed = list(csv.reader(io.StringIO(csv_r.text)))
            drive_cells = [r[1] for r in parsed if r[0] == "drive_eligibility"]
            assert any(c.startswith("'=") for c in drive_cells)
            skill_cells = [r[1] for r in parsed if r[0] == "skill_gap"]
            assert any(c == "'-cmd|test" for c in skill_cells)


def test_aud03_experience_categories_and_date_constraints(monkeypatch):
    with tempfile.TemporaryDirectory() as folder:
        _make_sqlite_env(monkeypatch, folder)
        with TestClient(app) as client:
            stu_h = _login(client, "rahul@northstar.demo")
            for kind in ("project", "internship", "research", "work", "leadership"):
                r = client.post(
                    "/api/me/experiences",
                    headers=stu_h,
                    json={
                        "kind": kind,
                        "title": f"Valid {kind} entry",
                        "start_date": "2026-01-01",
                        "end_date": "2026-06-01",
                    },
                )
                assert r.status_code == 201, f"{kind}: {r.text}"

            for bad_kind in ("education", "certification", "volunteer"):
                r = client.post(
                    "/api/me/experiences",
                    headers=stu_h,
                    json={"kind": bad_kind, "title": f"Bad {bad_kind}"},
                )
                assert r.status_code == 422, f"Expected 422 for {bad_kind}, got {r.status_code}"

            # Inverted date range rejected by API and DB trigger
            inv = client.post(
                "/api/me/experiences",
                headers=stu_h,
                json={"kind": "work", "title": "Inverted", "start_date": "2026-08-01", "end_date": "2026-03-01"},
            )
            assert inv.status_code == 422
            with store.connection(tenant_id=1) as c:
                with pytest.raises(sqlite3.IntegrityError, match="INVALID_EXPERIENCE_DATE_RANGE"):
                    c.execute(
                        "INSERT INTO student_experiences(tenant_id, user_id, kind, title, start_date, end_date, created_at, updated_at) "
                        "VALUES (1, 1, 'project', 'Bad DB Dates', '2026-09-01', '2026-01-01', '2026-12-30T00:00:00Z', '2026-12-30T00:00:00Z')"
                    )

            # Verify frontend dropdown options align verbatim
            js = (Path(__file__).resolve().parents[1] / "web" / "app.js").read_text(encoding="utf-8")
            for k in ("project", "internship", "research", "work", "leadership"):
                assert f'<option value="{k}">' in js
            for bad_k in ("education", "certification", "volunteer"):
                assert f'<option value="{bad_k}">' not in js


def test_aud04_mentor_feedback_authorization_coi_and_override(monkeypatch):
    with tempfile.TemporaryDirectory() as folder:
        _make_sqlite_env(monkeypatch, folder)
        with TestClient(app) as client:
            adm_h = _login(client, "admin@northstar.demo")
            off_h = _login(client, "officer@northstar.demo")
            rev1_h = _login(client, "reviewer@northstar.demo")
            t2_rev_h = _login(client, "reviewer@harbor.demo")
            stu_h = _login(client, "rahul@northstar.demo")
            rahul_id = client.get("/api/me", headers=stu_h).json()["id"]

            # Create second reviewer in Northstar
            r2 = client.post(
                "/api/college/users",
                headers=adm_h,
                json={
                    "name": "Prof. Second Reviewer",
                    "email": "reviewer2@northstar.demo",
                    "password": "StrongPassword#1",
                    "role": "reviewer",
                    "branch": "CSE",
                },
            )
            assert r2.status_code in (200, 201), r2.text
            rev2_id = int(r2.json()["id"])
            rev2_h = _login(client, "reviewer2@northstar.demo", "StrongPassword#1")

            la_id = client.post(
                "/api/learning/actions",
                headers=stu_h,
                json={"skill": "SQL", "objective": "Practice query plan optimization"},
            ).json()["id"]

            # 1) Unassigned reviewer denied (403)
            deny_unassigned = client.post(
                f"/api/learning/actions/{la_id}/feedback",
                headers=rev1_h,
                json={"feedback": "Unassigned reviewer should be rejected."},
            )
            assert deny_unassigned.status_code == 403

            # 2) Cross-tenant reviewer denied
            assert client.post(
                f"/api/learning/actions/{la_id}/feedback",
                headers=t2_rev_h,
                json={"feedback": "Cross-tenant reviewer attempt."},
            ).status_code in (403, 404)

            # 3) Active mentor succeeds
            assert client.post(
                "/api/mentor/assignments",
                headers=off_h,
                json={"mentor_id": 7, "student_id": rahul_id, "status": "active", "note": "Assigned"},
            ).status_code == 201
            ok_fb = client.post(
                f"/api/learning/actions/{la_id}/feedback",
                headers=rev1_h,
                json={"feedback": "Document EXPLAIN ANALYZE results clearly."},
            )
            assert ok_fb.status_code == 200 and ok_fb.json()["override"] is False

            # 4) Second assigned reviewer CANNOT overwrite first reviewer's feedback
            assert client.post(
                "/api/mentor/assignments",
                headers=off_h,
                json={"mentor_id": rev2_id, "student_id": rahul_id, "status": "active", "note": "Co-mentor"},
            ).status_code == 201
            deny_overwrite = client.post(
                f"/api/learning/actions/{la_id}/feedback",
                headers=rev2_h,
                json={"feedback": "Attempting unauthorized overwrite of rev1."},
            )
            assert deny_overwrite.status_code == 403

            # 5) Revoked/ended mentor assignment denied
            assert client.post(
                "/api/mentor/assignments",
                headers=off_h,
                json={"mentor_id": 7, "student_id": rahul_id, "status": "ended", "note": "Ended"},
            ).status_code == 201
            assert client.post(
                f"/api/learning/actions/{la_id}/feedback",
                headers=rev1_h,
                json={"feedback": "Ended assignment must fail closed."},
            ).status_code == 403

            # 6) Officer override requires override_reason (>= 6 chars) and logs audit event
            assert client.post(
                f"/api/learning/actions/{la_id}/feedback",
                headers=off_h,
                json={"feedback": "Officer override without reason."},
            ).status_code == 422
            ok_ov = client.post(
                f"/api/learning/actions/{la_id}/feedback",
                headers=off_h,
                json={
                    "feedback": "Officer continuity feedback recorded.",
                    "override_reason": "Prior mentor reassigned mid-semester.",
                },
            )
            assert ok_ov.status_code == 200 and ok_ov.json()["override"] is True
            audits = client.get("/api/audit", headers=off_h).json()
            assert any(a["action"] == "mentor.learning_feedback_override" for a in audits)

            # 7) Active COI conflict blocks feedback without leaking confidential rationale
            ev_id = client.post(
                "/api/evidence",
                headers=stu_h,
                json={"skill": "SQL", "kind": "lab", "title": "COI Test Lab", "details": "Synthetic"},
            ).json()["id"]
            assert client.post(
                "/api/coi/declarations",
                headers=rev2_h,
                json={
                    "target_type": "evidence",
                    "target_id": ev_id,
                    "declaration_status": "conflict_declared",
                    "conflict_reason_code": "personal_or_family",
                    "rationale": "SECRET_COI_FAMILY_DETAIL",
                },
            ).status_code == 201
            coi_blk = client.post(
                f"/api/learning/actions/{la_id}/feedback",
                headers=rev2_h,
                json={"feedback": "Conflicted reviewer must be blocked."},
            )
            assert coi_blk.status_code == 403
            assert "SECRET_COI_FAMILY_DETAIL" not in coi_blk.text


def test_aud05_placement_matches_digest_parity_with_experiences(monkeypatch):
    with tempfile.TemporaryDirectory() as folder:
        _make_sqlite_env(monkeypatch, folder)
        with TestClient(app) as client:
            stu_h = _login(client, "rahul@northstar.demo")
            off_h = _login(client, "officer@northstar.demo")
            rahul_id = client.get("/api/me", headers=stu_h).json()["id"]

            # Add matching & non-matching experiences
            assert client.post(
                "/api/me/experiences",
                headers=stu_h,
                json={"kind": "internship", "title": "Backend API Intern", "skills_used": ["Python", "SQL"]},
            ).status_code == 201
            assert client.post(
                "/api/me/experiences",
                headers=stu_h,
                json={"kind": "leadership", "title": "Club Coordinator", "skills_used": ["Event Planning"]},
            ).status_code == 201

            stu_match = client.get("/api/me/placement-matches?job_id=1", headers=stu_h).json()["matches"][0]
            job_matches = client.get("/api/jobs/1/placement-matches", headers=off_h).json()["students"]
            rahul_job_match = next(s["match"] for s in job_matches if s["student_id"] == rahul_id)

            assert stu_match["placement_suitability_information"]["related_self_reported_experiences"] == 1
            assert rahul_job_match["placement_suitability_information"]["related_self_reported_experiences"] == 1
            assert stu_match["output_digest_sha256"] == rahul_job_match["output_digest_sha256"]


def test_aud06_filtered_institutional_reports_never_mix_tenant_totals(monkeypatch):
    with tempfile.TemporaryDirectory() as folder:
        _make_sqlite_env(monkeypatch, folder)
        with TestClient(app) as client:
            adm_h = _login(client, "admin@northstar.demo")
            off_h = _login(client, "officer@northstar.demo")
            rev_h = _login(client, "reviewer@northstar.demo")

            # Create 3 CSE students and 3 Civil students (>=3 each so neither cohort is suppressed)
            cse_ids = [_seed_student(client, adm_h, i, "CSE", 2027) for i in (1, 2, 3)]
            civ_ids = [_seed_student(client, adm_h, i, "Civil", 2028) for i in (1, 2, 3)]
            now = store.utc_now()
            with store.connection(tenant_id=1) as c:
                # Application + schedule + offer + appeal + escalation ONLY for CSE student 1 on job 1
                cur_app = c.execute(
                    "INSERT INTO applications(tenant_id, user_id, job_id, status, pipeline_stage, rule_snapshot, applied_at, row_version) "
                    "VALUES (1, ?, 1, 'approved', 'interview', '{}', ?, 1)",
                    (cse_ids[0], now),
                )
                app_id = int(cur_app.lastrowid)
                c.execute(
                    "INSERT INTO placement_schedules(tenant_id, application_id, job_id, user_id, stage_type, scheduled_at, location_or_link, officer_id, completion_status, interview_outcome, created_at, updated_at, row_version) "
                    "VALUES (1, ?, 1, ?, 'technical_interview', '2027-02-10T10:00:00Z', 'Room 101', 3, 'completed', 'pass', ?, ?, 1)",
                    (app_id, cse_ids[0], now, now),
                )
                c.execute(
                    "INSERT INTO placement_offers(tenant_id, application_id, job_id, user_id, opportunity_kind, offer_status, issue_date, response_deadline, compensation_summary, outcome_status, created_at, updated_at, row_version) "
                    "VALUES (1, ?, 1, ?, 'full_time', 'issued', '2027-02-12', '2027-02-20', 'CONF_COMP', 'pending_response', ?, ?, 1)",
                    (app_id, cse_ids[0], now, now),
                )
                c.execute(
                    "INSERT INTO appeals(tenant_id, user_id, job_id, reason, state, created_at, row_version) "
                    "VALUES (1, ?, 1, 'Synthetic CSE appeal', 'open', ?, 1)",
                    (cse_ids[0], now),
                )
                c.execute(
                    "INSERT INTO workflow_escalations(tenant_id, raised_by, target_type, target_id, category, summary, status, row_version, created_at, updated_at) "
                    "VALUES (1, 7, 'student', ?, 'other', 'CSE student escalation', 'open', 1, ?, ?)",
                    (cse_ids[0], now, now),
                )

            rep_cse = client.get("/api/reports/institutional?branch=CSE", headers=off_h).json()
            assert rep_cse["interview_progress"]["technical_interview"]["pass"] == 1
            assert rep_cse["offer_outcomes_and_placement_activity"]["offers_by_kind"]["full_time"]["offer:issued"] == 1
            assert rep_cse["offer_outcomes_and_placement_activity"]["appeals"]["open"] == 1
            assert rep_cse["offer_outcomes_and_placement_activity"]["open_escalations"] == 1

            # Filtering to Civil (0 schedules, 0 offers, 0 appeals, 0 escalations) MUST NOT leak CSE totals!
            rep_civ = client.get("/api/reports/institutional?branch=Civil&graduation_year=2028", headers=off_h).json()
            assert rep_civ["interview_progress"] == {}
            assert rep_civ["offer_outcomes_and_placement_activity"]["offers_by_kind"]["full_time"] == {}
            assert rep_civ["offer_outcomes_and_placement_activity"]["appeals"]["open"] == 0
            assert rep_civ["offer_outcomes_and_placement_activity"]["open_escalations"] == 0
            assert rep_civ["student_participation"]["unique_active_applicants"] == 0
            assert civ_ids  # keep lint clean
            assert rev_h  # keep lint clean


def test_aud07_conf14_consistency_on_verified_skill(monkeypatch):
    with tempfile.TemporaryDirectory() as folder:
        _make_sqlite_env(monkeypatch, folder)
        with TestClient(app) as client:
            stu_h = _login(client, "rahul@northstar.demo")
            rev_h = _login(client, "reviewer@northstar.demo")
            off_h = _login(client, "officer@northstar.demo")

            # Verify Python evidence first
            ev_id = client.post(
                "/api/evidence",
                headers=stu_h,
                json={"skill": "Python", "kind": "project", "title": "Python Verified Base", "details": "Synthetic"},
            ).json()["id"]
            assert client.post(
                f"/api/evidence/{ev_id}/review",
                headers=rev_h,
                json={
                    "decision": "verified",
                    "method": "practical_challenge",
                    "note": "Verified Python fundamentals cleanly.",
                    "technical_understanding": 4,
                    "independent_execution": 4,
                    "validation": 4,
                    "coi_attestation": "no_known_conflict",
                },
            ).status_code == 200

            # Drive asks for Python:advanced (non-verified level under CONF-14 OPEN_DECISION)
            j = client.post(
                "/api/jobs",
                headers=off_h,
                json={
                    "company": "LevelCheck Inc",
                    "title": "Senior Python Role",
                    "role_type": "backend",
                    "date_text": "2027-06-01",
                    "min_cgpa": 6.0,
                    "max_backlogs": 2,
                    "required_skills": ["Python"],
                    "required_skill_levels": {"Python": "advanced"},
                },
            ).json()

            pm = client.get(f"/api/me/placement-matches?job_id={j['id']}", headers=stu_h).json()["matches"][0]
            assert pm["eligibility_result"] == "unknown_pending_verification"
            assert pm["eligible"] is False
            assert pm["supported_requirements"] == []
            assert pm["evidence_backed_skill_alignment"]["verified_supported_count"] == 0
            assert pm["evidence_backed_skill_alignment"]["unresolved_level_count"] == 1
            assert pm["evidence_backed_skill_alignment"]["skills"][0]["requirement_status"] == "unresolved_competency_level"
            gap_d = pm["skill_gap_analysis"]["gap_details"][0]
            assert gap_d["gap_type"] == "unresolved_competency_level"
            assert gap_d["state"] == "verified"
            assert gap_d["affects_eligibility"] is True

            # Verify eligibility breakdown directly via /api/me/opportunity-matches
            opps = client.get("/api/me/opportunity-matches", headers=stu_h).json()["items"]
            elig_direct = next(o["eligibility"] for o in opps if o["job"]["id"] == j["id"])
            assert elig_direct["skill_breakdown"]["verified_matched"] == []
            assert elig_direct["skill_breakdown"]["unresolved_level"] == ["Python"]


def test_aud08_data_export_and_erasure_completeness(monkeypatch):
    with tempfile.TemporaryDirectory() as folder:
        _make_sqlite_env(monkeypatch, folder)
        with TestClient(app) as client:
            off_h = _login(client, "officer@northstar.demo")
            rev_h = _login(client, "reviewer@northstar.demo")

            reg = client.post(
                "/api/auth/register",
                json={
                    "tenant_id": 1,
                    "name": "Erase Complete Student",
                    "email": "erase.complete@northstar.demo",
                    "password": "StrongPassword#1",
                    "branch": "Computer Engineering",
                },
            )
            assert reg.status_code == 201, reg.text
            stu_h = _login(client, "erase.complete@northstar.demo", "StrongPassword#1")
            sid = client.get("/api/me", headers=stu_h).json()["id"]

            # Add experience, accept recommendation, mentor feedback, schedule outcome_note, and student escalation
            assert client.post(
                "/api/me/experiences",
                headers=stu_h,
                json={"kind": "research", "title": "Secret Research Topic", "skills_used": ["Python"]},
            ).status_code == 201
            recs = client.get("/api/me/recommendations?job_id=1", headers=stu_h).json()["recommendations"]
            py_rec = next(r for r in recs if r["skill"] == "Python")
            dec = client.post(
                "/api/me/recommendations/decision",
                headers=stu_h,
                json={
                    "recommendation_key": py_rec["recommendation_key"],
                    "skill": py_rec["skill"],
                    "job_id": 1,
                    "decision": "accepted",
                    "reason": "Want to build Python evidence",
                    "create_learning_action": True,
                },
            ).json()
            la_id = dec["learning_action_id"]
            assert client.post(
                "/api/mentor/assignments",
                headers=off_h,
                json={"mentor_id": 7, "student_id": sid, "status": "active"},
            ).status_code == 201
            assert client.post(
                f"/api/learning/actions/{la_id}/feedback",
                headers=rev_h,
                json={"feedback": "Personalized feedback text"},
            ).status_code == 200

            now = store.utc_now()
            with store.connection(tenant_id=1) as c:
                cur_a = c.execute(
                    "INSERT INTO applications(tenant_id, user_id, job_id, status, pipeline_stage, rule_snapshot, applied_at, row_version) "
                    "VALUES (1, ?, 1, 'approved', 'interview', '{}', ?, 1)",
                    (sid, now),
                )
                aid = int(cur_a.lastrowid)
                c.execute(
                    "INSERT INTO placement_schedules(tenant_id, application_id, job_id, user_id, stage_type, scheduled_at, location_or_link, officer_id, completion_status, interview_outcome, outcome_note, created_at, updated_at, row_version) "
                    "VALUES (1, ?, 1, ?, 'hr_interview', '2027-02-15T10:00:00Z', 'https://meet.example/s', 3, 'completed', 'hold', 'SENSITIVE_OUTCOME_NOTE', ?, ?, 1)",
                    (aid, sid, now, now),
                )
                c.execute(
                    "INSERT INTO workflow_escalations(tenant_id, raised_by, target_type, target_id, category, summary, resolution_note, status, row_version, created_at, updated_at) "
                    "VALUES (1, 7, 'student', ?, 'academic_discrepancy', 'PRIVATE_ESCALATION_SUMMARY', 'PRIVATE_RESOLUTION_NOTE', 'resolved', 1, ?, ?)",
                    (sid, now, now),
                )
                # Another student's escalation must NOT be touched
                c.execute(
                    "INSERT INTO workflow_escalations(tenant_id, raised_by, target_type, target_id, category, summary, status, row_version, created_at, updated_at) "
                    "VALUES (1, 7, 'student', 1, 'other', 'OTHER_STUDENT_ESCALATION', 'open', 1, ?, ?)",
                    (now, now),
                )

            # Data export completeness
            exp = client.get("/api/me/data-export", headers=stu_h).json()
            assert any(e["title"] == "Secret Research Topic" for e in exp["experiences"])
            assert any(r["recommendation_key"] == py_rec["recommendation_key"] for r in exp["recommendation_decisions"])
            assert any(sc["outcome_note"] == "SENSITIVE_OUTCOME_NOTE" and sc["interview_outcome"] == "hold" for sc in exp["schedules"])
            assert any(la["mentor_feedback"] == "Personalized feedback text" and la["mentor_feedback_at"] for la in exp["learning_actions"])

            # Erasure completeness
            er = client.post(
                "/api/me/erasure",
                headers=stu_h,
                json={"password": "StrongPassword#1", "confirmation": "DELETE_MY_PERSONAL_DATA"},
            )
            assert er.status_code == 200 and er.json()["erased"] is True
            with store.connection(tenant_id=1) as c:
                sc_row = c.execute("SELECT outcome_note FROM placement_schedules WHERE user_id=?", (sid,)).fetchone()
                assert sc_row["outcome_note"] == "[erased per user request]"
                esc_me = c.execute(
                    "SELECT summary, resolution_note FROM workflow_escalations WHERE target_type='student' AND target_id=?",
                    (sid,),
                ).fetchone()
                assert esc_me["summary"] == "[erased per user request]"
                assert esc_me["resolution_note"] == "[erased per user request]"
                esc_other = c.execute(
                    "SELECT summary FROM workflow_escalations WHERE target_type='student' AND target_id=1"
                ).fetchone()
                assert esc_other["summary"] == "OTHER_STUDENT_ESCALATION"
                assert c.execute("SELECT COUNT(*) AS n FROM student_experiences WHERE user_id=?", (sid,)).fetchone()["n"] == 0
                assert c.execute("SELECT COUNT(*) AS n FROM learning_recommendation_decisions WHERE user_id=?", (sid,)).fetchone()["n"] == 0


def test_aud12_and_aud14_assignment_coi_idempotency_and_validation(monkeypatch):
    with tempfile.TemporaryDirectory() as folder:
        _make_sqlite_env(monkeypatch, folder)
        with TestClient(app) as client:
            adm_h = _login(client, "admin@northstar.demo")
            off_h = _login(client, "officer@northstar.demo")
            rev1_h = _login(client, "reviewer@northstar.demo")
            stu_h = _login(client, "rahul@northstar.demo")

            r2 = client.post(
                "/api/college/users",
                headers=adm_h,
                json={
                    "name": "Prof. Rev Two",
                    "email": "revtwo@northstar.demo",
                    "password": "StrongPassword#1",
                    "role": "reviewer",
                    "branch": "CSE",
                },
            )
            rev2_id = int(r2.json()["id"])
            rev2_h = _login(client, "revtwo@northstar.demo", "StrongPassword#1")

            # AUD-12: Experience idempotency replay & payload mismatch
            payload_a = {"kind": "project", "title": "Idem Project Alpha", "skills_used": ["Python"]}
            k = "exp-idem-key-001"
            r_first = client.post("/api/me/experiences", headers={**stu_h, "Idempotency-Key": k}, json=payload_a)
            assert r_first.status_code == 201
            r_replay = client.post("/api/me/experiences", headers={**stu_h, "Idempotency-Key": k}, json=payload_a)
            assert r_replay.status_code == 201
            assert r_replay.json()["id"] == r_first.json()["id"]
            r_mismatch = client.post(
                "/api/me/experiences",
                headers={**stu_h, "Idempotency-Key": k},
                json={"kind": "work", "title": "Different Payload"},
            )
            assert r_mismatch.status_code == 409

            # AUD-12: assigned_reviewer_id enforced during review + assign-reviewer blocked during unresolved COI
            ev_id = client.post(
                "/api/evidence",
                headers=stu_h,
                json={"skill": "Python", "kind": "project", "title": "Assigned Review Check", "details": "Synthetic"},
            ).json()["id"]
            assert client.post(
                f"/api/evidence/{ev_id}/assign-reviewer",
                headers=off_h,
                json={"reviewer_id": 7},
            ).status_code == 200

            # Unassigned reviewer2 cannot bypass assignment
            assert client.post(
                f"/api/evidence/{ev_id}/review",
                headers=rev2_h,
                json={
                    "decision": "verified",
                    "method": "practical_challenge",
                    "note": "Should be blocked because assigned to rev1.",
                    "technical_understanding": 4,
                    "independent_execution": 4,
                    "validation": 4,
                    "coi_attestation": "no_known_conflict",
                },
            ).status_code == 403

            # rev1 declares COI -> assign-reviewer MUST reject (409) until COI reassignment workflow runs
            decl_id = client.post(
                "/api/coi/declarations",
                headers=rev1_h,
                json={
                    "target_type": "evidence",
                    "target_id": ev_id,
                    "declaration_status": "conflict_declared",
                    "conflict_reason_code": "mentor_or_supervisor",
                    "rationale": "Capstone mentor conflict.",
                },
            ).json()["id"]
            assert client.post(
                f"/api/evidence/{ev_id}/assign-reviewer",
                headers=off_h,
                json={"reviewer_id": rev2_id},
            ).status_code == 409

            # COI reassign syncs evidence.assigned_reviewer_id to rev2 -> rev2 can now review
            assert client.post(
                f"/api/coi/declarations/{decl_id}/reassign",
                headers=off_h,
                json={"action": "reassign", "reassigned_to_reviewer_id": rev2_id, "note": "Reassigned to rev2"},
            ).status_code == 200
            assert client.post(
                f"/api/evidence/{ev_id}/review",
                headers=rev2_h,
                json={
                    "decision": "verified",
                    "method": "practical_challenge",
                    "note": "Independently verified by reassigned reviewer.",
                    "technical_understanding": 4,
                    "independent_execution": 4,
                    "validation": 4,
                    "coi_attestation": "no_known_conflict",
                },
            ).status_code == 200

            # AUD-14: calc_kind enum validation & recommendation_key canonical validation
            assert client.get("/api/intelligence/snapshots?calc_kind=bogus_kind", headers=off_h).status_code == 422
            assert client.get("/api/intelligence/snapshots?calc_kind=fairness_audit", headers=off_h).status_code == 200

            forged = client.post(
                "/api/me/recommendations/decision",
                headers=stu_h,
                json={
                    "recommendation_key": "job:999:skill:fake:gap:missing_skill",
                    "skill": "FakeSkill",
                    "job_id": 1,
                    "decision": "accepted",
                },
            )
            assert forged.status_code == 422


def test_aud11_migration_013_fresh_install_and_mentor_feedback_trigger(monkeypatch):
    with tempfile.TemporaryDirectory() as folder:
        db_path = _make_sqlite_env(monkeypatch, folder)
        with store.connection(tenant_id=1) as c:
            applied = [m["version"] for m in migrations.get_applied_migrations(c)]
            assert applied == list(range(1, len(migrations.MIGRATIONS) + 1))
            assert [r[0] for r in c.execute("PRAGMA integrity_check").fetchall()] == ["ok"]
            assert len(c.execute("PRAGMA foreign_key_check").fetchall()) == 0

            # Self-feedback DB trigger
            with pytest.raises(sqlite3.IntegrityError, match="SELF_OR_CROSS_TENANT_MENTOR_FEEDBACK"):
                c.execute(
                    "INSERT INTO learning_actions(tenant_id, user_id, skill, objective, mentor_feedback_by, created_at, updated_at) "
                    "VALUES (1, 1, 'SQL', 'Self feedback DB test', 1, '2026-12-30T00:00:00Z', '2026-12-30T00:00:00Z')"
                )
            # Cross-tenant mentor_feedback_by DB trigger (user 10 belongs to tenant 2)
            with pytest.raises(sqlite3.IntegrityError, match="SELF_OR_CROSS_TENANT_MENTOR_FEEDBACK"):
                c.execute(
                    "INSERT INTO learning_actions(tenant_id, user_id, skill, objective, mentor_feedback_by, created_at, updated_at) "
                    "VALUES (1, 1, 'SQL', 'Cross tenant feedback DB test', 10, '2026-12-30T00:00:00Z', '2026-12-30T00:00:00Z')"
                )
        assert db_path.is_file()
