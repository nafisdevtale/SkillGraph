"""Batch 6 — End-to-End Product Workflows, Regressions & Live PG 16 RLS Parity Tests."""
from __future__ import annotations

import json
import os
import tempfile
import urllib.request
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import store
from app.main import app
from app.security import rate_limiter


def _make_sqlite_env(monkeypatch, folder: str):
    base = Path(folder)
    monkeypatch.setattr(store, "DB", base / "m14.db")
    monkeypatch.setattr(store, "UPLOAD_DIR", base / "uploads")
    monkeypatch.setenv("SKILLGRAPH_ENV", "test")
    monkeypatch.setenv("SKILLGRAPH_DB_BACKEND", "sqlite")
    monkeypatch.setenv("SKILLGRAPH_DB", str(base / "m14.db"))
    monkeypatch.setenv("SKILLGRAPH_SIGNING_KEY", "m14-e2e-synthetic-signing-key-32chars")
    monkeypatch.setenv("SKILLGRAPH_ENABLE_DEMO", "true")
    monkeypatch.setenv("SKILLGRAPH_SEED_DEMO", "true")
    monkeypatch.setenv("SKILLGRAPH_COOKIE_SECURE", "false")
    monkeypatch.setenv("SKILLGRAPH_RATE_LIMIT_PER_MIN", "600")
    monkeypatch.setenv("SKILLGRAPH_AUTH_RATE_LIMIT_PER_MIN", "300")
    store.close_db_pools()
    rate_limiter.reset()
    store.init_db()


def _login(client: TestClient, email: str, password: str = "DemoPass123!") -> dict[str, str]:
    r = client.post("/api/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def test_journey_a_student_lifecycle_skill_graph_experiences_offer_and_erasure(monkeypatch):
    with tempfile.TemporaryDirectory() as folder:
        _make_sqlite_env(monkeypatch, folder)
        with TestClient(app) as client:
            # Self-register -> unverified academic standing -> unknown_pending_verification
            reg = client.post(
                "/api/auth/register",
                json={
                    "name": "Maya Nair",
                    "email": "maya@northstar.demo",
                    "password": "StrongPassword#1",
                    "tenant_id": 1,
                    "branch": "Computer Engineering",
                },
            )
            assert reg.status_code in (200, 201), reg.text
            stu_h = _login(client, "maya@northstar.demo", "StrongPassword#1")
            off_h = _login(client, "officer@northstar.demo")
            rev_h = _login(client, "reviewer@northstar.demo")

            me_info = client.get("/api/me", headers=stu_h).json()
            sid = me_info["id"]
            assert not me_info["academic_verified"]

            # Update profile with degree_programme and current_semester
            prof_u = client.put(
                "/api/me/profile",
                headers=stu_h,
                json={
                    "roll_number": "CE2027-099",
                    "graduation_year": 2027,
                    "degree_programme": "B.Tech Computer Engineering",
                    "current_semester": 7,
                    "headline": "Backend & Distributed Systems",
                    "bio": "Building deterministic systems with SQL and Python.",
                    "portfolio_url": "https://example.org/maya",
                    "target_roles": ["Backend Engineer"],
                },
            )
            assert prof_u.status_code == 200, prof_u.text
            det = prof_u.json()["profile_details"]
            assert det["degree_programme"] == "B.Tech Computer Engineering"
            assert det["current_semester"] == 7

            # Opportunity matches start as unknown_pending_verification
            m_init = client.get("/api/me/opportunity-matches", headers=stu_h).json()
            assert any(it["eligibility"]["status"] == "unknown_pending_verification" for it in m_init["items"])

            # Claim skill + add/list/delete student_experiences
            assert client.post("/api/skills/claim", headers=stu_h, json={"skill": "Docker"}).status_code == 200
            exp_bad = client.post(
                "/api/me/experiences",
                headers=stu_h,
                json={"kind": "project", "title": "Bad Dates", "start_date": "2026-06-01", "end_date": "2026-01-01"},
            )
            assert exp_bad.status_code == 422

            exp_ok = client.post(
                "/api/me/experiences",
                headers=stu_h,
                json={
                    "kind": "internship",
                    "title": "API Reliability Intern",
                    "organization": "Synthetic Labs",
                    "role_title": "Backend Intern",
                    "start_date": "2026-05-01",
                    "end_date": "2026-07-31",
                    "summary": "Built SQLite and PostgreSQL integration tests.",
                    "skills_used": ["Python", "SQL"],
                    "project_url": "https://example.org/api-intern",
                },
            )
            assert exp_ok.status_code == 201, exp_ok.text
            exp_id = exp_ok.json()["id"]
            exp_del = client.post(
                "/api/me/experiences",
                headers=stu_h,
                json={"kind": "project", "title": "Temp Draft Project"},
            )
            assert exp_del.status_code == 201
            assert client.delete(f"/api/me/experiences/{exp_del.json()['id']}", headers=stu_h).status_code == 200
            assert [e["id"] for e in client.get("/api/me/experiences", headers=stu_h).json()["experiences"]] == [exp_id]

            # Submit Python, SQL & REST APIs evidence, reject SQL, resubmit superseding rejected SQL, verify all three
            ev_py = client.post(
                "/api/evidence",
                headers=stu_h,
                json={"skill": "Python", "kind": "project", "title": "Async Worker Engine", "details": "Tests included."},
            ).json()["id"]
            ev_rest = client.post(
                "/api/evidence",
                headers=stu_h,
                json={"skill": "REST APIs", "kind": "project", "title": "OpenAPI Contract Service", "details": "Integration tests included."},
            ).json()["id"]
            ev_sql_1 = client.post(
                "/api/evidence",
                headers=stu_h,
                json={"skill": "SQL", "kind": "lab", "title": "Initial SQL Lab", "details": "Missing indexing."},
            ).json()["id"]

            r_rej = client.post(
                f"/api/evidence/{ev_sql_1}/review",
                headers=rev_h,
                json={
                    "decision": "rejected",
                    "method": "lab_assessment",
                    "note": "Need composite index rationale and query plan verification.",
                    "technical_understanding": 2,
                    "independent_execution": 2,
                    "validation": 2,
                    "validity_days": 365,
                    "coi_attestation": "no_known_conflict",
                },
            )
            assert r_rej.status_code == 200, r_rej.text

            ev_sql_2 = client.post(
                "/api/evidence",
                headers=stu_h,
                json={
                    "skill": "SQL",
                    "kind": "lab",
                    "title": "Revised SQL Indexing Lab",
                    "details": "Added EXPLAIN ANALYZE checks and composite index.",
                    "supersedes_evidence_id": ev_sql_1,
                },
            ).json()["id"]

            for eid in (ev_py, ev_rest, ev_sql_2):
                r_ver = client.post(
                    f"/api/evidence/{eid}/review",
                    headers=rev_h,
                    json={
                        "decision": "verified",
                        "method": "practical_challenge",
                        "note": "Candidate demonstrated strong hands-on mastery and testing.",
                        "technical_understanding": 4,
                        "independent_execution": 4,
                        "validation": 3,
                        "validity_days": 365,
                        "coi_attestation": "no_known_conflict",
                    },
                )
                assert r_ver.status_code == 200, r_ver.text

            # Skill graph provenance chain includes supersedes edge + verifier name
            sg = client.get("/api/me/skill-graph", headers=stu_h).json()
            assert sg["summary"]["verified"] == 3
            assert any(ed["relation"] == "supersedes" for ed in sg["edges"])
            sql_chain = next(ch for ch in sg["provenance_chains"] if ch["skill"] == "SQL")
            assert sql_chain["state"] == "verified"
            assert any(ev["supersedes_evidence_id"] == ev_sql_1 for ev in sql_chain["evidence_chain"])
            assert any(ev["verifier_name"] == "Prof. Arjun Menon" for ev in sql_chain["evidence_chain"])

            # Verify learning action + mentor feedback later cleared on erasure
            la = client.post(
                "/api/learning/actions",
                headers=stu_h,
                json={"skill": "Docker", "objective": "Build a minimal non-root container image"},
            )
            assert la.status_code in (200, 201), la.text
            la_id = la.json()["id"]
            assert client.post(
                "/api/mentor/assignments",
                headers=off_h,
                json={"mentor_id": 7, "student_id": sid, "status": "active", "note": "Capstone mentoring"},
            ).status_code == 201
            assert client.post(
                f"/api/learning/actions/{la_id}/feedback",
                headers=rev_h,
                json={"feedback": "Verify HEALTHCHECK and non-root USER directive."},
            ).status_code == 200

            # Appeal while academic standing still unverified
            ap = client.post(
                "/api/jobs/1/appeal",
                headers=stu_h,
                json={"reason": "Marksheet submitted to office for academic standing verification."},
            )
            assert ap.status_code in (200, 201), ap.text

            # Officer verifies academics -> student becomes eligible for job 1
            va = client.post(
                f"/api/college/students/{sid}/verify-academics",
                headers=off_h,
                json={"branch": "Computer Engineering", "cgpa": 8.6, "backlogs": 0, "note": "Verified Sem 6 transcript"},
            )
            assert va.status_code == 200, va.text

            # Apply -> officer advances stage -> schedule -> acknowledge -> issue offer -> student responds with If-Match -> officer verifies confirmed_placed
            app_res = client.post("/api/jobs/1/apply", headers=stu_h)
            assert app_res.status_code in (200, 201), app_res.text
            app_id = app_res.json()["application_id"]

            # Ensure officer applications overview includes row_version
            ov = client.get("/api/officer/applications/overview", headers=off_h).json()
            app_row = next(a for a in ov["applications"] if a["id"] == app_id)
            assert app_row["row_version"] == 1

            adv1 = client.post(
                f"/api/applications/{app_id}/stage",
                headers={**off_h, "If-Match": str(app_row["row_version"])},
                json={"to_stage": "shortlisted", "student_visible_note": "Shortlisted for technical round"},
            )
            assert adv1.status_code == 200, adv1.text
            sched = client.post(
                f"/api/applications/{app_id}/schedules",
                headers=off_h,
                json={
                    "stage_type": "technical_interview",
                    "scheduled_at": "2027-02-15T10:00:00Z",
                    "location_or_link": "Lab 204",
                },
            )
            assert sched.status_code in (200, 201), sched.text
            sched_id = sched.json()["id"]
            assert client.post(f"/api/schedules/{sched_id}/acknowledge", headers=stu_h).status_code == 200

            offer_r = client.post(
                f"/api/applications/{app_id}/offer",
                headers=off_h,
                json={
                    "issue_date": "2027-02-20",
                    "response_deadline": "2027-03-01",
                    "compensation_summary": "INR 9 LPA synthetic demo offer",
                },
            )
            assert offer_r.status_code in (200, 201), offer_r.text
            offer_id = offer_r.json()["id"]
            offer_ver = offer_r.json()["row_version"]

            resp_o = client.post(
                f"/api/offers/{offer_id}/respond",
                headers={**stu_h, "If-Match": str(offer_ver)},
                json={"decision": "accept", "note": "Accepted synthetic offer"},
            )
            assert resp_o.status_code == 200, resp_o.text
            ver_o = client.post(
                f"/api/offers/{offer_id}/verify-outcome",
                headers={**off_h, "If-Match": str(resp_o.json()["row_version"])},
                json={"note": "Official offer acceptance verified"},
            )
            assert ver_o.status_code == 200, ver_o.text
            assert ver_o.json()["outcome_status"] == "confirmed_placed"

            # Erasure clears mentor_feedback, deletes student_experiences, and ends mentor_assignments
            erase = client.post(
                "/api/me/erasure",
                headers=stu_h,
                json={"password": "StrongPassword#1", "confirmation": "DELETE_MY_PERSONAL_DATA"},
            )
            assert erase.status_code == 200, erase.text
            with store.connection(tenant_id=1) as c:
                assert c.execute("SELECT COUNT(*) AS n FROM student_experiences WHERE user_id=?", (sid,)).fetchone()["n"] == 0
                la_row = c.execute("SELECT mentor_feedback FROM learning_actions WHERE id=?", (la_id,)).fetchone()
                assert la_row is None
                ma_row = c.execute("SELECT status, note FROM mentor_assignments WHERE student_id=?", (sid,)).fetchone()
                assert ma_row["status"] == "ended" and ma_row["note"] == "[erased]"


def test_journey_b_mentoring_reviewer_assignment_coi_precedence_and_escalations(monkeypatch):
    with tempfile.TemporaryDirectory() as folder:
        _make_sqlite_env(monkeypatch, folder)
        with TestClient(app) as client:
            stu_h = _login(client, "rahul@northstar.demo")
            rev_h = _login(client, "reviewer@northstar.demo")
            off_h = _login(client, "officer@northstar.demo")

            # Rahul's profile -> self-assign blocked
            rahul_id = client.get("/api/me", headers=stu_h).json()["id"]
            ev_id = client.post(
                "/api/evidence",
                headers=stu_h,
                json={"skill": "Docker", "kind": "project", "title": "Compose Stack Demo", "details": "Synthetic project"},
            ).json()["id"]

            assert client.post(
                f"/api/evidence/{ev_id}/assign-reviewer",
                headers=off_h,
                json={"reviewer_id": rahul_id},
            ).status_code == 409

            # Assign to reviewer (id=7) -> shows up in assigned_to_me & kind filter
            asg = client.post(
                f"/api/evidence/{ev_id}/assign-reviewer",
                headers=off_h,
                json={"reviewer_id": 7},
            )
            assert asg.status_code == 200, asg.text
            q_me = client.get("/api/reviews/evidence?status=submitted&kind=project&assigned_to_me=true", headers=rev_h).json()
            assert any(e["id"] == ev_id for e in q_me)
            assert client.get("/api/reviews/evidence?status=submitted&kind=lab&assigned_to_me=true", headers=rev_h).json() == []

            # COI precedence regression:
            # 1) Reviewer declares conflict -> officer reassigns to officer (id=3)
            decl = client.post(
                "/api/coi/declarations",
                headers=rev_h,
                json={
                    "target_type": "evidence",
                    "target_id": ev_id,
                    "declaration_status": "conflict_declared",
                    "conflict_reason_code": "mentor_or_supervisor",
                    "rationale": "Served as capstone project supervisor.",
                },
            )
            assert decl.status_code == 201, decl.text
            decl_id = decl.json()["id"]

            # Conflicted reviewer cannot be assigned to same evidence
            assert client.post(
                f"/api/evidence/{ev_id}/assign-reviewer",
                headers=off_h,
                json={"reviewer_id": 7},
            ).status_code == 409

            re1 = client.post(
                f"/api/coi/declarations/{decl_id}/reassign",
                headers=off_h,
                json={"action": "reassign", "reassigned_to_reviewer_id": 3, "note": "Reassigned to officer"},
            )
            assert re1.status_code == 200, re1.text

            # 2) Officer then declares conflict on the same evidence -> status becomes conflict_declared / reassigned_pending
            decl2 = client.post(
                "/api/coi/declarations",
                headers=off_h,
                json={
                    "target_type": "evidence",
                    "target_id": ev_id,
                    "declaration_status": "conflict_declared",
                    "conflict_reason_code": "department_policy",
                    "rationale": "Department policy requires external assessor.",
                },
            )
            assert decl2.status_code == 201, decl2.text

            # Officer must be blocked by their own newer conflict declaration despite earlier reassigned target=3
            blocked_rev = client.post(
                f"/api/evidence/{ev_id}/review",
                headers=off_h,
                json={
                    "decision": "verified",
                    "method": "practical_challenge",
                    "note": "Should be blocked by newer COI conflict declaration.",
                    "technical_understanding": 4,
                    "independent_execution": 4,
                    "validation": 4,
                    "coi_attestation": "no_known_conflict",
                },
            )
            assert blocked_rev.status_code == 403, blocked_rev.text

            # Mock review history & mentor advisory feedback never verifies skill
            mq = client.get("/api/mock/questions?role=backend", headers=stu_h).json()["questions"]
            mock_sub = client.post(
                "/api/mock/submit",
                headers=stu_h,
                json={
                    "role": "backend",
                    "answers": {q["id"]: q["choices"][0] for q in mq},
                    "interview_reflection": "Explain idempotency keys and database constraints cleanly.",
                },
            ).json()
            assert client.post(
                f"/api/mocks/{mock_sub['id']}/review",
                headers=rev_h,
                json={"readiness_rating": 3, "feedback": "Clear reasoning; add retry backoff examples.", "coi_attestation": "no_known_conflict"},
            ).status_code == 200
            mhist = client.get("/api/mocks/review-history", headers=rev_h).json()["reviews"]
            assert any(r["mock_id"] == mock_sub["id"] for r in mhist)

            # Mentor assignment + advisory feedback
            assert client.post(
                "/api/mentor/assignments",
                headers=off_h,
                json={"mentor_id": 7, "student_id": rahul_id, "status": "active", "note": "Backend track"},
            ).status_code == 201
            assert any(a["student_id"] == rahul_id for a in client.get("/api/mentor/assignments", headers=rev_h).json()["assignments"])
            assert client.get(f"/api/students/{rahul_id}/skill-graph", headers=rev_h).status_code == 200
            assert client.get(f"/api/students/{rahul_id}/experiences", headers=rev_h).status_code == 200
            la_id = client.post(
                "/api/learning/actions",
                headers=stu_h,
                json={"skill": "Docker", "objective": "Containerize synthetic FastAPI service"},
            ).json()["id"]
            fb = client.post(
                f"/api/learning/actions/{la_id}/feedback",
                headers=rev_h,
                json={"feedback": "Use multi-stage builds and pin digest."},
            )
            assert fb.status_code == 200 and fb.json()["advisory_only"] is True
            assert any(a["id"] == la_id and "multi-stage" in a["mentor_feedback"] for a in client.get(f"/api/students/{rahul_id}/learning-actions", headers=rev_h).json()["actions"])
            sg = client.get(f"/api/students/{rahul_id}/skill-graph", headers=rev_h).json()
            docker_node = next(ch for ch in sg["provenance_chains"] if ch["skill"] == "Docker")
            assert docker_node["state"] != "verified"

            # Escalations lifecycle + optimistic concurrency (412 on stale version)
            esc = client.post(
                "/api/escalations",
                headers=rev_h,
                json={"target_type": "evidence", "target_id": ev_id, "category": "coi_conflict", "summary": "Both reviewers conflicted; assign college admin."},
            )
            assert esc.status_code == 201, esc.text
            esc_id = esc.json()["id"]
            assert any(x["id"] == esc_id for x in client.get("/api/escalations", headers=off_h).json()["escalations"])
            up1 = client.patch(
                f"/api/escalations/{esc_id}",
                headers={**off_h, "If-Match": "1"},
                json={"status": "in_review", "resolution_note": "Reviewing available college admin assessors."},
            )
            assert up1.status_code == 200 and up1.json()["row_version"] == 2
            stale = client.patch(
                f"/api/escalations/{esc_id}",
                headers={**off_h, "If-Match": "1"},
                json={"status": "resolved", "resolution_note": "Stale write should fail."},
            )
            assert stale.status_code == 412


def test_journey_c_drives_drift_schedule_outcome_superseded_offer_and_reports(monkeypatch):
    with tempfile.TemporaryDirectory() as folder:
        _make_sqlite_env(monkeypatch, folder)
        with TestClient(app) as client:
            off_h = _login(client, "officer@northstar.demo")
            rev_h = _login(client, "reviewer@northstar.demo")
            stu_h = _login(client, "rahul@northstar.demo")

            # Drive metadata edit + 412 stale version + 409 on closed drive
            j1 = client.get("/api/jobs", headers=off_h).json()[0]
            upd = client.patch(
                f"/api/jobs/{j1['id']}",
                headers={**off_h, "If-Match": str(j1["row_version"])},
                json={"location": "Pune / Hybrid"},
            )
            assert upd.status_code == 200 and upd.json()["location"] == "Pune / Hybrid"
            assert client.patch(
                f"/api/jobs/{j1['id']}",
                headers={**off_h, "If-Match": str(j1["row_version"])},
                json={"location": "Stale City"},
            ).status_code == 412

            roster = client.get(f"/api/jobs/{j1['id']}/eligibility-roster", headers=off_h)
            assert roster.status_code == 200
            assert roster.json()["summary"]["total_students"] >= 1

            # Create a drive with impossible CGPA so conversion rate is null (missing-vs-zero)
            new_j = client.post(
                "/api/jobs",
                headers=off_h,
                json={
                    "company": "ZeroElig Corp",
                    "title": "Honors Researcher",
                    "role_type": "backend",
                    "date_text": "2027-03-10",
                    "min_cgpa": 9.9,
                    "max_backlogs": 0,
                    "required_skills": ["Python"],
                },
            ).json()
            assert client.patch(
                f"/api/jobs/{new_j['id']}/state",
                headers={**off_h, "If-Match": str(new_j.get("row_version", 1))},
                json={"state": "closed"},
            ).status_code == 200
            assert client.patch(
                f"/api/jobs/{new_j['id']}",
                headers=off_h,
                json={"location": "Blocked On Closed"},
            ).status_code == 409

            # Rahul submits & verifies Python + SQL, applies to job 1, then admin lowers CGPA -> drift blocks officer_screening -> assessment
            adm_h = _login(client, "admin@northstar.demo")
            rahul_id = client.get("/api/me", headers=stu_h).json()["id"]
            for sk in ("Python", "SQL", "REST APIs"):
                eid = client.post(
                    "/api/evidence",
                    headers=stu_h,
                    json={"skill": sk, "kind": "project", "title": f"{sk} Proof Project", "details": "Synthetic"},
                ).json()["id"]
                assert client.post(
                    f"/api/evidence/{eid}/review",
                    headers=rev_h,
                    json={
                        "decision": "verified",
                        "method": "practical_challenge",
                        "note": "Solid implementation and automated tests observed.",
                        "technical_understanding": 4,
                        "independent_execution": 4,
                        "validation": 4,
                        "coi_attestation": "no_known_conflict",
                    },
                ).status_code == 200

            app_id = client.post(f"/api/jobs/{j1['id']}/apply", headers=stu_h).json()["application_id"]
            # Officer moves to officer_screening first
            s1 = client.post(
                f"/api/applications/{app_id}/stage",
                headers={**off_h, "If-Match": "1"},
                json={"to_stage": "officer_screening", "student_visible_note": "Initial officer screening", "internal_note": "SECRET_INTERNAL_NOTE"},
            )
            assert s1.status_code == 200, s1.text

            # Schedule & record interview_outcome + outcome_note
            sc_id = client.post(
                f"/api/applications/{app_id}/schedules",
                headers=off_h,
                json={"stage_type": "assessment", "scheduled_at": "2027-02-20T09:00:00Z", "location_or_link": "Hall A"},
            ).json()["id"]
            sc_u = client.patch(
                f"/api/schedules/{sc_id}",
                headers={**off_h, "If-Match": "1"},
                json={"action": "complete", "interview_outcome": "pass", "outcome_note": "Strong SQL optimization"},
            )
            assert sc_u.status_code == 200 and sc_u.json()["interview_outcome"] == "pass"

            # Advance to shortlisted before issuing offer
            s2 = client.post(
                f"/api/applications/{app_id}/stage",
                headers={**off_h, "If-Match": "2"},
                json={"to_stage": "shortlisted", "student_visible_note": "Shortlisted after assessment pass"},
            )
            assert s2.status_code == 200, s2.text

            # Issue offer then supersede -> returns application to approved / final_selection
            off_res = client.post(
                f"/api/applications/{app_id}/offer",
                headers=off_h,
                json={"issue_date": "2027-02-22", "response_deadline": "2027-03-01", "compensation_summary": "SECRET_COMP_12_LPA"},
            )
            assert off_res.status_code in (200, 201), off_res.text
            o_id = off_res.json()["id"]
            o_ver = off_res.json()["row_version"]
            sup = client.post(
                f"/api/offers/{o_id}/correct",
                headers={**off_h, "If-Match": str(o_ver)},
                json={"new_offer_status": "superseded", "reason": "Replacing with updated role band offer letter."},
            )
            assert sup.status_code == 200, sup.text
            ov_after = client.get("/api/officer/applications/overview", headers=off_h).json()
            arow = next(a for a in ov_after["applications"] if a["id"] == app_id)
            assert arow["status"] == "approved" and arow["pipeline_stage"] == "final_selection"

            # Admin lowers Rahul CGPA -> eligibility recalculation creates drift -> officer_screening -> assessment blocked (409)
            app2_job = client.post(
                "/api/jobs",
                headers=off_h,
                json={"company": "DriftCheck Co", "title": "SDE", "role_type": "backend", "date_text": "2027-03-20", "min_cgpa": 7.0, "max_backlogs": 0, "required_skills": ["Python"]},
            ).json()
            app2_id = client.post(f"/api/jobs/{app2_job['id']}/apply", headers=stu_h).json()["application_id"]
            assert client.post(
                f"/api/applications/{app2_id}/stage",
                headers={**off_h, "If-Match": "1"},
                json={"to_stage": "officer_screening", "student_visible_note": "In officer screening"},
            ).status_code == 200

            adm_patch = client.patch(f"/api/college/users/{rahul_id}", headers=adm_h, json={"cgpa": 5.5, "backlogs": 2})
            assert adm_patch.status_code == 200
            drift_block = client.post(
                f"/api/applications/{app2_id}/stage",
                headers={**off_h, "If-Match": "2"},
                json={"to_stage": "assessment", "student_visible_note": "Attempt bypass on drift"},
            )
            assert drift_block.status_code == 409, drift_block.text

            # Institutional reports: officer vs reviewer scope, missing-vs-zero null conversion, privacy exclusions, JSON/CSV export
            rep_off = client.get("/api/reports/institutional", headers=off_h)
            assert rep_off.status_code == 200
            rep_json = rep_off.json()
            zero_dr = next(d for d in rep_json["drive_participation_and_eligibility"] if d["job_id"] == new_j["id"])
            assert zero_dr["eligible_count"] == 0
            assert zero_dr["application_conversion_rate"] is None
            rep_text = json.dumps(rep_json)
            for secret in ("rahul@northstar.demo", "SECRET_INTERNAL_NOTE", "SECRET_COMP_12_LPA"):
                assert secret not in rep_text

            rep_rev = client.get("/api/reports/institutional", headers=rev_h).json()
            assert rep_rev["scope"] == "reviewer_self_and_aggregate"
            assert rep_rev["application_progress"] is None

            exp_json = client.get("/api/reports/institutional/export?format=json", headers=off_h)
            assert exp_json.status_code == 200
            exp_csv = client.get("/api/reports/institutional/export?format=csv", headers=off_h)
            assert exp_csv.status_code == 200 and "text/csv" in exp_csv.headers["content-type"]
            assert "section,name,metric,value" in exp_csv.text
            assert client.get("/api/reports/institutional/export?format=csv", headers=rev_h).status_code == 403


def test_journey_d_missing_vs_zero_github_regression_and_erased_mocks(monkeypatch):
    with tempfile.TemporaryDirectory() as folder:
        _make_sqlite_env(monkeypatch, folder)
        with TestClient(app) as client:
            adm_h = _login(client, "admin@northstar.demo")
            rev_h = _login(client, "reviewer@northstar.demo")
            off_h = _login(client, "officer@northstar.demo")

            # Missing-vs-zero: provisioning student with cgpa=null, backlogs=null leaves academic_verified=False
            prov = client.post(
                "/api/college/users",
                headers=adm_h,
                json={
                    "name": "Blank Academics",
                    "email": "blank@northstar.demo",
                    "password": "StrongPassword#1",
                    "role": "student",
                    "branch": "IT",
                    "cgpa": None,
                    "backlogs": None,
                },
            )
            assert prov.status_code in (200, 201), prov.text
            assert prov.json()["academic_verified"] is False
            blank_id = prov.json()["id"]

            # PATCH /api/college/users/{id} setting CGPA/backlogs recalculates eligibility
            upd = client.patch(f"/api/college/users/{blank_id}", headers=adm_h, json={"cgpa": 8.2, "backlogs": 0})
            assert upd.status_code == 200
            blank_h = _login(client, "blank@northstar.demo", "StrongPassword#1")
            hist = client.get("/api/me/decision-history", headers=blank_h).json()["decisions"]
            assert any(d["trigger_event"] == "academics_verified" for d in hist)

            # POST /api/github/public-repo no longer crashes with TypeError (mocked HTTP, zero network)
            assert client.post("/api/consent", headers=blank_h, json={"github_consent": True, "share_with_recruiters": False}).status_code == 200

            class _FakeResp:
                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    return False

                def read(self, _n=-1):
                    return json.dumps({
                        "full_name": "synthetic/demo-repo",
                        "description": "Synthetic repo metadata",
                        "language": "Python",
                        "stargazers_count": 3,
                        "html_url": "https://github.com/synthetic/demo-repo",
                        "archived": False,
                    }).encode("utf-8")

            class _FakeOpener:
                def open(self, _req, timeout=5):
                    return _FakeResp()

            monkeypatch.setattr(urllib.request, "build_opener", lambda *_a, **_k: _FakeOpener())
            gh = client.post("/api/github/public-repo", headers=blank_h, json={"url": "https://github.com/synthetic/demo-repo"})
            assert gh.status_code in (200, 201), gh.text
            assert gh.json()["status"] == "submitted"

            # Erased student's mock reflection excluded from reviewer pending queue & notifications
            mq = client.get("/api/mock/questions?role=backend", headers=blank_h).json()["questions"]
            m_sub = client.post(
                "/api/mock/submit",
                headers=blank_h,
                json={"role": "backend", "answers": {q["id"]: q["choices"][0] for q in mq}, "interview_reflection": "Will be erased cleanly for regression test."},
            ).json()
            assert any(m["id"] == m_sub["id"] for m in client.get("/api/mocks/pending-reviews", headers=rev_h).json())
            assert client.post("/api/me/erasure", headers=blank_h, json={"password": "StrongPassword#1", "confirmation": "DELETE_MY_PERSONAL_DATA"}).status_code == 200
            assert not any(m["id"] == m_sub["id"] for m in client.get("/api/mocks/pending-reviews", headers=rev_h).json())
            notif_text = json.dumps(client.get("/api/notifications", headers=off_h).json())
            assert "Blank Academics" not in notif_text


def test_journey_e_cross_tenant_isolation_and_live_pg16_rls(monkeypatch):
    with tempfile.TemporaryDirectory() as folder:
        _make_sqlite_env(monkeypatch, folder)
        with TestClient(app) as client:
            t1_stu = _login(client, "rahul@northstar.demo")
            t1_off = _login(client, "officer@northstar.demo")
            t2_off = _login(client, "officer@harbor.demo")
            t2_rev = _login(client, "reviewer@harbor.demo")

            rahul_id = client.get("/api/me", headers=t1_stu).json()["id"]
            ev_id = client.post(
                "/api/evidence",
                headers=t1_stu,
                json={"skill": "SQL", "kind": "project", "title": "Tenant 1 Private SQL", "details": "Isolated"},
            ).json()["id"]
            la_id = client.post(
                "/api/learning/actions",
                headers=t1_stu,
                json={"skill": "SQL", "objective": "Tenant 1 private learning action"},
            ).json()["id"]
            esc_id = client.post(
                "/api/escalations",
                headers=t1_off,
                json={"target_type": "evidence", "target_id": ev_id, "category": "stalled_review", "summary": "Tenant 1 escalation"},
            ).json()["id"]

            # Cross-tenant denials on all new Batch 6 endpoints
            assert client.get(f"/api/students/{rahul_id}/experiences", headers=t2_off).status_code in (403, 404)
            assert client.get(f"/api/students/{rahul_id}/skill-graph", headers=t2_off).status_code in (403, 404)
            assert client.get(f"/api/students/{rahul_id}/learning-actions", headers=t2_rev).status_code in (403, 404)
            assert client.post(f"/api/learning/actions/{la_id}/feedback", headers=t2_rev, json={"feedback": "Cross-tenant denied"}).status_code in (403, 404)
            assert client.post(f"/api/evidence/{ev_id}/assign-reviewer", headers=t2_off, json={"reviewer_id": 10}).status_code in (403, 404)
            assert client.get("/api/jobs/1/eligibility-roster", headers=t2_off).status_code in (403, 404)
            assert client.post("/api/mentor/assignments", headers=t2_off, json={"mentor_id": 10, "student_id": rahul_id}).status_code in (403, 404)
            assert client.patch(f"/api/escalations/{esc_id}", headers=t2_off, json={"status": "resolved", "resolution_note": "Cross-tenant blocked"}).status_code in (403, 404)
            t2_rep = client.get("/api/reports/institutional", headers=t2_off).json()
            assert t2_rep["offer_outcomes_and_placement_activity"]["open_escalations"] == 0

    # Live PostgreSQL 16 verification for all 27 RLS tables + new Batch 6 tables
    dsn = os.environ.get("SKILLGRAPH_TEST_PG_DSN", "").strip()
    if not dsn:
        if os.environ.get("SKILLGRAPH_REQUIRE_LIVE_PG") == "1":
            pytest.fail("SKILLGRAPH_REQUIRE_LIVE_PG=1 but SKILLGRAPH_TEST_PG_DSN is not set")
        pytest.skip("Set SKILLGRAPH_TEST_PG_DSN to run live PostgreSQL Batch 6 RLS check")

    import psycopg

    with psycopg.connect(dsn, autocommit=True) as raw:
        raw.execute("DROP SCHEMA IF EXISTS skillgraph CASCADE")

    with tempfile.TemporaryDirectory() as folder:
        base = Path(folder)
        monkeypatch.setattr(store, "UPLOAD_DIR", base / "uploads")
        monkeypatch.setenv("SKILLGRAPH_ENV", "test")
        monkeypatch.setenv("SKILLGRAPH_SIGNING_KEY", "m14-pg-live-signing-key-32-chars!!")
        monkeypatch.setenv("SKILLGRAPH_DB_BACKEND", "postgres")
        monkeypatch.setenv("SKILLGRAPH_DATABASE_URL", dsn)
        monkeypatch.setenv("SKILLGRAPH_ENABLE_DEMO", "true")
        monkeypatch.setenv("SKILLGRAPH_SEED_DEMO", "true")
        monkeypatch.setenv("SKILLGRAPH_COOKIE_SECURE", "false")
        store.close_db_pools()
        rate_limiter.reset()
        store.init_db()
        try:
            rd = store.check_db_readiness()
            assert rd["rls_active"] is True
            assert rd["rls_tables_verified"] == rd["rls_tables_expected"] == 29

            with store.connection(tenant_id=1) as c1:
                c1.execute(
                    "INSERT INTO student_experiences(tenant_id, user_id, kind, title, created_at, updated_at) VALUES (1, 1, 'project', 'T1 PG Exp', '2027-01-01T00:00:00Z', '2027-01-01T00:00:00Z')"
                )
                c1.execute(
                    "INSERT INTO mentor_assignments(tenant_id, mentor_id, student_id, assigned_by, status, created_at, updated_at) VALUES (1, 7, 1, 3, 'active', '2027-01-01T00:00:00Z', '2027-01-01T00:00:00Z')"
                )
                c1.execute(
                    "INSERT INTO workflow_escalations(tenant_id, raised_by, target_type, target_id, category, summary, status, row_version, created_at, updated_at) VALUES (1, 7, 'student', 1, 'other', 'T1 PG Escalation', 'open', 1, '2027-01-01T00:00:00Z', '2027-01-01T00:00:00Z')"
                )
            with store.connection(tenant_id=2) as c2:
                assert c2.execute("SELECT COUNT(*) AS n FROM student_experiences").fetchone()["n"] == 0
                assert c2.execute("SELECT COUNT(*) AS n FROM mentor_assignments").fetchone()["n"] == 0
                assert c2.execute("SELECT COUNT(*) AS n FROM workflow_escalations").fetchone()["n"] == 0
        finally:
            store.close_db_pools()
            with psycopg.connect(dsn, autocommit=True) as raw:
                raw.execute("DROP SCHEMA IF EXISTS skillgraph CASCADE")
