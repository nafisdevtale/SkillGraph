"""Batch 7 — Product Intelligence, Explainable Skill Graph, Placement Matching,
Fairness/Consistency Audit, Performance (Zero N+1) & Live PG 16 RLS Tests.
"""
from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import intelligence as intel
from app import store
from app.main import app
from app.security import rate_limiter


def _make_sqlite_env(monkeypatch, folder: str) -> Path:
    base = Path(folder)
    db_path = base / "m15.db"
    monkeypatch.setattr(store, "DB", db_path)
    monkeypatch.setattr(store, "UPLOAD_DIR", base / "uploads")
    monkeypatch.setenv("SKILLGRAPH_ENV", "test")
    monkeypatch.setenv("SKILLGRAPH_DB_BACKEND", "sqlite")
    monkeypatch.setenv("SKILLGRAPH_DB", str(db_path))
    monkeypatch.setenv("SKILLGRAPH_SIGNING_KEY", "m15-intelligence-signing-key-32-chars!!")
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


def test_journey_a_evidence_to_skill_graph_and_five_stage_profile(monkeypatch):
    with tempfile.TemporaryDirectory() as folder:
        _make_sqlite_env(monkeypatch, folder)
        with TestClient(app) as client:
            stu_h = _login(client, "rahul@northstar.demo")
            rev_h = _login(client, "reviewer@northstar.demo")

            # Add experience & learning action referencing SQL (not proof of verification!)
            exp = client.post(
                "/api/me/experiences",
                headers=stu_h,
                json={"kind": "project", "title": "Query Benchmark Lab", "skills_used": ["SQL", "Docker"]},
            )
            assert exp.status_code == 201
            la = client.post(
                "/api/learning/actions",
                headers=stu_h,
                json={"skill": "SQL", "objective": "Practice indexing and JOIN query plans", "status": "completed"},
            )
            assert la.status_code == 201

            # Claim Docker only (unverified)
            assert client.post("/api/skills/claim", headers=stu_h, json={"skill": "Docker"}).status_code == 200

            # Submit & verify SQL evidence
            ev_sql = client.post(
                "/api/evidence",
                headers=stu_h,
                json={"skill": "SQL", "kind": "lab", "title": "SQL Indexing Lab", "details": "Verified B-tree plans."},
            ).json()["id"]

            # Review queue contains deterministic review_context
            rq = client.get("/api/reviews/evidence?status=submitted&skill=SQL", headers=rev_h).json()
            ev_row = next(r for r in rq if r["id"] == ev_sql)
            assert ev_row["review_context"]["skill_domain"] == "Databases & Data"
            assert "sufficiency_hint" in ev_row["review_context"]

            rv = client.post(
                f"/api/evidence/{ev_sql}/review",
                headers=rev_h,
                json={
                    "decision": "verified",
                    "method": "lab_assessment",
                    "note": "Independent execution and query plan verification confirmed.",
                    "technical_understanding": 4,
                    "independent_execution": 4,
                    "validation": 4,
                    "validity_days": 365,
                    "coi_attestation": "no_known_conflict",
                },
            )
            assert rv.status_code == 200, rv.text

            # Verify Skill Graph provenance: reviewer node, experience node, learning_action node, invariants
            sg = client.get("/api/me/skill-graph", headers=stu_h).json()
            assert sg["engine_version"] == intel.INTELLIGENCE_ENGINE_VERSION
            assert sg["invariants"]["claim_is_not_verified"] is True
            assert sg["invariants"]["learning_action_is_not_proof"] is True
            assert sg["invariants"]["taxonomy_neighbors_not_equivalent"] is True
            assert sg["invariants"]["ai_skill_inference_used"] is False
            node_types = {n["type"] for n in sg["nodes"]}
            assert {"student", "domain", "skill", "evidence", "reviewer", "experience", "learning_action", "drive"} <= node_types
            sql_chain = next(ch for ch in sg["provenance_chains"] if ch["skill"] == "SQL")
            assert sql_chain["freshness_status"] == "fresh"
            assert sql_chain["sufficiency_indicator"] == "sufficient_verified"
            assert sql_chain["five_stage_status"]["verified_skill"] is True
            docker_chain = next(ch for ch in sg["provenance_chains"] if ch["skill"] == "Docker")
            assert docker_chain["state"] == "claimed"
            assert docker_chain["five_stage_status"]["verified_skill"] is False
            assert docker_chain["sufficiency_indicator"] == "unsubstantiated_claim"

            # Verify 5-stage structured Skill Profile & CONF-14 restrictions
            sp = client.get("/api/me/skill-profile", headers=stu_h).json()
            assert sp["competency_restrictions"]["CONF_14"] == "OPEN_DECISION"
            assert sp["competency_restrictions"]["competency_level_equivalence"] == "UNRESOLVED_FAIL_CLOSED"
            assert "Docker" in sp["five_stage_model"]["claimed_skills"]
            assert any(s["name"] == "SQL" for s in sp["five_stage_model"]["verified_skills"])
            assert "Docker" in sp["experience_backed_skills"]
            assert len(sp["skill_development_history"]) >= 3


def test_journey_b_skill_gap_recommendations_accept_dismiss_and_recalc(monkeypatch):
    with tempfile.TemporaryDirectory() as folder:
        _make_sqlite_env(monkeypatch, folder)
        with TestClient(app) as client:
            stu_h = _login(client, "rahul@northstar.demo")
            rev_h = _login(client, "reviewer@northstar.demo")

            recs_before = client.get("/api/me/recommendations?job_id=1", headers=stu_h).json()
            assert recs_before["total"] >= 1
            sql_rec = next(r for r in recs_before["recommendations"] if r["skill"] == "SQL")
            assert sql_rec["requires_reviewer_for_verification"] is True
            assert "non_guarantee_notice" in sql_rec

            # Accept recommendation -> creates learning action & immutable snapshot
            dec_acc = client.post(
                "/api/me/recommendations/decision",
                headers=stu_h,
                json={
                    "recommendation_key": sql_rec["recommendation_key"],
                    "skill": "SQL",
                    "job_id": 1,
                    "decision": "accepted",
                    "reason": "Focusing on SQL indexing this week",
                    "create_learning_action": True,
                },
            )
            assert dec_acc.status_code == 200, dec_acc.text
            assert dec_acc.json()["learning_action_id"] is not None
            assert dec_acc.json()["snapshot_id"] >= 1

            # Dismiss another recommendation -> hidden unless include_dismissed=true
            other_rec = next((r for r in recs_before["recommendations"] if r["skill"] != "SQL"), None)
            if other_rec:
                dec_dis = client.post(
                    "/api/me/recommendations/decision",
                    headers=stu_h,
                    json={
                        "recommendation_key": other_rec["recommendation_key"],
                        "skill": other_rec["skill"],
                        "job_id": 1,
                        "decision": "dismissed",
                        "reason": "Focusing on SQL first",
                    },
                )
                assert dec_dis.status_code == 200
                hidden = client.get("/api/me/recommendations?job_id=1", headers=stu_h).json()["recommendations"]
                assert not any(r["recommendation_key"] == other_rec["recommendation_key"] for r in hidden)
                shown = client.get("/api/me/recommendations?job_id=1&include_dismissed=true", headers=stu_h).json()["recommendations"]
                assert any(r["recommendation_key"] == other_rec["recommendation_key"] and r["student_decision"] == "dismissed" for r in shown)

            # Submit & verify SQL evidence -> SQL gap disappears on recalculation
            ev_id = client.post(
                "/api/evidence",
                headers=stu_h,
                json={"skill": "SQL", "kind": "project", "title": "SQL API Verification", "details": "Tests included"},
            ).json()["id"]
            assert client.post(
                f"/api/evidence/{ev_id}/review",
                headers=rev_h,
                json={
                    "decision": "verified",
                    "method": "practical_challenge",
                    "note": "Verified SQL joins, indexing, and constraints cleanly.",
                    "technical_understanding": 4,
                    "independent_execution": 4,
                    "validation": 3,
                    "coi_attestation": "no_known_conflict",
                },
            ).status_code == 200

            recs_after = client.get("/api/me/recommendations?job_id=1", headers=stu_h).json()
            assert not any(r["skill"] == "SQL" for r in recs_after["recommendations"])


def test_journey_c_four_part_placement_matching_and_structured_readiness(monkeypatch):
    with tempfile.TemporaryDirectory() as folder:
        _make_sqlite_env(monkeypatch, folder)
        with TestClient(app) as client:
            stu_h = _login(client, "rahul@northstar.demo")
            rev_h = _login(client, "reviewer@northstar.demo")
            off_h = _login(client, "officer@northstar.demo")

            for sk in ("Python", "SQL", "REST APIs"):
                ev_id = client.post(
                    "/api/evidence",
                    headers=stu_h,
                    json={"skill": sk, "kind": "project", "title": f"{sk} Proof", "details": "Synthetic"},
                ).json()["id"]
                assert client.post(
                    f"/api/evidence/{ev_id}/review",
                    headers=rev_h,
                    json={
                        "decision": "verified",
                        "method": "practical_challenge",
                        "note": "Hands-on demonstration verified by reviewer.",
                        "technical_understanding": 4,
                        "independent_execution": 4,
                        "validation": 4,
                        "coi_attestation": "no_known_conflict",
                    },
                ).status_code == 200

            pm_res = client.get("/api/me/placement-matches?job_id=1", headers=stu_h)
            assert pm_res.status_code == 200, pm_res.text
            pm = pm_res.json()["matches"][0]
            assert pm["ranking_disabled"] is True and pm["hidden_scoring_disabled"] is True
            assert pm["administrative_eligibility"]["status"] == "met"
            assert pm["evidence_backed_skill_alignment"]["verified_supported_count"] == 3
            assert pm["skill_gap_analysis"]["missing_skills"] == []
            assert "disclaimer" in pm["placement_suitability_information"]
            assert pm["eligibility_result"] == "eligible"
            assert pm["eligible"] is True

            # Officer job placement matches endpoint returns requirement coverage & unranked students
            jpm = client.get("/api/jobs/1/placement-matches", headers=off_h)
            assert jpm.status_code == 200
            assert jpm.json()["ranking_disabled"] is True
            assert jpm.json()["requirement_coverage"]["eligible"] >= 1

            # Structured readiness NEVER emits a composite percentage
            rd = client.get("/api/me/readiness?job_id=1", headers=stu_h).json()
            assert rd["universal_readiness_percentage"] is None
            assert rd["universal_score_policy"] == "DISABLED_NO_APPROVED_COMPOSITE_WEIGHTS"
            assert set(rd["indicators"].keys()) == {
                "profile_completeness",
                "evidence_coverage",
                "verified_skill_coverage",
                "pending_evidence",
                "skill_gaps_against_selected_drives",
                "learning_progress",
                "active_placement_applications",
                "interview_progress",
                "offer_status",
            }


def test_journey_d_institutional_intelligence_filters_suppression_and_fairness_audit(monkeypatch):
    with tempfile.TemporaryDirectory() as folder:
        _make_sqlite_env(monkeypatch, folder)
        with TestClient(app) as client:
            adm_h = _login(client, "admin@northstar.demo")
            off_h = _login(client, "officer@northstar.demo")
            rev_h = _login(client, "reviewer@northstar.demo")

            # Seed 2 identical-profile students in Mechanical (count=2 -> <3 privacy suppressed!)
            for idx in (1, 2):
                pr = client.post(
                    "/api/college/users",
                    headers=adm_h,
                    json={
                        "name": f"Mech Student {idx}",
                        "email": f"mech{idx}@northstar.demo",
                        "password": "StrongPassword#1",
                        "role": "student",
                        "branch": "Mechanical Engineering",
                        "cgpa": 8.0,
                        "backlogs": 0,
                    },
                )
                assert pr.status_code in (200, 201), pr.text

            # Institutional intelligence filters + small-group suppression (<3)
            rep = client.get("/api/reports/institutional", headers=off_h).json()
            mech_grp = next(g for g in rep["subgroup_breakdowns"]["by_branch"] if g["group"] == "Mechanical Engineering")
            assert mech_grp["students"]["suppressed"] is True
            assert mech_grp["students"]["count"] is None
            assert "<3" in mech_grp["students"]["display"]

            # Filtered CSV export preserves suppression marker and filters branch
            csv_r = client.get("/api/reports/institutional/export?format=csv&branch=Mechanical%20Engineering", headers=off_h)
            assert csv_r.status_code == 200
            assert "<3 (suppressed)" in csv_r.text
            assert "output_digest_sha256" in csv_r.text
            assert "mech1@northstar.demo" not in csv_r.text

            # Reviewer scope keeps application_progress null and cannot export CSV
            rep_rev = client.get("/api/reports/institutional", headers=rev_h).json()
            assert rep_rev["application_progress"] is None
            assert client.get("/api/reports/institutional/export?format=csv", headers=rev_h).status_code == 403

            # Fairness & consistency audit verifies determinism + identical Mech pair equivalence
            fa = client.get("/api/intelligence/fairness-audit", headers=off_h).json()
            assert fa["status"] == "CONSISTENT"
            assert fa["determinism_verified"] is True
            assert fa["unsupported_differences"] == []
            assert fa["equivalent_input_groups_checked"] >= 1
            assert fa["demographic_attributes_collected"] is False
            assert fa["demographic_fairness_claims"] == "NOT_ASSERTED_NO_AUTHORIZED_DEMOGRAPHIC_DATA"

            # Record immutable fairness audit snapshot & verify DB trigger blocks UPDATE/DELETE
            rec = client.post("/api/intelligence/fairness-audit", headers=off_h)
            assert rec.status_code == 201, rec.text
            snap_id = rec.json()["snapshot_id"]
            snaps = client.get("/api/intelligence/snapshots?calc_kind=fairness_audit", headers=off_h).json()["snapshots"]
            assert any(s["id"] == snap_id for s in snaps)

            with store.connection(tenant_id=1) as c:
                with pytest.raises(sqlite3.IntegrityError, match="INTELLIGENCE_SNAPSHOT_IMMUTABLE"):
                    c.execute("UPDATE intelligence_snapshots SET engine_version='tampered' WHERE id=?", (snap_id,))
                with pytest.raises(sqlite3.IntegrityError, match="INTELLIGENCE_SNAPSHOT_IMMUTABLE"):
                    c.execute("DELETE FROM intelligence_snapshots WHERE id=?", (snap_id,))


def test_journey_e_conf14_unresolved_competency_fails_closed(monkeypatch):
    with tempfile.TemporaryDirectory() as folder:
        _make_sqlite_env(monkeypatch, folder)
        with TestClient(app) as client:
            off_h = _login(client, "officer@northstar.demo")
            stu_h = _login(client, "rahul@northstar.demo")

            j = client.post(
                "/api/jobs",
                headers=off_h,
                json={
                    "company": "EquivGate Ltd",
                    "title": "Levelled Backend Role",
                    "role_type": "backend",
                    "date_text": "2027-04-01",
                    "min_cgpa": 6.0,
                    "max_backlogs": 2,
                    "required_skills": ["Python"],
                    "required_skill_levels": {"Python": "advanced"},
                },
            ).json()

            pm = client.get(f"/api/me/placement-matches?job_id={j['id']}", headers=stu_h).json()["matches"][0]
            assert pm["eligibility_result"] == "unknown_pending_verification"
            assert pm["eligible"] is False
            assert len(pm["unresolved_requirements"]) == 1
            assert "CONF-14" in pm["unresolved_requirements"][0]["reason"]

            rep = client.get("/api/reports/institutional", headers=off_h).json()
            assert rep["unresolved_requirements_summary"]["count"] >= 1
            assert rep["unresolved_requirements_summary"]["conf_14_status"] == "OPEN_DECISION"
            assert rep["unresolved_requirements_summary"]["competency_level_equivalence"] == "UNRESOLVED_FAIL_CLOSED"


def test_performance_zero_n_plus_one_and_concurrency(monkeypatch):
    with tempfile.TemporaryDirectory() as folder:
        db_path = _make_sqlite_env(monkeypatch, folder)
        with TestClient(app) as client:
            adm_h = _login(client, "admin@northstar.demo")
            off_h = _login(client, "officer@northstar.demo")
            rev_h = _login(client, "reviewer@northstar.demo")

            # Seed 30 synthetic students + evidence + drives
            now = store.utc_now()
            with store.connection(tenant_id=1) as c:
                pw = store.pw_hash("StrongPassword#1")
                for i in range(1, 31):
                    cur = c.execute(
                        "INSERT INTO users(tenant_id, name, email, password_hash, role, branch, cgpa, backlogs, academic_verified, academic_verified_at, is_active, created_at, updated_at) "
                        "VALUES (1, ?, ?, ?, 'student', ?, ?, 0, 1, ?, 1, ?, ?)",
                        (f"Scale Stu {i}", f"scale{i}@northstar.demo", pw, "Computer Engineering" if i % 2 == 0 else "IT", 7.0 + (i % 3) * 0.6, now, now, now),
                    )
                    sid = cur.lastrowid
                    c.execute("INSERT INTO student_profiles(tenant_id, user_id, graduation_year, updated_at) VALUES (1, ?, ?, ?)", (sid, 2027 if i % 2 == 0 else 2028, now))
                    for sk in ("Python", "SQL", "REST APIs"):
                        c.execute("INSERT INTO claims(tenant_id, user_id, skill, created_at) VALUES (1, ?, ?, ?)", (sid, sk, now))
                        c.execute(
                            "INSERT INTO evidence(tenant_id, user_id, skill, kind, title, status, verified_by, verified_at, expires_at, created_at) "
                            "VALUES (1, ?, ?, 'project', ?, 'verified', 7, ?, '2028-01-01T00:00:00+00:00', ?)",
                            (sid, sk, f"{sk} scale artifact {i}", now, now),
                        )

            # Count SQL statements executed by load_tenant_snapshot (must be constant O(1) <= 15, NOT proportional to 32 students!)
            q_count = 0
            conn = sqlite3.connect(str(db_path))
            conn.row_factory = sqlite3.Row
            conn.set_trace_callback(lambda _sql: _inc())

            def _inc():
                nonlocal q_count
                q_count += 1

            t0 = time.perf_counter()
            snap = intel.load_tenant_snapshot(conn, 1, now)
            rep = intel.build_institutional_intelligence(snap, "officer", 3, lambda _s: "Backend & APIs")
            fa = intel.run_fairness_consistency_audit(snap, lambda _s: "Backend & APIs")
            elapsed_ms = (time.perf_counter() - t0) * 1000
            conn.close()

            assert len(snap["students"]) >= 32
            assert q_count <= 20, f"Expected O(1) batched queries, got {q_count}"
            assert elapsed_ms < 2000, f"Report + fairness audit too slow: {elapsed_ms:.1f}ms"
            assert fa["status"] == "CONSISTENT"
            assert rep["student_skill_and_evidence_summary"]["active_students"] >= 32

            # Concurrent read/audit calls return identical digest
            def _fetch(_i):
                return client.get("/api/reports/institutional", headers=off_h).json()["output_digest_sha256"]

            with ThreadPoolExecutor(max_workers=6) as ex:
                digests = list(ex.map(_fetch, range(6)))
            assert len(set(digests)) == 1


def test_journey_f_cross_tenant_isolation_and_live_pg16_rls(monkeypatch):
    with tempfile.TemporaryDirectory() as folder:
        _make_sqlite_env(monkeypatch, folder)
        with TestClient(app) as client:
            t1_stu = _login(client, "rahul@northstar.demo")
            t1_off = _login(client, "officer@northstar.demo")
            t2_off = _login(client, "officer@harbor.demo")
            t2_rev = _login(client, "reviewer@harbor.demo")

            rahul_id = client.get("/api/me", headers=t1_stu).json()["id"]
            assert client.post("/api/intelligence/fairness-audit", headers=t1_off).status_code == 201

            # Cross-tenant denials on all Batch 7 intelligence endpoints
            assert client.get(f"/api/students/{rahul_id}/skill-profile", headers=t2_off).status_code in (403, 404)
            assert client.get(f"/api/students/{rahul_id}/placement-matches", headers=t2_off).status_code in (403, 404)
            assert client.get(f"/api/students/{rahul_id}/readiness", headers=t2_rev).status_code in (403, 404)
            assert client.get("/api/jobs/1/placement-matches", headers=t2_off).status_code in (403, 404)
            assert client.get("/api/intelligence/snapshots", headers=t2_off).json()["snapshots"] == []
            assert client.get("/api/intelligence/fairness-audit", headers=t2_rev).status_code == 403

    # Live PostgreSQL 16 verification for all 29 FORCE RLS tables + Batch 7 immutability
    dsn = os.environ.get("SKILLGRAPH_TEST_PG_DSN", "").strip()
    if not dsn:
        if os.environ.get("SKILLGRAPH_REQUIRE_LIVE_PG") == "1":
            pytest.fail("SKILLGRAPH_REQUIRE_LIVE_PG=1 but SKILLGRAPH_TEST_PG_DSN is not set")
        pytest.skip("Set SKILLGRAPH_TEST_PG_DSN to run live PostgreSQL Batch 7 RLS check")

    import psycopg

    with psycopg.connect(dsn, autocommit=True) as raw:
        raw.execute("DROP SCHEMA IF EXISTS skillgraph CASCADE")

    with tempfile.TemporaryDirectory() as folder:
        base = Path(folder)
        monkeypatch.setattr(store, "UPLOAD_DIR", base / "uploads")
        monkeypatch.setenv("SKILLGRAPH_ENV", "test")
        monkeypatch.setenv("SKILLGRAPH_SIGNING_KEY", "m15-pg-live-signing-key-32-chars!!")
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
            assert rd["rls_tables_verified"] == rd["rls_tables_expected"] == 39

            with store.connection(tenant_id=1) as c1:
                c1.execute(
                    "INSERT INTO learning_recommendation_decisions(tenant_id, user_id, recommendation_key, skill, job_id, decision, reason, engine_version, decided_at, updated_at) "
                    "VALUES (1, 1, 'job:1:skill:sql:gap:missing_skill', 'SQL', 1, 'accepted', 'PG RLS check', 'det-intel-v1.0', '2027-01-01T00:00:00Z', '2027-01-01T00:00:00Z')"
                )
                c1.execute(
                    "INSERT INTO intelligence_snapshots(tenant_id, user_id, actor_id, calc_kind, engine_version, input_digest_sha256, output_digest_sha256, created_at) "
                    "VALUES (1, 1, 3, 'fairness_audit', 'det-intel-v1.0', 'inhash', 'outhash', '2027-01-01T00:00:00Z')"
                )
            with store.connection(tenant_id=2) as c2:
                assert c2.execute("SELECT COUNT(*) AS n FROM learning_recommendation_decisions").fetchone()["n"] == 0
                assert c2.execute("SELECT COUNT(*) AS n FROM intelligence_snapshots").fetchone()["n"] == 0

            # Append-only trigger blocks mutation even inside tenant 1
            with pytest.raises(Exception, match="AUDIT_LOG_IMMUTABLE|permission denied"):
                with store.connection(tenant_id=1) as c1:
                    c1.execute("UPDATE intelligence_snapshots SET engine_version='tampered'")
        finally:
            store.close_db_pools()
            with psycopg.connect(dsn, autocommit=True) as raw:
                raw.execute("DROP SCHEMA IF EXISTS skillgraph CASCADE")
