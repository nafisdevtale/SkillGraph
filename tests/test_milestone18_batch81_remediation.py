"""Batch 8.1 targeted remediation regression suite (NEW-01 through NEW-10)."""
from __future__ import annotations

import json
import os
import pathlib
import shutil
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from app import main as app_main
from app import migrations, store
from app.agents import a0_orchestrator
from app.engines import care, rise
from app.security import pw_hash, rate_limiter

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]


def _setup_sqlite(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, name: str = "b81.db") -> pathlib.Path:
    db_path = tmp_path / name
    monkeypatch.setattr(store, "DB", db_path)
    monkeypatch.setenv("SKILLGRAPH_ENV", "test")
    monkeypatch.setenv("SKILLGRAPH_DB_BACKEND", "sqlite")
    monkeypatch.setenv("SKILLGRAPH_ENABLE_DEMO", "true")
    monkeypatch.setenv("SKILLGRAPH_SEED_DEMO", "true")
    monkeypatch.setenv("SKILLGRAPH_COOKIE_SECURE", "false")
    rate_limiter.reset()
    store.init_db()
    return db_path


def _login(client: TestClient, email: str, password: str = "DemoPass123!") -> str:
    r = client.post("/api/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, (email, r.status_code, r.text)
    return r.json()["csrf_token"]


def _future_window(offset_hours: int = 24, duration_hours: int = 2) -> tuple[str, str]:
    now = datetime.now(timezone.utc)
    return (
        (now + timedelta(hours=offset_hours)).isoformat(timespec="seconds"),
        (now + timedelta(hours=offset_hours + duration_hours)).isoformat(timespec="seconds"),
    )


def _create_user(
    *,
    tenant_id: int,
    name: str,
    email: str,
    role: str,
    password: str = "DemoPass123!",
) -> int:
    now = store.utc_now()
    with store.connection(tenant_id=tenant_id) as db:
        cur = db.execute(
            "INSERT INTO users(tenant_id, name, email, password_hash, role, branch, "
            "academic_verified, github_consent, share_with_recruiters, is_active, created_at, updated_at, password_changed_at) "
            "VALUES (?, ?, ?, ?, ?, 'CSE', 0, 0, 0, 1, ?, ?, ?)",
            (tenant_id, name, email, pw_hash(password), role, now, now, now),
        )
        return int(cur.lastrowid)


# ==================== NEW-01: HO-12 Audit-Event Derivation ====================

def test_new01_ho12_audit_derivation_and_dual_control(tmp_path, monkeypatch):
    _setup_sqlite(tmp_path, monkeypatch, "new01.db")
    admin_id = _create_user(tenant_id=1, name="Admin T1", email="admin-b81@northstar.demo", role="college_admin")
    with store.connection(tenant_id=1) as db:
        rahul_id = int(db.execute("SELECT id FROM users WHERE email='rahul@northstar.demo'").fetchone()["id"])
        officer_id = int(db.execute("SELECT id FROM users WHERE email='officer@northstar.demo'").fetchone()["id"])
        job_id = int(db.execute("SELECT id FROM jobs WHERE tenant_id=1 LIMIT 1").fetchone()["id"])

    with TestClient(app_main.app, raise_server_exceptions=False) as c:
        csrf_off = _login(c, "officer@northstar.demo")

        # 1. Nonexistent case_id must fail closed with 403 (never HTTP 500)
        r_missing = c.post(
            "/api/engines/handoffs/HO-12",
            headers={"X-CSRF-Token": csrf_off},
            json={"idempotency_key": "ho12-miss", "payload": {"case_id": 999}},
        )
        assert r_missing.status_code == 403, r_missing.text
        assert r_missing.json()["detail"]["code"] == "HO12_DUAL_CONTROL_REQUIRED"

        # 2. Boolean case_id=True must NOT be treated as int 1
        r_bool = c.post(
            "/api/engines/handoffs/HO-12",
            headers={"X-CSRF-Token": csrf_off},
            json={"idempotency_key": "ho12-bool", "payload": {"case_id": True}},
        )
        assert r_bool.status_code == 403

        # Seed a resolved appeal & resolved escalation for Rahul with real audit_events.payload
        now = store.utc_now()
        with store.connection(tenant_id=1) as db:
            ap_id = int(
                db.execute(
                    "INSERT INTO appeals(tenant_id, user_id, job_id, reason, state, reviewed_by, reviewed_at, review_note, row_version, created_at) "
                    "VALUES (1, ?, ?, 'Fair review requested', 'resolved', ?, ?, 'Resolved cleanly for test', 2, ?)",
                    (rahul_id, job_id, officer_id, now, now),
                ).lastrowid
            )
            esc_id = int(
                db.execute(
                    "INSERT INTO workflow_escalations(tenant_id, raised_by, target_type, target_id, category, summary, status, resolution_note, resolved_by, resolved_at, row_version, created_at, updated_at) "
                    "VALUES (1, ?, 'student', ?, 'eligibility_policy', 'Review escalation', 'resolved', 'Approved by admin', ?, ?, 2, ?, ?)",
                    (officer_id, rahul_id, admin_id, now, now, now),
                ).lastrowid
            )
            # Only 1 approval so far (officer) -> must fail closed
            store.log_event(
                db, 1, officer_id, "appeal.review",
                {"appeal_id": ap_id, "decision": "resolved", "row_version": 2},
            )
            # Also add a rejected event from admin (must NOT count as positive approval)
            store.log_event(
                db, 1, admin_id, "appeal.review",
                {"appeal_id": ap_id, "decision": "rejected", "row_version": 2},
            )

        r_one = c.post(
            "/api/engines/handoffs/HO-12",
            headers={"X-CSRF-Token": csrf_off},
            json={"idempotency_key": "ho12-one", "target_user_id": rahul_id, "payload": {"appeal_id": ap_id, "escalation_id": esc_id}},
        )
        assert r_one.status_code == 403, r_one.text

        # Same actor approving escalation too -> still only 1 distinct actor -> must fail closed
        with store.connection(tenant_id=1) as db:
            store.log_event(
                db, 1, officer_id, "workflow.escalation_updated",
                {"escalation_id": esc_id, "status": "resolved", "row_version": 2},
            )
        r_same = c.post(
            "/api/engines/handoffs/HO-12",
            headers={"X-CSRF-Token": csrf_off},
            json={"idempotency_key": "ho12-same", "target_user_id": rahul_id, "payload": {"appeal_id": ap_id, "escalation_id": esc_id}},
        )
        assert r_same.status_code == 403

        # Add second independent actor (admin), BUT with active COI against Rahul -> still blocked!
        with store.connection(tenant_id=1) as db:
            coi_id = int(
                db.execute(
                    "INSERT INTO reviewer_coi_declarations(tenant_id, target_type, target_id, student_id, reviewer_id, declaration_status, conflict_reason_code, rationale, created_at, updated_at) "
                    "VALUES (1, 'evidence', 1, ?, ?, 'conflict_declared', 'personal_or_family', 'Conflict', ?, ?)",
                    (rahul_id, admin_id, now, now),
                ).lastrowid
            )
            store.log_event(
                db, 1, admin_id, "workflow.escalation_updated",
                {"escalation_id": esc_id, "status": "resolved", "row_version": 2},
            )
        r_coi = c.post(
            "/api/engines/handoffs/HO-12",
            headers={"X-CSRF-Token": csrf_off},
            json={"idempotency_key": "ho12-coi", "target_user_id": rahul_id, "payload": {"appeal_id": ap_id, "escalation_id": esc_id}},
        )
        assert r_coi.status_code == 403

        # Clear admin COI -> 2 distinct, active, COI-clear governance approvers -> HO-12 ACCEPTED!
        with store.connection(tenant_id=1) as db:
            db.execute("DELETE FROM reviewer_coi_declarations WHERE id=?", (coi_id,))
        r_ok = c.post(
            "/api/engines/handoffs/HO-12",
            headers={"X-CSRF-Token": csrf_off},
            json={"idempotency_key": "ho12-ok", "target_user_id": rahul_id, "payload": {"appeal_id": ap_id, "escalation_id": esc_id}},
        )
        assert r_ok.status_code == 200, r_ok.text
        assert r_ok.json()["status"] == "ACCEPTED"
        assert r_ok.json()["write_authority_transferred"] is False

        # Client-supplied approval override still rejected (422 extra=forbid)
        r_spoof = c.post(
            "/api/engines/handoffs/HO-12",
            headers={"X-CSRF-Token": csrf_off},
            json={"idempotency_key": "ho12-spoof", "dual_control_approvals": 5, "payload": {"appeal_id": ap_id}},
        )
        assert r_spoof.status_code == 422


# ==================== NEW-02: Consent Derivation & Revocation ====================

def test_new02_consent_history_revocation_regrant_ties_and_tenant(tmp_path, monkeypatch):
    _setup_sqlite(tmp_path, monkeypatch, "new02.db")
    with store.connection(tenant_id=1) as db:
        rahul_id = int(db.execute("SELECT id FROM users WHERE email='rahul@northstar.demo'").fetchone()["id"])
        db.execute("UPDATE users SET github_consent=0, share_with_recruiters=0 WHERE id=?", (rahul_id,))
        db.execute("DELETE FROM consent_history WHERE tenant_id=1 AND user_id=?", (rahul_id,))
    with store.connection(tenant_id=2) as db:
        aarav_id = int(db.execute("SELECT id FROM users WHERE email='aarav@harbor.demo'").fetchone()["id"])

    with TestClient(app_main.app) as c:
        csrf_r = _login(c, "rahul@northstar.demo")
        csrf_off_t1 = None

        # 1. Missing consent_history records MUST fail closed for HO-01, HO-02, HO-06
        for hid in ("HO-01", "HO-02", "HO-06"):
            r = c.post(
                f"/api/engines/handoffs/{hid}",
                headers={"X-CSRF-Token": csrf_r},
                json={"idempotency_key": f"miss-{hid}", "payload": {"state": "GAP"} if hid == "HO-06" else {}},
            )
            assert r.status_code == 403, (hid, r.status_code, r.text)

        # 2. Grant -> Revoke via real /api/consent endpoint (actual keys: github_import, recruiter_share)
        r_g = c.post("/api/consent", headers={"X-CSRF-Token": csrf_r}, json={"github_consent": True, "share_with_recruiters": True})
        assert r_g.status_code == 200, r_g.text
        assert c.post("/api/engines/handoffs/HO-01", headers={"X-CSRF-Token": csrf_r}, json={"idempotency_key": "g-ho01", "payload": {}}).status_code == 200
        assert c.post("/api/engines/handoffs/HO-02", headers={"X-CSRF-Token": csrf_r}, json={"idempotency_key": "g-ho02", "payload": {}}).status_code == 200
        assert c.post("/api/engines/handoffs/HO-06", headers={"X-CSRF-Token": csrf_r}, json={"idempotency_key": "g-ho06", "payload": {"state": "GAP"}}).status_code == 200

        # Revoke both -> all blocked
        r_rev = c.post("/api/consent", headers={"X-CSRF-Token": csrf_r}, json={"github_consent": False, "share_with_recruiters": False})
        assert r_rev.status_code == 200
        for hid in ("HO-01", "HO-02", "HO-06"):
            assert c.post(
                f"/api/engines/handoffs/{hid}",
                headers={"X-CSRF-Token": csrf_r},
                json={"idempotency_key": f"rev-{hid}", "payload": {"state": "GAP"} if hid == "HO-06" else {}},
            ).status_code == 403

        # 3. Duplicate recorded_at timestamp: later id DESC (revoke after grant) MUST win
        same_ts = "2027-01-02T12:00:00+00:00"
        with store.connection(tenant_id=1) as db:
            db.execute("UPDATE users SET github_consent=1, share_with_recruiters=1 WHERE id=?", (rahul_id,))
            db.execute(
                "INSERT INTO consent_history(tenant_id, user_id, consent_type, granted, recorded_at) VALUES (1, ?, 'recruiter_share', 1, ?)",
                (rahul_id, same_ts),
            )
            db.execute(
                "INSERT INTO consent_history(tenant_id, user_id, consent_type, granted, recorded_at) VALUES (1, ?, 'recruiter_share', 0, ?)",
                (rahul_id, same_ts),
            )
            db.execute(
                "INSERT INTO consent_history(tenant_id, user_id, consent_type, granted, recorded_at) VALUES (1, ?, 'github_import', 0, ?)",
                (rahul_id, same_ts),
            )
            db.execute(
                "INSERT INTO consent_history(tenant_id, user_id, consent_type, granted, recorded_at) VALUES (1, ?, 'github_import', 1, ?)",
                (rahul_id, same_ts),
            )
        # github_import latest id is granted=1 -> HO-01 allowed; recruiter_share latest id is granted=0 -> HO-06 blocked
        assert c.post("/api/engines/handoffs/HO-01", headers={"X-CSRF-Token": csrf_r}, json={"idempotency_key": "tie-ho01", "payload": {}}).status_code == 200
        assert c.post("/api/engines/handoffs/HO-06", headers={"X-CSRF-Token": csrf_r}, json={"idempotency_key": "tie-ho06", "payload": {"state": "GAP"}}).status_code == 403
        c.post("/api/auth/logout", headers={"X-CSRF-Token": csrf_r})

        # 4. Officer HO-05 blocked while recruiter_share latest history row is 0 (even though users.share_with_recruiters=1!)
        csrf_off_t1 = _login(c, "officer@northstar.demo")
        assert c.post(
            "/api/engines/handoffs/HO-05",
            headers={"X-CSRF-Token": csrf_off_t1},
            json={"idempotency_key": "ho05-rev", "target_user_id": rahul_id, "payload": {"mapped_state": "MET"}},
        ).status_code == 403

        # Revoke -> Re-grant recruiter_share -> HO-05 allowed
        with store.connection(tenant_id=1) as db:
            db.execute(
                "INSERT INTO consent_history(tenant_id, user_id, consent_type, granted, recorded_at) VALUES (1, ?, 'recruiter_share', 1, ?)",
                (rahul_id, "2027-01-02T12:05:00+00:00"),
            )
        assert c.post(
            "/api/engines/handoffs/HO-05",
            headers={"X-CSRF-Token": csrf_off_t1},
            json={"idempotency_key": "ho05-regrant", "target_user_id": rahul_id, "payload": {"mapped_state": "MET"}},
        ).status_code == 200

        # 5. Cross-tenant target_user_id rejected (404)
        assert c.post(
            "/api/engines/handoffs/HO-05",
            headers={"X-CSRF-Token": csrf_off_t1},
            json={"idempotency_key": "ho05-xtenant", "target_user_id": aarav_id, "payload": {"mapped_state": "MET"}},
        ).status_code == 404


# ==================== NEW-03 & NEW-04 & NEW-10: RISE Safety Hold & Confirm-Under-Hold ====================

def test_new03_04_10_rise_safety_hold_overwrite_creator_lift_and_confirm_block(tmp_path, monkeypatch):
    _setup_sqlite(tmp_path, monkeypatch, "new03.db")
    _create_user(tenant_id=1, name="Admin T1", email="admin-rise@northstar.demo", role="college_admin")
    with store.connection(tenant_id=1) as db:
        officer_id = int(db.execute("SELECT id FROM users WHERE email='officer@northstar.demo'").fetchone()["id"])

    with TestClient(app_main.app) as c:
        # Unauthorized roles receive 403 BEFORE facility lookup (even on nonexistent ID)
        for email in ("recruiter@northstar.demo", "rahul@northstar.demo"):
            csrf = _login(c, email)
            r_unauth = c.post(
                "/api/engines/rise/facilities/999999/availability",
                headers={"X-CSRF-Token": csrf},
                json={"expected_version": 1, "availability_state": "AVAILABLE"},
            )
            assert r_unauth.status_code == 403, (email, r_unauth.status_code)
            c.post("/api/auth/logout", headers={"X-CSRF-Token": csrf})

        # Officer creates facility (created_by=officer_id)
        csrf_off = _login(c, "officer@northstar.demo")
        fid = c.post(
            "/api/engines/rise/facilities",
            headers={"X-CSRF-Token": csrf_off},
            json={"facility_code": "HOLD-LAB", "name": "Hold Lab", "capacity": 2},
        ).json()["id"]
        c.post("/api/auth/logout", headers={"X-CSRF-Token": csrf_off})

        # Student creates HELD reservation before hold
        csrf_r = _login(c, "rahul@northstar.demo")
        s_utc, e_utc = _future_window(24, 2)
        rid = c.post(
            "/api/engines/rise/reservations",
            headers={"X-CSRF-Token": csrf_r},
            json={"facility_id": fid, "start_utc": s_utc, "end_utc": e_utc, "seats": 1, "ttl_seconds": 900, "idempotency_key": "hold-conf"},
        ).json()["reservation_id"]
        c.post("/api/auth/logout", headers={"X-CSRF-Token": csrf_r})

        # Officer sets SAFETY_HOLD (version 1 -> 2)
        csrf_off = _login(c, "officer@northstar.demo")
        h1 = c.post(
            f"/api/engines/rise/facilities/{fid}/availability",
            headers={"X-CSRF-Token": csrf_off},
            json={"expected_version": 1, "availability_state": "UNAVAILABLE", "reason_code": "SAFETY_HOLD"},
        )
        assert h1.status_code == 200 and h1.json()["protective_hold_triggered"] is True
        c.post("/api/auth/logout", headers={"X-CSRF-Token": csrf_off})

        # NEW-04: Student CANNOT confirm HELD reservation while SAFETY_HOLD is active
        csrf_r = _login(c, "rahul@northstar.demo")
        r_blk = c.post(
            f"/api/engines/rise/reservations/{rid}/transition",
            headers={"X-CSRF-Token": csrf_r},
            json={"expected_version": 1, "target_status": "CONFIRMED_RESERVED"},
        )
        assert r_blk.status_code == 409, r_blk.text
        assert r_blk.json()["detail"]["code"] == "FACILITY_UNAVAILABLE"
        c.post("/api/auth/logout", headers={"X-CSRF-Token": csrf_r})

        # NEW-03: Reviewer re-posts SAFETY_HOLD (version 2 -> 3) -> MUST preserve original reporter_id!
        csrf_rev = _login(c, "reviewer@northstar.demo")
        h2 = c.post(
            f"/api/engines/rise/facilities/{fid}/availability",
            headers={"X-CSRF-Token": csrf_rev},
            json={"expected_version": 2, "availability_state": "UNAVAILABLE", "reason_code": "SAFETY_HOLD"},
        )
        assert h2.status_code == 200 and h2.json()["safety_hold_reporter_preserved"] is True
        with store.connection(tenant_id=1) as db:
            frow = db.execute("SELECT safety_hold_reporter_id FROM rise_facilities WHERE id=?", (fid,)).fetchone()
            assert int(frow["safety_hold_reporter_id"]) == officer_id
        c.post("/api/auth/logout", headers={"X-CSRF-Token": csrf_rev})

        # Officer (reporter AND creator) STILL blocked from lifting hold (403)
        csrf_off = _login(c, "officer@northstar.demo")
        assert c.post(
            f"/api/engines/rise/facilities/{fid}/availability",
            headers={"X-CSRF-Token": csrf_off},
            json={"expected_version": 3, "availability_state": "AVAILABLE"},
        ).status_code == 403
        c.post("/api/auth/logout", headers={"X-CSRF-Token": csrf_off})

        # Also verify pure unit check: even if someone ELSE reported the hold, facility creator cannot lift it!
        with pytest.raises(Exception) as exc_creator:
            rise.validate_availability_transition(
                facility={"id": fid, "version": 3, "availability_state": "UNAVAILABLE", "safety_hold_active": True, "safety_hold_reporter_id": 999, "created_by": officer_id},
                expected_version=3, target_state="AVAILABLE", reason_code=None, actor_id=officer_id, actor_role="officer",
            )
        assert getattr(exc_creator.value, "code", None) == "SAFETY_HOLD_CREATOR_CLEAR_FORBIDDEN"

        # Independent college_admin (neither reporter nor creator) CAN lift hold (version 3 -> 4)
        csrf_adm = _login(c, "admin-rise@northstar.demo")
        r_lift = c.post(
            f"/api/engines/rise/facilities/{fid}/availability",
            headers={"X-CSRF-Token": csrf_adm},
            json={"expected_version": 3, "availability_state": "AVAILABLE"},
        )
        assert r_lift.status_code == 200 and r_lift.json()["safety_hold_cleared"] is True

        # Verify reporter & cleared_by persisted in audit_events
        with store.connection(tenant_id=1) as db:
            ev = db.execute(
                "SELECT payload FROM audit_events WHERE tenant_id=1 AND action='rise.facility_availability_updated' ORDER BY id DESC LIMIT 1"
            ).fetchone()
            ep = json.loads(ev["payload"])
            assert ep["safety_hold_reporter_id"] == officer_id
            assert ep["cleared_by"] != officer_id


# ==================== NEW-05: Concurrency, Idempotency, Proof Uniqueness & Migration 015 ====================

def test_new05_concurrency_idempotency_capacity_and_execution_proofs(tmp_path, monkeypatch):
    _setup_sqlite(tmp_path, monkeypatch, "new05.db")
    with TestClient(app_main.app) as setup_c:
        csrf_off = _login(setup_c, "officer@northstar.demo")
        fid = setup_c.post(
            "/api/engines/rise/facilities",
            headers={"X-CSRF-Token": csrf_off},
            json={"facility_code": "CONC-LAB", "name": "Concurrency Lab", "capacity": 1},
        ).json()["id"]

    rs, re_ = _future_window(48, 2)
    # 1. Concurrent identical idempotency key -> both 200, exactly 1 reservation created
    barrier1 = threading.Barrier(2)
    res_list: list[dict] = []
    lock = threading.Lock()

    def _dup_idem():
        with TestClient(app_main.app) as cl:
            csrf = _login(cl, "rahul@northstar.demo")
            barrier1.wait()
            r = cl.post(
                "/api/engines/rise/reservations",
                headers={"X-CSRF-Token": csrf},
                json={"facility_id": fid, "start_utc": rs, "end_utc": re_, "seats": 1, "ttl_seconds": 900, "idempotency_key": "same-key-b81"},
            )
            with lock:
                res_list.append({"status": r.status_code, "body": r.json()})

    t1 = threading.Thread(target=_dup_idem)
    t2 = threading.Thread(target=_dup_idem)
    t1.start(); t2.start(); t1.join(); t2.join()
    assert [x["status"] for x in res_list] == [200, 200], res_list
    assert sorted(bool(x["body"]["idempotent_replay"]) for x in res_list) == [False, True]

    # 2. Confirm past-enough window directly in DB to test concurrent execution-proof submission
    past_s = (datetime.now(timezone.utc) - timedelta(hours=4)).isoformat(timespec="seconds")
    past_e = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat(timespec="seconds")
    with store.connection(tenant_id=1) as db:
        rahul_id = int(db.execute("SELECT id FROM users WHERE email='rahul@northstar.demo'").fetchone()["id"])
        res_id = int(
            db.execute(
                "INSERT INTO rise_reservations(tenant_id, facility_id, learner_id, start_utc, end_utc, seats, status, ttl_seconds, expires_at_utc, idempotency_digest, version, created_at, updated_at) "
                "VALUES (1, ?, ?, ?, ?, 1, 'CONFIRMED_RESERVED', 900, ?, 'digest-proof-race', 2, ?, ?)",
                (fid, rahul_id, past_s, past_e, past_e, past_s, past_s),
            ).lastrowid
        )

    barrier2 = threading.Barrier(2)
    proof_statuses: list[int] = []

    def _proof(email: str, tok_char: str):
        with TestClient(app_main.app) as cl:
            csrf = _login(cl, email)
            barrier2.wait()
            r = cl.post(
                f"/api/engines/rise/reservations/{res_id}/execution-proof",
                headers={"X-CSRF-Token": csrf},
                json={"token_digest_sha256": tok_char * 64, "actual_start_utc": past_s, "actual_end_utc": past_e, "nda_safe_feedback": "Completed"},
            )
            with lock:
                proof_statuses.append(r.status_code)

    tp1 = threading.Thread(target=_proof, args=("officer@northstar.demo", "a"))
    tp2 = threading.Thread(target=_proof, args=("reviewer@northstar.demo", "b"))
    tp1.start(); tp2.start(); tp1.join(); tp2.join()
    assert sorted(proof_statuses) == [200, 409], proof_statuses
    with store.connection(tenant_id=1) as db:
        assert db.execute("SELECT COUNT(*) FROM rise_execution_proofs WHERE reservation_id=?", (res_id,)).fetchone()[0] == 1


def test_new05_migration_015_upgrade_idempotency_and_duplicate_abort(tmp_path):
    # 1. Upgrade a disposable copy of the existing skillgraph.db (14 -> 15) without touching the original
    src_db = REPO_ROOT / "skillgraph.db"
    if src_db.is_file():
        copy_db = tmp_path / "skillgraph_copy.db"
        shutil.copy2(src_db, copy_db)
        conn = sqlite3.connect(str(copy_db))
        try:
            ran1 = migrations.apply_migrations(conn)
            assert "015_batch81_remediation" in ran1
            # Idempotent re-run performs zero additional migrations
            ran2 = migrations.apply_migrations(conn)
            assert ran2 == []
            versions = [m["version"] for m in migrations.get_applied_migrations(conn)]
            assert versions[-1] == 15
            assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        finally:
            conn.close()

    # 2. Duplicate (tenant_id, reservation_id) rows MUST abort Migration 015 without deleting data
    dup_db = tmp_path / "dup_proofs.db"
    conn = sqlite3.connect(str(dup_db))
    try:
        migrations.ensure_migrations_table(conn)
        for ver, name, fn in migrations.MIGRATIONS:
            if ver >= 15:
                break
            fn(conn)
            conn.execute(
                "INSERT INTO schema_migrations(version, name, checksum, applied_at) VALUES (?, ?, ?, ?)",
                (ver, name, migrations._checksum(name), "2026-12-30T00:00:00Z"),
            )
        conn.commit()
        now = "2026-12-30T00:00:00Z"
        conn.execute("INSERT INTO tenants(id, name, slug, status, created_at) VALUES (1, 'T1', 't1', 'active', ?)", (now,))
        conn.execute("INSERT INTO users(id, tenant_id, name, email, password_hash, role, branch, created_at, updated_at, password_changed_at) VALUES (1, 1, 'S', 's@t1', 'h', 'student', 'CS', ?, ?, ?)", (now, now, now))
        conn.execute("INSERT INTO users(id, tenant_id, name, email, password_hash, role, branch, created_at, updated_at, password_changed_at) VALUES (2, 1, 'R', 'r@t1', 'h', 'officer', 'CS', ?, ?, ?)", (now, now, now))
        conn.execute("INSERT INTO rise_facilities(id, tenant_id, facility_code, name, capacity, created_by, created_at) VALUES (1, 1, 'F1', 'Lab', 2, 2, ?)", (now,))
        conn.execute("INSERT INTO rise_reservations(id, tenant_id, facility_id, learner_id, start_utc, end_utc, seats, status, ttl_seconds, expires_at_utc, idempotency_digest, version, created_at, updated_at) VALUES (1, 1, 1, 1, '2026-12-20T10:00:00Z', '2026-12-20T11:00:00Z', 1, 'CONFIRMED_RESERVED', 900, '2026-12-20T10:15:00Z', 'd1', 1, ?, ?)", (now, now))
        conn.execute("INSERT INTO rise_execution_proofs(tenant_id, reservation_id, learner_id, supervisor_id, token_digest_sha256, actual_start_utc, actual_end_utc, created_at) VALUES (1, 1, 1, 2, ?, '2026-12-20T10:00:00Z', '2026-12-20T11:00:00Z', ?)", ("1" * 64, now))
        conn.execute("INSERT INTO rise_execution_proofs(tenant_id, reservation_id, learner_id, supervisor_id, token_digest_sha256, actual_start_utc, actual_end_utc, created_at) VALUES (1, 1, 1, 2, ?, '2026-12-20T10:00:00Z', '2026-12-20T11:00:00Z', ?)", ("2" * 64, now))
        conn.commit()

        with pytest.raises(RuntimeError, match="duplicate"):
            migrations.apply_migrations(conn)
        # Rows preserved untouched!
        assert conn.execute("SELECT COUNT(*) FROM rise_execution_proofs").fetchone()[0] == 2
        assert max(m["version"] for m in migrations.get_applied_migrations(conn)) == 14
    finally:
        conn.close()


# ==================== NEW-06: UCEV Evidence Binding & Reviewer Assignment ====================

def test_new06_ucev_competency_bound_unexpired_evidence_and_assignment(tmp_path, monkeypatch):
    _setup_sqlite(tmp_path, monkeypatch, "new06.db")
    unassigned_rev_id = _create_user(tenant_id=1, name="Unassigned Rev", email="rev2@northstar.demo", role="reviewer")
    with store.connection(tenant_id=1) as db:
        rahul_id = int(db.execute("SELECT id FROM users WHERE email='rahul@northstar.demo'").fetchone()["id"])
        priya_id = int(db.execute("SELECT id FROM users WHERE email='priya@northstar.demo'").fetchone()["id"])
        rev1_id = int(db.execute("SELECT id FROM users WHERE email='reviewer@northstar.demo'").fetchone()["id"])
        db.execute("DELETE FROM evidence WHERE tenant_id=1 AND user_id=?", (priya_id,))
        exp_ev_id = int(
            db.execute(
                "INSERT INTO evidence(tenant_id, user_id, skill, kind, title, details, status, verified_by, assigned_reviewer_id, verified_at, expires_at, created_at) "
                "VALUES (1, ?, 'Kubernetes', 'project', 'Expired K8s', 'd', 'verified', ?, ?, '2020-01-01T00:00:00+00:00', '2021-01-01T00:00:00+00:00', '2020-01-01T00:00:00+00:00')",
                (priya_id, rev1_id, rev1_id),
            ).lastrowid
        )
        valid_ev_id = int(
            db.execute(
                "INSERT INTO evidence(tenant_id, user_id, skill, kind, title, details, status, verified_by, assigned_reviewer_id, verified_at, expires_at, created_at) "
                "VALUES (1, ?, 'PostgreSQL', 'project', 'PG Lab', 'd', 'verified', ?, ?, '2026-12-01T00:00:00+00:00', '2028-12-01T00:00:00+00:00', '2026-12-01T00:00:00+00:00')",
                (priya_id, rev1_id, rev1_id),
            ).lastrowid
        )
        other_learner_ev_id = int(
            db.execute(
                "INSERT INTO evidence(tenant_id, user_id, skill, kind, title, details, status, verified_by, assigned_reviewer_id, verified_at, expires_at, created_at) "
                "VALUES (1, ?, 'PostgreSQL', 'project', 'Rahul PG', 'd', 'verified', ?, ?, '2026-12-01T00:00:00+00:00', '2028-12-01T00:00:00+00:00', '2026-12-01T00:00:00+00:00')",
                (rahul_id, rev1_id, rev1_id),
            ).lastrowid
        )

    with store.connection(tenant_id=2) as db:
        aarav_id = int(db.execute("SELECT id FROM users WHERE email='aarav@harbor.demo'").fetchone()["id"])

    with TestClient(app_main.app) as c:
        csrf_rev = _login(c, "reviewer@northstar.demo")
        base = {"node_type": "ASSERTION", "record_kind": "CURRENT_PROFICIENCY", "status": "VERIFIED", "proficiency_level": "L4", "target_user_id": priya_id}

        # Missing evidence_id -> 422
        assert c.post("/api/engines/ucev/nodes", headers={"X-CSRF-Token": csrf_rev}, json={**base, "node_key": "n-miss", "property_name": "PostgreSQL"}).status_code == 422
        # Expired evidence -> 422
        assert c.post("/api/engines/ucev/nodes", headers={"X-CSRF-Token": csrf_rev}, json={**base, "node_key": "n-exp", "property_name": "Kubernetes", "evidence_id": exp_ev_id}).status_code == 422
        # Unrelated skill evidence -> 422
        assert c.post("/api/engines/ucev/nodes", headers={"X-CSRF-Token": csrf_rev}, json={**base, "node_key": "n-unrel", "property_name": "Kubernetes", "evidence_id": valid_ev_id}).status_code == 422
        # Wrong learner's evidence -> 422
        assert c.post("/api/engines/ucev/nodes", headers={"X-CSRF-Token": csrf_rev}, json={**base, "node_key": "n-wrong-l", "property_name": "PostgreSQL", "evidence_id": other_learner_ev_id}).status_code == 422
        # Wrong tenant target -> 404
        assert c.post("/api/engines/ucev/nodes", headers={"X-CSRF-Token": csrf_rev}, json={**base, "node_key": "n-xt", "target_user_id": aarav_id, "property_name": "PostgreSQL", "evidence_id": valid_ev_id}).status_code == 404
        # Assigned, COI-clear reviewer + matching unexpired evidence -> 200
        assert c.post("/api/engines/ucev/nodes", headers={"X-CSRF-Token": csrf_rev}, json={**base, "node_key": "n-ok", "property_name": "PostgreSQL", "evidence_id": valid_ev_id}).status_code == 200
        c.post("/api/auth/logout", headers={"X-CSRF-Token": csrf_rev})

        # Unassigned reviewer -> 403
        csrf_r2 = _login(c, "rev2@northstar.demo")
        r_unass = c.post("/api/engines/ucev/nodes", headers={"X-CSRF-Token": csrf_r2}, json={**base, "node_key": "n-unass", "property_name": "PostgreSQL", "evidence_id": valid_ev_id})
        assert r_unass.status_code == 403 and r_unass.json()["detail"]["code"] == "UCEV_REVIEWER_NOT_ASSIGNED"
        assert unassigned_rev_id > 0

        # Active COI overrides even direct assignment -> 403
        with store.connection(tenant_id=1) as db:
            db.execute(
                "INSERT INTO reviewer_coi_declarations(tenant_id, target_type, target_id, student_id, reviewer_id, declaration_status, conflict_reason_code, rationale, created_at, updated_at) "
                "VALUES (1, 'evidence', ?, ?, ?, 'conflict_declared', 'personal_or_family', 'Conflict', '2026-12-30T00:00:00Z', '2026-12-30T00:00:00Z')",
                (valid_ev_id, priya_id, rev1_id),
            )
        c.post("/api/auth/logout", headers={"X-CSRF-Token": csrf_r2})
        csrf_rev = _login(c, "reviewer@northstar.demo")
        assert c.post("/api/engines/ucev/nodes", headers={"X-CSRF-Token": csrf_rev}, json={**base, "node_key": "n-coi", "property_name": "PostgreSQL", "evidence_id": valid_ev_id}).status_code == 403


# ==================== NEW-07: FAIR Recruiter Opportunity Ownership ====================

def test_new07_fair_recruiter_opportunity_scoping_and_missing_consent(tmp_path, monkeypatch):
    _setup_sqlite(tmp_path, monkeypatch, "new07.db")
    rec2_id = _create_user(tenant_id=1, name="Recruiter Two", email="rec2@northstar.demo", role="recruiter")
    _create_user(tenant_id=2, name="Recruiter T2", email="rec-t2@harbor.demo", role="recruiter")
    with store.connection(tenant_id=1) as db:
        rec1_id = int(db.execute("SELECT id FROM users WHERE email='recruiter@northstar.demo'").fetchone()["id"])

    with TestClient(app_main.app) as c:
        csrf_off = _login(c, "officer@northstar.demo")
        c.post("/api/engines/fair/opportunities/opp-a/owners", headers={"X-CSRF-Token": csrf_off}, json={"recruiter_id": rec1_id, "is_active": True})
        c.post("/api/engines/fair/opportunities/opp-b/owners", headers={"X-CSRF-Token": csrf_off}, json={"recruiter_id": rec2_id, "is_active": True})
        c.post("/api/engines/fair/opportunities/opp-inactive/owners", headers={"X-CSRF-Token": csrf_off}, json={"recruiter_id": rec1_id, "is_active": False})
        c.post("/api/auth/logout", headers={"X-CSRF-Token": csrf_off})

        # Rahul consents to recruiter_share and creates 3 evaluations
        csrf_r = _login(c, "rahul@northstar.demo")
        c.post("/api/consent", headers={"X-CSRF-Token": csrf_r}, json={"share_with_recruiters": True})
        for opp, req_consent in (("opp-a", ["r1"]), ("opp-b", ["r1"]), ("opp-inactive", ["r1"])):
            c.post("/api/engines/fair/evaluate", headers={"X-CSRF-Token": csrf_r}, json={
                "opportunity_id": opp,
                "requirements": [{"requirement_id": "r1", "requirement_class": "MANDATORY_PRACTICAL"}],
                "evidence_by_requirement": {"r1": {"status": "MET"}},
                "consented_requirement_ids": req_consent,
                "learner_attributes": {"name": "Rahul", "caste": "X", "skill": "SQL"},
                "blind_mode": False,
            })
        # Evaluation WITHOUT explicit consented_requirement_ids -> disclosed_matrix must be EMPTY
        c.post("/api/engines/fair/evaluate", headers={"X-CSRF-Token": csrf_r}, json={
            "opportunity_id": "opp-a",
            "requirements": [{"requirement_id": "r1", "requirement_class": "MANDATORY_PRACTICAL"}],
            "evidence_by_requirement": {"r1": {"status": "MET"}},
            "consented_requirement_ids": None,
        })
        c.post("/api/auth/logout", headers={"X-CSRF-Token": csrf_r})

        # Recruiter 1 sees ONLY opp-a (never opp-b or opp-inactive); missing consent discloses 0 rows
        _login(c, "recruiter@northstar.demo")
        evs1 = c.get("/api/engines/fair/evaluations").json()["evaluations"]
        assert {e["opportunity_id"] for e in evs1} == {"opp-a"}
        disclosed_lens = sorted(len(e["selective_disclosure"]["disclosed_matrix"]) for e in evs1)
        assert disclosed_lens == [0, 1]
        for e in evs1:
            assert e["selective_disclosure"]["blind_mode"] is True
            assert "caste" not in str(e["selective_disclosure"]["visible_attributes"])
        c.post("/api/auth/logout", headers={"X-CSRF-Token": c.get("/api/me").json()["csrf_token"]})

        # Recruiter 2 sees ONLY opp-b
        _login(c, "rec2@northstar.demo")
        evs2 = c.get("/api/engines/fair/evaluations").json()["evaluations"]
        assert {e["opportunity_id"] for e in evs2} == {"opp-b"}
        c.post("/api/auth/logout", headers={"X-CSRF-Token": c.get("/api/me").json()["csrf_token"]})

        # Cross-tenant recruiter sees zero evaluations
        _login(c, "rec-t2@harbor.demo")
        assert c.get("/api/engines/fair/evaluations").json()["evaluations"] == []


# ==================== NEW-08: CARE Decision Ownership ====================

def test_new08_care_decide_plan_owner_student_only(tmp_path, monkeypatch):
    _setup_sqlite(tmp_path, monkeypatch, "new08.db")
    _create_user(tenant_id=1, name="Admin T1", email="admin-care@northstar.demo", role="college_admin")

    with TestClient(app_main.app) as c:
        csrf_r = _login(c, "rahul@northstar.demo")
        plan_id = c.post(
            "/api/engines/care/plan",
            headers={"X-CSRF-Token": csrf_r},
            json={
                "learner_ref": "self",
                "learner_constraints": {"weekly_available_hours": 10, "initial_savings_inr": "1000"},
                "candidate_plans": [{"plan_id": "p1", "resource_status": "CONFIRMED_FREE", "weekly_hours_required": 3}],
            },
        ).json()["plan_id"]
        c.post("/api/auth/logout", headers={"X-CSRF-Token": csrf_r})

        for email in ("priya@northstar.demo", "officer@northstar.demo", "admin-care@northstar.demo", "recruiter@northstar.demo"):
            csrf = _login(c, email)
            r = c.post(f"/api/engines/care/plans/{plan_id}/decision", headers={"X-CSRF-Token": csrf}, json={"decision": "REJECT"})
            assert r.status_code == 403, (email, r.status_code)
            c.post("/api/auth/logout", headers={"X-CSRF-Token": csrf})

        # Officer keeps read-only visibility
        csrf_off = _login(c, "officer@northstar.demo")
        assert c.get("/api/engines/care/plans").status_code == 200
        c.post("/api/auth/logout", headers={"X-CSRF-Token": csrf_off})

        # Owning student can still decide
        csrf_r = _login(c, "rahul@northstar.demo")
        r_ok = c.post(f"/api/engines/care/plans/{plan_id}/decision", headers={"X-CSRF-Token": csrf_r}, json={"decision": "ACCEPT"})
        assert r_ok.status_code == 200 and r_ok.json()["decision_status"] == "ACCEPT"


# ==================== NEW-09: A7 Intent Precedence ====================

def test_new09_a0_a7_precedence_and_legitimate_routing():
    for blocked in (
        "evidence for a7",
        "plan drift prediction with a7",
        "predictive analytics",
        "A7",
        "upload artifact and run a7 drift",
        "check ope metrics",
    ):
        res = a0_orchestrator.route_intent(blocked)
        assert res["routed_agent"] is None, (blocked, res)
        assert res["blocked_reason"] == "A7_MANDATORILY_DISABLED", (blocked, res)

    assert a0_orchestrator.route_intent("upload github evidence")["routed_agent"] == "A1"
    assert a0_orchestrator.route_intent("help me plan my skill gap")["routed_agent"] == "A4"
    assert a0_orchestrator.route_intent("open opportunity notice")["routed_agent"] == "A6"


# ==================== NEW-10: CARE Context Metadata, UCEV Edge Oracle & UI Sidebar ====================

def test_new10_care_context_metadata_ucev_edge_oracle_and_sidebar(tmp_path, monkeypatch):
    mv = care.MasteryVector5D(K=0.5, P=0.5, R=0.5, T=0.4, I=0.3)
    out = care.pomdp_mastery_step(current=mv, action="PRACTICE", assistance_level="L3", observed_score=0.7, context="exam")["payload"]
    assert out["context_conditioning_status"] == "UNRESOLVED_DEFERRED_PHASE_V"
    assert out["coupled_joint_pomdp_implemented"] is False

    _setup_sqlite(tmp_path, monkeypatch, "new10.db")
    with TestClient(app_main.app) as c:
        csrf_p = _login(c, "priya@northstar.demo")
        c.post("/api/engines/ucev/nodes", headers={"X-CSRF-Token": csrf_p}, json={"node_key": "priya-hidden-k", "node_type": "EVIDENCE"})
        c.post("/api/auth/logout", headers={"X-CSRF-Token": csrf_p})

        csrf_r = _login(c, "rahul@northstar.demo")
        c.post("/api/engines/ucev/nodes", headers={"X-CSRF-Token": csrf_r}, json={"node_key": "rahul-src", "node_type": "EVIDENCE"})
        r_missing = c.post("/api/engines/ucev/edges", headers={"X-CSRF-Token": csrf_r}, json={"target_node_key": "rahul-src", "dnf_clauses": [["does-not-exist"]]})
        r_other = c.post("/api/engines/ucev/edges", headers={"X-CSRF-Token": csrf_r}, json={"target_node_key": "rahul-src", "dnf_clauses": [["priya-hidden-k"]]})
        assert r_missing.status_code == 404 and r_other.status_code == 404
        assert r_missing.json() == r_other.json()

    app_js = (REPO_ROOT / "web/app.js").read_text(encoding="utf-8")
    assert "Agents disabled (not implemented)" not in app_js
    assert "Contracts ready; inference &amp; autonomous agents disabled" in app_js


# ==================== Live PostgreSQL 16 Batch 8.1 Check (CI / Disposable Only) ====================

def test_batch81_postgres_rls_and_unique_proof(monkeypatch):
    pg_dsn = os.environ.get("SKILLGRAPH_TEST_PG_DSN")
    if not pg_dsn:
        pytest.skip("Set SKILLGRAPH_TEST_PG_DSN to run live PostgreSQL Batch 8.1 RLS & unique proof checks")

    monkeypatch.setenv("SKILLGRAPH_ENV", "test")
    monkeypatch.setenv("SKILLGRAPH_DB_BACKEND", "postgres")
    monkeypatch.setenv("SKILLGRAPH_DATABASE_URL", pg_dsn)
    monkeypatch.setenv("SKILLGRAPH_PG_APP_ROLE", "skillgraph_app")
    monkeypatch.setenv("SKILLGRAPH_PG_POOL_MIN", "2")
    monkeypatch.setenv("SKILLGRAPH_PG_POOL_MAX", "6")
    monkeypatch.setenv("SKILLGRAPH_ENABLE_DEMO", "true")
    monkeypatch.setenv("SKILLGRAPH_SEED_DEMO", "true")
    monkeypatch.setenv("SKILLGRAPH_COOKIE_SECURE", "false")
    store.close_db_pools()
    rate_limiter.reset()
    store.init_db()
    try:
        rd = store.check_db_readiness()
        assert rd["rls_active"] is True
        assert rd["rls_tables_verified"] == rd["rls_tables_expected"] == 40

        with store.connection(tenant_id=1) as c1:
            c1.execute(
                "INSERT INTO fair_opportunity_owners(tenant_id, opportunity_id, recruiter_id, is_active, created_by) "
                "VALUES (1, ?, 4, TRUE, 3) ON CONFLICT (tenant_id, opportunity_id, recruiter_id) DO NOTHING",
                (f"pg-b81-{int(time.time())}",),
            )
        with store.connection(tenant_id=2) as c2:
            assert c2.execute("SELECT COUNT(*) AS n FROM fair_opportunity_owners WHERE recruiter_id=4").fetchone()["n"] == 0
    finally:
        store.close_db_pools()
