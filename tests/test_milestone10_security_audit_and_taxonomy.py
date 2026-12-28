"""Milestone 10 security-failure ledger, idempotency, erasure hygiene, audit checkpoints & taxonomy tests.

Uses ONLY synthetic fixtures inside isolated temporary directories. Preserves all locked programme constraints.
"""
from __future__ import annotations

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
from app.config import load_settings
from app.main import app
from app.security import rate_limiter

REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def m10_client(monkeypatch):
    with tempfile.TemporaryDirectory() as folder:
        base = Path(folder)
        monkeypatch.setattr(store, "DB", base / "m10.db")
        monkeypatch.setattr(store, "UPLOAD_DIR", base / "uploads")
        monkeypatch.setenv("SKILLGRAPH_ENV", "test")
        monkeypatch.setenv("SKILLGRAPH_SIGNING_KEY", "test-signing-key-minimum-32-characters-long-1234")
        monkeypatch.setenv("SKILLGRAPH_ENABLE_DEMO", "true")
        monkeypatch.setenv("SKILLGRAPH_SEED_DEMO", "true")
        monkeypatch.setenv("SKILLGRAPH_COOKIE_SECURE", "false")
        monkeypatch.setenv("SKILLGRAPH_RATE_LIMIT_PER_MIN", "500")
        monkeypatch.setenv("SKILLGRAPH_AUTH_RATE_LIMIT_PER_MIN", "200")
        monkeypatch.setenv("SKILLGRAPH_LOCKOUT_THRESHOLD", "3")
        rate_limiter.reset()
        store.init_db()
        with TestClient(app) as c:
            yield c, base


def _auth(c: TestClient, email: str, password: str = "DemoPass123!") -> dict:
    r = c.post("/api/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": "Bearer " + r.json()["token"]}


def test_migration_008_immutability_and_idempotency_triggers(m10_client):
    c, _ = m10_client
    plat_h = _auth(c, "platform@skillgraph.demo")
    rahul_h = _auth(c, "rahul@northstar.demo")

    # Trigger a security failure (invalid SSRF URL)
    bad = c.post(
        "/api/evidence",
        headers=rahul_h,
        json={"skill": "Python", "kind": "project", "title": "Local probe", "source_url": "https://127.0.0.1/secret"},
    )
    assert bad.status_code == 400
    sec_list = c.get("/api/admin/security-failures", headers=plat_h)
    assert sec_list.status_code == 200
    assert sec_list.json()["pii_exposed"] is False
    assert any(it["failure_code"] == "INVALID_OR_SSRF_URL" for it in sec_list.json()["items"])

    # Non-platform roles cannot read security failure ledger
    assert c.get("/api/admin/security-failures", headers=rahul_h).status_code == 403

    with store.connection() as conn:
        sec_id = conn.execute("SELECT id FROM security_failure_audit LIMIT 1").fetchone()["id"]
        with pytest.raises(sqlite3.DatabaseError, match="SECURITY_AUDIT_IMMUTABLE"):
            conn.execute("UPDATE security_failure_audit SET detail='tampered' WHERE id=?", (sec_id,))
        with pytest.raises(sqlite3.DatabaseError, match="SECURITY_AUDIT_IMMUTABLE"):
            conn.execute("DELETE FROM security_failure_audit WHERE id=?", (sec_id,))
        with pytest.raises(sqlite3.DatabaseError, match="TENANT_ISOLATION_VIOLATION"):
            conn.execute(
                "INSERT INTO idempotency_records(tenant_id, user_id, endpoint_key, idempotency_key, request_hash, status_code, response_json, created_at) "
                "VALUES (2, 1, 'POST:/api/evidence', 'cross-tenant-k', 'abc', 200, '{}', '2026-12-28T00:00:00+00:00')"
            )


def test_idempotency_replay_and_conflict_detection(m10_client):
    c, _ = m10_client
    rahul_h = _auth(c, "rahul@northstar.demo")
    rev_h = _auth(c, "reviewer@northstar.demo")
    plat_h = _auth(c, "platform@skillgraph.demo")

    payload = {"skill": "SQL", "kind": "project", "title": "Idempotent SQL Lab", "details": "Indexed join lab"}
    r1 = c.post("/api/evidence", headers={**rahul_h, "Idempotency-Key": "idem-ev-001"}, json=payload)
    assert r1.status_code == 200
    eid = r1.json()["id"]

    # Exact replay returns identical id without creating a duplicate row
    r2 = c.post("/api/evidence", headers={**rahul_h, "Idempotency-Key": "idem-ev-001"}, json=payload)
    assert r2.status_code == 200
    assert r2.json()["id"] == eid

    # Mismatched payload with same Idempotency-Key -> 409 Conflict + security_failure_audit row
    conflict = c.post(
        "/api/evidence",
        headers={**rahul_h, "Idempotency-Key": "idem-ev-001"},
        json={**payload, "title": "Different Altered Title"},
    )
    assert conflict.status_code == 409
    sec_items = c.get("/api/admin/security-failures", headers=plat_h).json()["items"]
    assert any(it["failure_code"] == "IDEMPOTENCY_KEY_REUSE_MISMATCH" for it in sec_items)

    # Idempotent review replay
    rev_body = {
        "decision": "verified",
        "method": "practical_challenge",
        "note": "Verified query execution plan cleanly.",
        "technical_understanding": 4,
        "independent_execution": 4,
        "validation": 4,
    }
    rv1 = c.post(f"/api/evidence/{eid}/review", headers={**rev_h, "Idempotency-Key": "idem-rev-001"}, json=rev_body)
    assert rv1.status_code == 200
    rv2 = c.post(f"/api/evidence/{eid}/review", headers={**rev_h, "Idempotency-Key": "idem-rev-001"}, json=rev_body)
    assert rv2.status_code == 200
    assert rv2.json()["id"] == eid


def test_erasure_scrubs_application_snapshots_and_mock_topics(m10_client):
    c, _ = m10_client
    rahul_h = _auth(c, "rahul@northstar.demo")
    rev_h = _auth(c, "reviewer@northstar.demo")
    off_h = _auth(c, "officer@northstar.demo")

    # Verify SQL for Rahul so he can apply to Nimbus (id=1: Python, SQL, REST APIs)
    for skill in ("SQL", "REST APIs"):
        eid = c.post("/api/evidence", headers=rahul_h, json={"skill": skill, "kind": "project", "title": f"{skill} artifact"}).json()["id"]
        c.post(
            f"/api/evidence/{eid}/review",
            headers=rev_h,
            json={"decision": "verified", "method": "practical_challenge", "note": "Verified practical competency.", "technical_understanding": 4, "independent_execution": 4, "validation": 4},
        )
    # Also verify Python (id=1)
    c.post(
        "/api/evidence/1/review",
        headers=rev_h,
        json={"decision": "verified", "method": "practical_challenge", "note": "Verified Python competency cleanly.", "technical_understanding": 4, "independent_execution": 4, "validation": 4},
    )
    c.patch("/api/jobs/1/state", headers=off_h, json={"state": "open"})
    app_res = c.post("/api/jobs/1/apply", headers=rahul_h)
    assert app_res.status_code == 200 and app_res.json()["status"] == "pending_officer_review"
    app_id = app_res.json()["application_id"]

    # Submit a practice mock
    c.post("/api/mock/submit", headers=rahul_h, json={"role": "backend", "answers": {}, "interview_reflection": "Explained DB normalization clearly."})

    # Verify snapshot contains CGPA/branch BEFORE erasure
    with store.connection() as conn:
        pre = conn.execute("SELECT rule_snapshot, student_competency_snapshot FROM applications WHERE id=?", (app_id,)).fetchone()
        assert "8.2" in pre["student_competency_snapshot"]
        assert "criteria" in json.loads(pre["rule_snapshot"])

    # Execute account erasure
    er = c.post("/api/me/erasure", headers=rahul_h, json={"password": "DemoPass123!", "confirmation": "DELETE_MY_PERSONAL_DATA"})
    assert er.status_code == 200 and er.json()["erased"] is True

    # Snapshots & mock metadata scrubbed; non-PII rule metadata and audit chain intact
    with store.connection() as conn:
        post = conn.execute("SELECT rule_snapshot, student_competency_snapshot FROM applications WHERE id=?", (app_id,)).fetchone()
        comp = json.loads(post["student_competency_snapshot"])
        rs = json.loads(post["rule_snapshot"])
        assert comp.get("erased") is True and "cgpa" not in comp and "branch" not in comp
        assert rs.get("erased") is True and "criteria" not in rs
        mk = conn.execute("SELECT role, weak_topics FROM mocks WHERE user_id=1").fetchone()
        assert mk["role"] == "[erased]" and mk["weak_topics"] == "[]"

    assert c.get("/api/audit/verify", headers=off_h).json()["integrity"] == "chain_matches"


def test_attachment_quotas_sandbox_header_and_orphan_retention(m10_client):
    c, base = m10_client
    rahul_h = _auth(c, "rahul@northstar.demo")
    plat_h = _auth(c, "platform@skillgraph.demo")

    eid = c.post("/api/evidence", headers=rahul_h, json={"skill": "Git", "kind": "project", "title": "Quota test repo"}).json()["id"]
    for i in range(5):
        up = c.post(
            f"/api/evidence/{eid}/attachments",
            headers={**rahul_h, "Content-Type": "text/plain", "X-Filename": f"note_{i}.txt"},
            content=f"Valid evidence note #{i}\n".encode("utf-8"),
        )
        assert up.status_code == 201, up.text
        att_id = up.json()["id"]

    # 6th attachment on same evidence item rejected (409)
    over_count = c.post(
        f"/api/evidence/{eid}/attachments",
        headers={**rahul_h, "Content-Type": "text/plain", "X-Filename": "note_6.txt"},
        content=b"Should hit 5-attachment limit\n",
    )
    assert over_count.status_code == 409

    # Download includes sandbox CSP and nosniff
    dl = c.get(f"/api/evidence/{eid}/attachments/{att_id}", headers=rahul_h)
    assert dl.status_code == 200
    assert dl.headers.get("Content-Security-Policy") == "sandbox"
    assert dl.headers.get("X-Content-Type-Options") == "nosniff"

    # Write unreferenced orphan file and test dry-run + live retention sweep
    orphan = base / "uploads" / "1" / "orphaned_artifact.txt"
    orphan.parent.mkdir(parents=True, exist_ok=True)
    orphan.write_text("orphaned temp data", encoding="utf-8")

    dry = c.post("/api/admin/retention/run", headers=plat_h, json={"dry_run": True})
    assert dry.status_code == 200 and dry.json()["orphaned_upload_files"] == 1 and dry.json()["deleted_orphaned_files"] == 0
    assert orphan.exists()

    live = c.post("/api/admin/retention/run", headers=plat_h, json={"dry_run": False})
    assert live.status_code == 200 and live.json()["deleted_orphaned_files"] == 1
    assert not orphan.exists()
    # Active attachment remains on disk
    assert len(list((base / "uploads" / "1").glob("*.txt"))) == 5


def test_session_management_privacy_notice_and_consent_history(m10_client):
    c, _ = m10_client
    h1 = _auth(c, "officer@northstar.demo")
    h2 = _auth(c, "officer@northstar.demo")

    sess_res = c.get("/api/auth/sessions", headers=h2)
    assert sess_res.status_code == 200
    sessions = sess_res.json()["sessions"]
    assert len(sessions) == 2
    assert sum(1 for s in sessions if s["is_current"]) == 1
    # Never leak raw jti or csrf_token
    assert "csrf_token" not in json.dumps(sess_res.json())

    other_ref = next(s["session_ref"] for s in sessions if not s["is_current"])
    rev = c.delete(f"/api/auth/sessions/{other_ref}", headers=h2)
    assert rev.status_code == 200 and rev.json()["revoked"] is True
    assert c.get("/api/me", headers=h1).status_code == 401
    assert c.get("/api/me", headers=h2).status_code == 200

    notice = c.get("/api/privacy/notice").json()
    assert notice["ai_model_in_use"] is False
    assert notice["agents_implemented"] is False
    assert notice["a7_status"] == "MANDATORILY_DISABLED"
    assert notice["legal_signoff_status"] == "PENDING_DECISION"

    rahul_h = _auth(c, "rahul@northstar.demo")
    c.post("/api/consent", headers=rahul_h, json={"share_with_recruiters": True})
    c.post("/api/consent", headers=rahul_h, json={"share_with_recruiters": False})
    ch = c.get("/api/me/consent-history", headers=rahul_h)
    assert ch.status_code == 200 and len(ch.json()["history"]) >= 2


def test_audit_checkpoint_export_and_offline_cli_verifier(m10_client, tmp_path: Path):
    c, _ = m10_client
    off_h = _auth(c, "officer@northstar.demo")
    plat_h = _auth(c, "platform@skillgraph.demo")

    t_cp = c.get("/api/audit/checkpoint", headers=off_h)
    assert t_cp.status_code == 200
    cp_json = t_cp.json()
    assert cp_json["scope"] == "tenant"
    assert cp_json["integrity"] == "chain_matches"
    assert cp_json["external_anchoring_status"] == "PENDING_GOVERNANCE_DECISION_HO11"

    p_cp = c.get("/api/admin/audit/checkpoint", headers=plat_h)
    assert p_cp.status_code == 200 and p_cp.json()["scope"] == "platform"

    cp_file = tmp_path / "checkpoint.json"
    cp_file.write_text(json.dumps(cp_json), encoding="utf-8")
    ev_file = tmp_path / "events.json"
    with store.connection() as conn:
        events = [dict(r) for r in conn.execute("SELECT id, digest FROM audit_events WHERE tenant_id=1 ORDER BY id ASC")]
    ev_file.write_text(json.dumps(events), encoding="utf-8")

    skey = load_settings().effective_signing_key
    ok_proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts/verify_audit_checkpoint.py"), "--checkpoint", str(cp_file), "--events", str(ev_file), "--signing-key", skey],
        capture_output=True, text=True,
    )
    assert ok_proc.returncode == 0, ok_proc.stdout + ok_proc.stderr
    assert json.loads(ok_proc.stdout)["valid"] is True

    # Tampered Merkle root fails fail-closed verification
    cp_bad = dict(cp_json, merkle_root_sha256="0" * 64)
    cp_bad_file = tmp_path / "checkpoint_bad.json"
    cp_bad_file.write_text(json.dumps(cp_bad), encoding="utf-8")
    bad_proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts/verify_audit_checkpoint.py"), "--checkpoint", str(cp_bad_file), "--events", str(ev_file), "--signing-key", skey],
        capture_output=True, text=True,
    )
    assert bad_proc.returncode == 2
    assert json.loads(bad_proc.stdout)["valid"] is False


def test_taxonomy_normalization_expiry_sweep_notifications_and_role_mock(m10_client):
    c, _ = m10_client
    rahul_h = _auth(c, "rahul@northstar.demo")
    rev_h = _auth(c, "reviewer@northstar.demo")
    off_h = _auth(c, "officer@northstar.demo")

    tax = c.get("/api/skills/taxonomy", headers=rahul_h)
    assert tax.status_code == 200
    assert tax.json()["competency_level_equivalence"] == "UNRESOLVED_FAIL_CLOSED"

    # Alias normalization: "js" -> "JavaScript", "postgres" -> "PostgreSQL"
    assert c.post("/api/skills/claim", headers=rahul_h, json={"skill": "js"}).json()["skill"] == "JavaScript"
    assert c.post("/api/skills/claim", headers=rahul_h, json={"skill": "postgres"}).json()["skill"] == "PostgreSQL"
    profile = c.get("/api/me/profile", headers=rahul_h).json()
    js_entry = next(s for s in profile["skills"] if s["name"] == "JavaScript")
    assert js_entry["domain"] == "Web Frontend"

    # Verify Python evidence #1, then expire it to test notifications & officer expiry sweep
    c.post(
        "/api/evidence/1/review",
        headers=rev_h,
        json={"decision": "verified", "method": "practical_challenge", "note": "Verified Python artifact cleanly.", "technical_understanding": 4, "independent_execution": 4, "validation": 4},
    )
    past = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat(timespec="seconds")
    with store.connection() as conn:
        conn.execute("UPDATE evidence SET expires_at=? WHERE id=1", (past,))

    notifs = c.get("/api/notifications", headers=rahul_h).json()
    assert any(n["kind"] == "competency_expired" for n in notifs["items"])

    sw1 = c.post("/api/officer/expiry-sweep", headers=off_h)
    assert sw1.status_code == 200 and sw1.json()["students_swept"] == 1 and sw1.json()["decisions_recorded"] >= 1
    # Running again without new expiries is idempotent
    sw2 = c.post("/api/officer/expiry-sweep", headers=off_h)
    assert sw2.status_code == 200 and sw2.json()["students_swept"] == 0

    # Role-scoped deterministic practice questions
    q_emb = c.get("/api/mock/questions?role=embedded", headers=rahul_h).json()
    assert q_emb["role"] == "embedded" and len(q_emb["questions"]) == 32
    assert any(q["topic"] == "Embedded Systems" for q in q_emb["questions"])
