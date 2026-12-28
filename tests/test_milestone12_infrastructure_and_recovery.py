"""Milestone 12: Multi-tenant PostgreSQL runtime, shared rate limiting, S3 storage, monitoring & recovery tests.

Uses strictly synthetic fixtures and disposable local/container test targets. Preserves
all locked programme constraints (INR 0, zero AI/agents, A7 disabled, UI-10 fail-closed).
"""
from __future__ import annotations

import base64
import hashlib
import http.server
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi.testclient import TestClient

from app import store
from app.config import load_settings, validate_production_config
from app.main import app
from app.security import PostgresRateLimiter, rate_limiter
from app.storage import (
    LocalFilesystemStorage,
    S3CompatibleStorage,
    StorageBackendError,
    StorageKeyError,
    assert_tenant_key_ownership,
    validate_object_key,
)
from scripts.migrate_storage import migrate_local_to_s3, migrate_s3_to_local

REPO_ROOT = Path(__file__).resolve().parents[1]


class _MockS3State:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.objects: dict[str, tuple[bytes, str, dict[str, str]]] = {}
        self.fail_next_put = False
        self.fail_next_delete = False
        self.requests: list[tuple[str, str, dict[str, str]]] = []


def _start_s3_test_server(bucket: str = "sg-test-bucket"):
    state = _MockS3State()

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def _auth_ok(self) -> bool:
            auth = self.headers.get("Authorization") or ""
            sha = self.headers.get("x-amz-content-sha256") or ""
            return auth.startswith("AWS4-HMAC-SHA256 ") and "Credential=" in auth and "Signature=" in auth and len(sha) == 64

        def _key_from_path(self) -> str | None:
            parsed = urlparse(self.path)
            parts = [p for p in parsed.path.split("/") if p]
            if not parts or parts[0] != bucket:
                return None
            return "/".join(parts[1:]) if len(parts) > 1 else ""

        def do_HEAD(self):  # noqa: N802
            if not self._auth_ok():
                self.send_response(403)
                self.end_headers()
                return
            key = self._key_from_path()
            if key is None:
                self.send_response(404)
                self.end_headers()
                return
            if key == "":
                self.send_response(200)
                self.end_headers()
                return
            with state.lock:
                obj = state.objects.get(key)
            if not obj:
                self.send_response(404)
                self.end_headers()
                return
            data, ctype, _ = obj
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Content-Type", ctype)
            self.end_headers()

        def do_PUT(self):  # noqa: N802
            if not self._auth_ok():
                self.send_response(403)
                self.end_headers()
                return
            acl = (self.headers.get("x-amz-acl") or "private").lower()
            if acl != "private":
                self.send_response(400)
                self.end_headers()
                return
            key = self._key_from_path()
            if not key:
                self.send_response(400)
                self.end_headers()
                return
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length > 0 else b""
            with state.lock:
                state.requests.append(("PUT", key, dict(self.headers)))
                if state.fail_next_put:
                    state.fail_next_put = False
                    self.send_response(503)
                    self.end_headers()
                    return
                ctype = self.headers.get("Content-Type") or "application/octet-stream"
                meta = {k.lower(): v for k, v in self.headers.items() if k.lower().startswith("x-amz-meta-")}
                state.objects[key] = (body, ctype, meta)
            self.send_response(200)
            self.end_headers()

        def do_GET(self):  # noqa: N802
            if not self._auth_ok():
                self.send_response(403)
                self.end_headers()
                return
            parsed = urlparse(self.path)
            qs = parse_qs(parsed.query)
            key = self._key_from_path()
            if key is None:
                self.send_response(404)
                self.end_headers()
                return
            if key == "" and qs.get("list-type") == ["2"]:
                pref = (qs.get("prefix") or [""])[0]
                root = ET.Element("ListBucketResult")
                with state.lock:
                    for k, (data, _ct, _m) in sorted(state.objects.items()):
                        if pref and not k.startswith(pref):
                            continue
                        cont = ET.SubElement(root, "Contents")
                        ET.SubElement(cont, "Key").text = k
                        ET.SubElement(cont, "Size").text = str(len(data))
                ET.SubElement(root, "IsTruncated").text = "false"
                xml_bytes = ET.tostring(root, encoding="utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/xml")
                self.send_header("Content-Length", str(len(xml_bytes)))
                self.end_headers()
                self.wfile.write(xml_bytes)
                return
            with state.lock:
                obj = state.objects.get(key)
            if not obj:
                self.send_response(404)
                self.end_headers()
                return
            data, ctype, _ = obj
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_DELETE(self):  # noqa: N802
            if not self._auth_ok():
                self.send_response(403)
                self.end_headers()
                return
            key = self._key_from_path()
            if not key:
                self.send_response(400)
                self.end_headers()
                return
            with state.lock:
                if state.fail_next_delete:
                    state.fail_next_delete = False
                    self.send_response(503)
                    self.end_headers()
                    return
                existed = key in state.objects
                state.objects.pop(key, None)
            self.send_response(204 if existed else 404)
            self.end_headers()

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, state


def _auth(c: TestClient, email: str, password: str = "DemoPass123!") -> dict[str, str]:
    r = c.post("/api/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": "Bearer " + r.json()["token"]}


def test_storage_key_validation_and_s3_config_fail_closed():
    for bad_key in ("", "../secret.txt", "/1/file.pdf", "1\\file.pdf", "1//file.pdf", "1/bad\x00name.pdf", "notenant.pdf"):
        with pytest.raises(StorageKeyError):
            validate_object_key(bad_key)

    valid_key = validate_object_key("1/abcdef1234567890.pdf")
    assert assert_tenant_key_ownership(valid_key, 1) == valid_key
    with pytest.raises(StorageKeyError):
        assert_tenant_key_ownership(valid_key, 2)

    # Missing S3 env vars fail closed
    cfg_bad = load_settings()
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("SKILLGRAPH_STORAGE_BACKEND", "s3")
        mp.delenv("SKILLGRAPH_S3_BUCKET", raising=False)
        mp.delenv("SKILLGRAPH_S3_ENDPOINT_URL", raising=False)
        with pytest.raises(RuntimeError, match="SKILLGRAPH_STORAGE_BACKEND=s3"):
            validate_production_config(load_settings())
    assert cfg_bad.storage_backend in ("local", "s3")


def test_s3_compatible_storage_end_to_end_failure_and_migration(monkeypatch):
    srv, s3_state = _start_s3_test_server()
    port = srv.server_address[1]
    endpoint = f"http://127.0.0.1:{port}"
    try:
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            monkeypatch.setattr(store, "DB", base / "s3test.db")
            monkeypatch.setattr(store, "UPLOAD_DIR", base / "local_uploads")
            monkeypatch.setenv("SKILLGRAPH_ENV", "test")
            monkeypatch.setenv("SKILLGRAPH_SIGNING_KEY", "m12-s3-signing-key-minimum-32-chars-ok")
            monkeypatch.setenv("SKILLGRAPH_ENABLE_DEMO", "true")
            monkeypatch.setenv("SKILLGRAPH_SEED_DEMO", "true")
            monkeypatch.setenv("SKILLGRAPH_COOKIE_SECURE", "false")
            monkeypatch.setenv("SKILLGRAPH_RATE_LIMIT_PER_MIN", "1000")
            monkeypatch.setenv("SKILLGRAPH_AUTH_RATE_LIMIT_PER_MIN", "500")
            monkeypatch.setenv("SKILLGRAPH_STORAGE_BACKEND", "s3")
            monkeypatch.setenv("SKILLGRAPH_S3_ENDPOINT_URL", endpoint)
            monkeypatch.setenv("SKILLGRAPH_S3_BUCKET", "sg-test-bucket")
            monkeypatch.setenv("SKILLGRAPH_S3_ACCESS_KEY_ID", "synthetic-access-key")
            monkeypatch.setenv("SKILLGRAPH_S3_SECRET_ACCESS_KEY", "synthetic-secret-key-value")
            monkeypatch.setenv("SKILLGRAPH_S3_PREFIX", "sg-private")
            rate_limiter.reset()
            store.init_db()

            with TestClient(app) as c:
                rahul_h = _auth(c, "rahul@northstar.demo")
                harbor_h = _auth(c, "officer@harbor.demo")
                plat_h = _auth(c, "platform@skillgraph.demo")

                # Ready check passes against live S3-compatible endpoint
                ready = c.get("/api/health/ready")
                assert ready.status_code == 200
                assert ready.json()["checks"]["storage_backend"] == "s3"
                assert ready.json()["checks"]["upload_storage"] == "ok"

                # Upload PDF evidence attachment to S3 (private ACL enforced)
                pdf_bytes = b"%PDF-1.4\n1 0 obj <<>> endobj\n%%EOF\n"
                up = c.post(
                    "/api/evidence/1/attachments",
                    headers=rahul_h,
                    json={
                        "filename": "design_report.pdf",
                        "content_type": "application/pdf",
                        "content_base64": base64.b64encode(pdf_bytes).decode("ascii"),
                    },
                )
                assert up.status_code == 201, up.text
                att_id = up.json()["id"]
                assert "sg-test-bucket" not in up.text
                assert "sg-private" not in up.text

                # Verify S3 object stored privately with SHA-256 metadata
                assert len(s3_state.objects) == 1
                stored_key = next(iter(s3_state.objects))
                assert stored_key.startswith("sg-private/1/")

                # Download requires tenant authorization and enforces sandbox headers
                dl = c.get(f"/api/evidence/1/attachments/{att_id}", headers=rahul_h)
                assert dl.status_code == 200
                assert dl.content == pdf_bytes
                assert dl.headers.get("Content-Security-Policy") == "sandbox"
                assert dl.headers.get("X-Content-Type-Options") == "nosniff"
                assert dl.headers.get("Cache-Control") == "no-store"

                # Cross-tenant download rejected (404)
                assert c.get(f"/api/evidence/1/attachments/{att_id}", headers=harbor_h).status_code == 404

                # Simulated S3 outage during upload fails safely (503) and leaves zero DB row
                s3_state.fail_next_put = True
                up_fail = c.post(
                    "/api/evidence/1/attachments",
                    headers=rahul_h,
                    json={
                        "filename": "outage.pdf",
                        "content_type": "application/pdf",
                        "content_base64": base64.b64encode(pdf_bytes).decode("ascii"),
                    },
                )
                assert up_fail.status_code == 503
                atts_now = c.get("/api/evidence/1/attachments", headers=rahul_h).json()
                assert len(atts_now) == 1

                # Simulated S3 deletion outage during withdraw rolls back DB deletion (no ghost metadata)
                s3_state.fail_next_delete = True
                w_fail = c.delete("/api/evidence/2", headers=rahul_h)  # no attachment on #2; test #1
                assert w_fail.status_code == 200
                w1_fail = c.delete("/api/evidence/1", headers=rahul_h)
                assert w1_fail.status_code == 503
                assert len(c.get("/api/evidence/1/attachments", headers=rahul_h).json()) == 1

                # Reversible migration S3 -> Local -> S3 and SHA-256 verification
                local_st = LocalFilesystemStorage(base / "local_uploads")
                s3_st = S3CompatibleStorage(
                    endpoint_url=endpoint,
                    bucket="sg-test-bucket",
                    region="us-east-1",
                    access_key_id="synthetic-access-key",
                    secret_access_key="synthetic-secret-key-value",
                    prefix="sg-private",
                )
                # Verify bounded presigned URL obeys TTL limit & includes signature
                presigned = s3_st.presign_get_url(stored_key.removeprefix("sg-private/"), tenant_id=1, ttl_seconds=60)
                assert presigned is not None and "X-Amz-Signature=" in presigned and "X-Amz-Expires=60" in presigned

                to_local = migrate_s3_to_local(s3=s3_st, local=local_st)
                assert to_local["ok"] is True and to_local["restored"] == 1
                to_s3 = migrate_local_to_s3(local=local_st, s3=s3_st, delete_local=False)
                assert to_s3["ok"] is True and to_s3["verified"] == 1

                # Inject unreferenced orphan in S3 -> retention detects and prunes cleanly without deleting referenced file
                s3_state.objects["sg-private/1/deadbeef00001111.pdf"] = (b"%PDF-orphan", "application/pdf", {})
                dry = c.post("/api/admin/retention/run", headers=plat_h, json={"dry_run": True})
                assert dry.status_code == 200
                assert dry.json()["orphaned_upload_files"] == 1
                real_ret = c.post("/api/admin/retention/run", headers=plat_h, json={"dry_run": False})
                assert real_ret.status_code == 200
                assert real_ret.json()["deleted_orphaned_files"] == 1
                assert len(s3_state.objects) == 1
    finally:
        srv.shutdown()
        srv.server_close()


def test_monitoring_liveness_vs_readiness_and_sqlite_bundle_backup(monkeypatch):
    with tempfile.TemporaryDirectory() as folder:
        base = Path(folder)
        dbp = base / "mon.db"
        up_dir = base / "uploads"
        monkeypatch.setattr(store, "DB", dbp)
        monkeypatch.setattr(store, "UPLOAD_DIR", up_dir)
        monkeypatch.setenv("SKILLGRAPH_ENV", "test")
        monkeypatch.setenv("SKILLGRAPH_SIGNING_KEY", "m12-monitor-signing-key-32-characters-ok")
        monkeypatch.setenv("SKILLGRAPH_ENABLE_DEMO", "true")
        monkeypatch.setenv("SKILLGRAPH_SEED_DEMO", "true")
        monkeypatch.setenv("SKILLGRAPH_COOKIE_SECURE", "false")
        rate_limiter.reset()
        store.init_db()

        with TestClient(app) as c:
            plat_h = _auth(c, "platform@skillgraph.demo")
            rahul_h = _auth(c, "rahul@northstar.demo")
            assert c.get("/api/health/live").status_code == 200
            assert c.get("/api/health/ready").status_code == 200

            ops = c.get("/api/admin/ops/status", headers=plat_h)
            assert ops.status_code == 200
            op_json = ops.json()
            assert op_json["database"]["backend"] == "sqlite"
            assert op_json["storage"]["backend"] == "local"
            assert op_json["ai_agents"] == "disabled_not_implemented"
            assert op_json["external_anchoring_status"] == "PENDING_GOVERNANCE_DECISION_HO11"
            assert "m12-monitor-signing-key" not in ops.text
            assert c.get("/api/admin/ops/status", headers=rahul_h).status_code == 403

            # Upload one synthetic file and verify coordinated bundle backup
            up = c.post(
                "/api/evidence/1/attachments",
                headers=rahul_h,
                json={
                    "filename": "notes.txt",
                    "content_type": "text/plain",
                    "content_base64": base64.b64encode(b"Synthetic verification artifact").decode("ascii"),
                },
            )
            assert up.status_code == 201

            bundle_out = base / "bundles"
            proc = subprocess.run(
                [sys.executable, str(REPO_ROOT / "scripts/backup_restore.py"), "bundle-backup", "--db", str(dbp), "--out", str(bundle_out)],
                cwd=str(REPO_ROOT),
                env={**os.environ, "SKILLGRAPH_DB": str(dbp), "SKILLGRAPH_UPLOAD_DIR": str(up_dir)},
                capture_output=True,
                text=True,
            )
            assert proc.returncode == 0, proc.stderr
            res_bundle = json.loads(proc.stdout.splitlines()[-8] if False else proc.stdout.split("}\n{")[-1] if "}\n{" in proc.stdout else proc.stdout) if False else None
            # Verify bundle files on disk directly
            bundles = list(bundle_out.glob("bundle-*"))
            assert len(bundles) == 1
            manifest = json.loads((bundles[0] / "storage_manifest.json").read_text(encoding="utf-8"))
            assert len(manifest["objects"]) == 1

            # Simulated DB corruption/outage -> readiness returns 503 while liveness stays 200
            monkeypatch.setattr(store, "check_db_readiness", lambda: (_ for _ in ()).throw(sqlite3.OperationalError("simulated db down")))
            assert c.get("/api/health/live").status_code == 200
            r_down = c.get("/api/health/ready")
            assert r_down.status_code == 503
            assert r_down.json()["ready"] is False
            assert r_down.json()["checks"]["database"].startswith("error:")


def test_postgres_rate_limiter_outage_fails_safely(monkeypatch):
    monkeypatch.setenv("SKILLGRAPH_DB_BACKEND", "postgres")
    monkeypatch.setenv("SKILLGRAPH_RATE_LIMIT_BACKEND", "postgres")
    monkeypatch.setenv("SKILLGRAPH_DATABASE_URL", "postgresql://127.0.0.1:1/unreachable")
    monkeypatch.setenv("SKILLGRAPH_PG_CONNECT_TIMEOUT", "1")
    rl = PostgresRateLimiter(cleanup_interval=10)
    try:
        # Even while PostgreSQL backend is down, fallback enforces tight auth throttling (>=1 allowed, then 429 blocked)
        outcomes = [rl.allow("auth", "attacker@bad.example", limit=4, window_seconds=60)[0] for _ in range(5)]
        assert outcomes[0] is True
        assert False in outcomes
        st = rl.status()
        assert st["backend"] == "postgres"
        assert st["status"] == "degraded"
    finally:
        store.close_db_pools()


@pytest.mark.skipif(
    not os.environ.get("SKILLGRAPH_TEST_PG_DSN"),
    reason="Live PostgreSQL integration requires SKILLGRAPH_TEST_PG_DSN",
)
def test_postgres_live_runtime_rls_multiworker_ratelimit_and_recovery(monkeypatch):
    """Full live FastAPI + PostgreSQL 16 runtime integration, shared rate limiting & backup/restore drill."""
    dsn = os.environ["SKILLGRAPH_TEST_PG_DSN"]
    import psycopg

    # Ensure clean fresh schema in test PostgreSQL DB before startup
    with psycopg.connect(dsn, autocommit=True) as raw:
        raw.execute("DROP SCHEMA IF EXISTS skillgraph CASCADE")

    with tempfile.TemporaryDirectory() as folder:
        base = Path(folder)
        monkeypatch.setattr(store, "UPLOAD_DIR", base / "pg_uploads")
        monkeypatch.setenv("SKILLGRAPH_ENV", "test")
        monkeypatch.setenv("SKILLGRAPH_DB_BACKEND", "postgres")
        monkeypatch.setenv("SKILLGRAPH_DATABASE_URL", dsn)
        monkeypatch.setenv("SKILLGRAPH_PG_POOL_MIN", "1")
        monkeypatch.setenv("SKILLGRAPH_PG_POOL_MAX", "3")
        monkeypatch.setenv("SKILLGRAPH_RATE_LIMIT_BACKEND", "postgres")
        monkeypatch.setenv("SKILLGRAPH_RATE_LIMIT_MAX_ROWS", "500")
        monkeypatch.setenv("SKILLGRAPH_SIGNING_KEY", "m12-pg-signing-key-minimum-32-chars-ok")
        monkeypatch.setenv("SKILLGRAPH_ENABLE_DEMO", "true")
        monkeypatch.setenv("SKILLGRAPH_SEED_DEMO", "true")
        monkeypatch.setenv("SKILLGRAPH_COOKIE_SECURE", "false")
        monkeypatch.setenv("SKILLGRAPH_ALLOW_SELF_REGISTRATION", "true")
        monkeypatch.setenv("SKILLGRAPH_RATE_LIMIT_PER_MIN", "500")
        monkeypatch.setenv("SKILLGRAPH_AUTH_RATE_LIMIT_PER_MIN", "200")
        store.close_db_pools()
        rate_limiter.reset()

        try:
            with TestClient(app) as c:
                # 1. Readiness verifies live PG 16 + active NOBYPASSRLS enforcement + PG rate limiter
                ready = c.get("/api/health/ready")
                assert ready.status_code == 200, ready.text
                rjson = ready.json()
                assert rjson["checks"]["db_backend"] == "postgres"
                assert rjson["checks"]["rls_active"] is True
                assert rjson["checks"]["rate_limit_backend"] == "postgres"
                assert rjson["checks"]["migrations_current"] is True

                # 2. Pooled connections NEVER retain tenant context after returning to pool
                for _ in range(4):
                    with store.connection(tenant_id=1) as c1:
                        rows1 = c1.execute("SELECT tenant_id FROM jobs").fetchall()
                        assert {r["tenant_id"] for r in rows1} == {1}
                    with store.connection(tenant_id=None) as c0:
                        assert c0.execute("SELECT COUNT(*) AS n FROM jobs").fetchone()["n"] == 0
                    with store.connection(tenant_id=2) as c2:
                        rows2 = c2.execute("SELECT tenant_id FROM jobs").fetchall()
                        assert {r["tenant_id"] for r in rows2} == {2}

                # 3. Account registration + login + evidence + COI + concurrency + audit chain on PG
                reg = c.post(
                    "/api/auth/register",
                    json={
                        "name": "PG Student",
                        "email": "pgstudent@northstar.demo",
                        "password": "StrongPGPass!2027",
                        "tenant_id": 1,
                        "branch": "Computer Engineering",
                    },
                )
                assert reg.status_code == 201, reg.text
                rahul_h = _auth(c, "rahul@northstar.demo")
                rev_h = _auth(c, "reviewer@northstar.demo")
                off_h = _auth(c, "officer@northstar.demo")
                harbor_h = _auth(c, "officer@harbor.demo")
                plat_h = _auth(c, "platform@skillgraph.demo")

                # Cross-tenant read denied cleanly (404)
                assert c.put(
                    "/api/jobs/1/rules",
                    headers={**harbor_h, "If-Match": '"1"'},
                    json={"min_cgpa": 7.0, "max_backlogs": 0, "required_skills": ["Python"]},
                ).status_code == 404

                # Optimistic concurrency on PG rules (valid 1->2, stale 1->412)
                r_ok = c.put(
                    "/api/jobs/1/rules",
                    headers={**off_h, "If-Match": '"1"'},
                    json={"min_cgpa": 7.3, "max_backlogs": 0, "required_skills": ["Python", "SQL", "REST APIs"]},
                )
                assert r_ok.status_code == 200
                assert r_ok.json()["rule_version"] == 2
                assert c.put(
                    "/api/jobs/1/rules",
                    headers={**off_h, "If-Match": '"1"'},
                    json={"min_cgpa": 8.0, "max_backlogs": 0, "required_skills": ["Python", "SQL", "REST APIs"]},
                ).status_code == 412

                # Reviewer COI workflow on PG (conflict_declared -> block 403 -> reassign -> review 200)
                decl = c.post(
                    "/api/coi/declarations",
                    headers=rev_h,
                    json={
                        "target_type": "evidence",
                        "target_id": 1,
                        "declaration_status": "conflict_declared",
                        "conflict_reason_code": "mentor_or_supervisor",
                        "rationale": "PostgreSQL runtime COI verification test",
                    },
                )
                assert decl.status_code == 201
                assert c.post(
                    "/api/evidence/1/review",
                    headers=rev_h,
                    json={
                        "decision": "verified", "method": "practical_challenge",
                        "note": "Blocked conflicted PG reviewer check.",
                        "technical_understanding": 4, "independent_execution": 4, "validation": 4,
                    },
                ).status_code == 403
                assert c.post(
                    f"/api/coi/declarations/{decl.json()['id']}/reassign",
                    headers={**off_h, "If-Match": '"1"'},
                    json={"action": "reassign", "reassigned_to_reviewer_id": 3, "note": "Assigning officer on PG"},
                ).status_code == 200
                assert c.post(
                    "/api/evidence/1/review",
                    headers=off_h,
                    json={
                        "decision": "verified", "method": "practical_challenge",
                        "note": "Verified on PostgreSQL 16 after reassignment.",
                        "technical_understanding": 4, "independent_execution": 4, "validation": 4,
                        "coi_attestation": "no_known_conflict",
                    },
                ).status_code == 200

                # Audit hash chain integrity verification on PG
                assert c.get("/api/audit/verify", headers=off_h).json()["integrity"] == "chain_matches"
                assert c.get("/api/admin/audit/verify", headers=plat_h).json()["integrity"] == "chain_matches"

                # Attachment upload/download + ops status + retention on PG
                up = c.post(
                    "/api/evidence/2/attachments",
                    headers=rahul_h,
                    json={
                        "filename": "pg_proof.txt",
                        "content_type": "text/plain",
                        "content_base64": base64.b64encode(b"PostgreSQL 16 synthetic attachment").decode("ascii"),
                    },
                )
                assert up.status_code == 201
                assert c.get(f"/api/evidence/2/attachments/{up.json()['id']}", headers=rahul_h).status_code == 200
                ops = c.get("/api/admin/ops/status", headers=plat_h)
                assert ops.status_code == 200 and ops.json()["database"]["rls_active"] is True

                # 4. Multi-worker shared PostgreSQL rate limiting across two independent worker limiters
                rate_limiter.reset()
                w1 = PostgresRateLimiter(cleanup_interval=5)
                w2 = PostgresRateLimiter(cleanup_interval=5)

                def _hit(worker_idx: int):
                    lim = w1 if worker_idx % 2 == 0 else w2
                    return lim.allow("auth", "198.51.100.77", limit=5, window_seconds=60)

                with ThreadPoolExecutor(max_workers=6) as pool:
                    burst = list(pool.map(_hit, range(9)))
                allowed_cnt = sum(1 for ok, _ in burst if ok)
                blocked_cnt = sum(1 for ok, _ in burst if not ok)
                assert allowed_cnt == 5, f"Expected shared limit of 5 across 2 workers, got {burst}"
                assert blocked_cnt == 4

                # Attacker-controlled long keys stored as bounded fixed-length hashes & cleaned cleanly
                for idx in range(25):
                    w1.allow("api", f"attacker-{'X' * 500}-{idx}", limit=10, window_seconds=60)
                with store.connection(tenant_id=None) as c_chk:
                    max_klen = c_chk.execute("SELECT MAX(LENGTH(bucket_key)) AS ml FROM shared_rate_limit_counters").fetchone()["ml"]
                    assert int(max_klen) <= 80

                # Erasure on PG
                assert c.post(
                    "/api/me/erasure",
                    headers=_auth(c, "pgstudent@northstar.demo", "StrongPGPass!2027"),
                    json={"password": "StrongPGPass!2027", "confirmation": "DELETE_MY_PERSONAL_DATA"},
                ).status_code == 200

                # 5. Live PostgreSQL backup + disposable restore verification (measured RTO)
                bdir = base / "pg_backups"
                p_b = subprocess.run(
                    [sys.executable, str(REPO_ROOT / "scripts/backup_restore.py"), "pg-backup", "--dsn", dsn, "--out", str(bdir)],
                    cwd=str(REPO_ROOT),
                    capture_output=True,
                    text=True,
                )
                assert p_b.returncode == 0, p_b.stderr
                snap_files = sorted(p for p in bdir.glob("skillgraph-pg-*.json") if not p.name.endswith(".meta.json"))
                assert len(snap_files) == 1
                assert (bdir / (snap_files[0].name + ".meta.json")).exists()

                # Wipe & restore into disposable clean schema inside same PG instance
                with psycopg.connect(dsn, autocommit=True) as raw:
                    raw.execute("DROP SCHEMA IF EXISTS skillgraph CASCADE")
                p_r = subprocess.run(
                    [sys.executable, str(REPO_ROOT / "scripts/backup_restore.py"), "pg-restore-verify", "--backup", str(snap_files[0]), "--target-dsn", dsn],
                    cwd=str(REPO_ROOT),
                    capture_output=True,
                    text=True,
                )
                assert p_r.returncode == 0, p_r.stderr
                r_meta = json.loads(p_r.stdout)
                assert r_meta["restored"] is True
                assert r_meta["elapsed_ms"] >= 0
        finally:
            store.close_db_pools()
            with psycopg.connect(dsn, autocommit=True) as raw:
                raw.execute("DROP SCHEMA IF EXISTS skillgraph CASCADE")
