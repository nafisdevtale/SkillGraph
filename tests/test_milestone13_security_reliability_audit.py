"""Batch 5 Deep Security Audit, Reliability Hardening & Live Interoperability Tests."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from fastapi.testclient import TestClient

from app import migrations, store
from app.config import load_settings, validate_production_config
from app.main import _client_ip, app
from app.security import InMemoryRateLimiter, PostgresRateLimiter, RateLimiterOutageError, rate_limiter
from app.storage import LocalFilesystemStorage, S3CompatibleStorage, StorageBackendError, StorageKeyError
from scripts.backup_restore import cmd_bundle_backup, cmd_bundle_restore_verify, cmd_bundle_verify
from scripts.migrate_storage import migrate_local_to_s3, migrate_s3_to_local

REPO_ROOT = Path(__file__).resolve().parents[1]


def _auth(client: TestClient, email: str, password: str = "DemoPass123!") -> dict[str, str]:
    r = client.post("/api/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def test_sql_translator_adversarial_comments_quotes_dollar_and_jsonb():
    # Comments and literals containing '?' or apostrophes must never corrupt placeholder translation
    q1 = (
        "-- don't rewrite ? in line comments\n"
        "SELECT id, /* nested /* ? */ ? comment */ \"col?name\", "
        "'it''s ? safe', E'backslash \\' ? test', $tag$dollar ? quoted returning on conflict$tag$, "
        "payload ?| array['a','b'], payload ?& array['x'] "
        "FROM audit_events WHERE tenant_id=? AND action=?"
    )
    t1, ret1 = store._translate_sql_to_postgres(q1)
    assert ret1 is False
    assert "-- don't rewrite ? in line comments" in t1
    assert "/* nested /* ? */ ? comment */" in t1
    assert '"col?name"' in t1
    assert "'it''s ? safe'" in t1
    assert "E'backslash \\' ? test'" in t1
    assert "$tag$dollar ? quoted returning on conflict$tag$" in t1
    assert "payload ?|" in t1 and "payload ?&" in t1
    assert t1.endswith("WHERE tenant_id=%s AND action=%s")

    # Literals/comments containing 'returning' or 'on conflict' must not suppress RETURNING id
    q2 = "/* on conflict */ INSERT OR IGNORE INTO evidence(tenant_id, user_id, skill, kind, title) VALUES (?, ?, ?, ?, 'returning to campus')"
    t2, ret2 = store._translate_sql_to_postgres(q2)
    assert ret2 is True
    assert "ON CONFLICT DO NOTHING" in t2
    assert t2.endswith("RETURNING id")


def test_proxy_trusted_ip_normalization_and_config_guards(monkeypatch):
    # Direct untrusted peer attempting XFF spoofing -> XFF ignored
    monkeypatch.setenv("SKILLGRAPH_TRUSTED_PROXIES", "127.0.0.1/32")
    req_untrusted = SimpleNamespace(
        client=SimpleNamespace(host="198.51.100.42"),
        headers={"X-Forwarded-For": "127.0.0.1, 10.0.0.1"},
    )
    assert _client_ip(req_untrusted) == "198.51.100.42"

    # Trusted proxy strips trusted right-hand hops and ignores attacker left-most spoofed IP
    req_trusted = SimpleNamespace(
        client=SimpleNamespace(host="127.0.0.1"),
        headers={"X-Forwarded-For": "203.0.113.99, 198.51.100.77, 127.0.0.1"},
    )
    assert _client_ip(req_trusted) == "198.51.100.77"

    # Garbage/spoofed header value falls back safely to validated peer IP
    req_bad_xff = SimpleNamespace(
        client=SimpleNamespace(host="127.0.0.1"),
        headers={"X-Forwarded-For": "not-an-ip-spoof\r\n"},
    )
    assert _client_ip(req_bad_xff) == "127.0.0.1"

    # Fail-closed config checks for unsafe identifiers, CIDRs, pool bounds, and S3 creds in URL
    monkeypatch.setenv("SKILLGRAPH_PG_APP_ROLE", "bad; DROP TABLE users")
    with pytest.raises(RuntimeError, match="SKILLGRAPH_PG_APP_ROLE"):
        load_settings()
    monkeypatch.setenv("SKILLGRAPH_PG_APP_ROLE", "skillgraph_app")

    monkeypatch.setenv("SKILLGRAPH_PG_POOL_MIN", "5")
    monkeypatch.setenv("SKILLGRAPH_PG_POOL_MAX", "2")
    with pytest.raises(RuntimeError, match="SKILLGRAPH_PG_POOL_MAX"):
        load_settings()
    monkeypatch.delenv("SKILLGRAPH_PG_POOL_MIN", raising=False)
    monkeypatch.delenv("SKILLGRAPH_PG_POOL_MAX", raising=False)

    monkeypatch.setenv("SKILLGRAPH_TRUSTED_PROXIES", "999.999.999.999")
    with pytest.raises(ValueError):
        load_settings()
    monkeypatch.delenv("SKILLGRAPH_TRUSTED_PROXIES", raising=False)

    with pytest.raises(Exception, match="must not embed credentials"):
        S3CompatibleStorage(
            endpoint_url="http://user:pass@127.0.0.1:9000",
            bucket="sg-bkt",
            region="us-east-1",
            access_key_id="ak",
            secret_access_key="sk",
        )


def test_rate_limiter_outage_sensitive_fail_closed_and_lru_eviction(monkeypatch):
    # LRU eviction prevents dummy-key flooding from dropping active hot buckets first
    mem = InMemoryRateLimiter(max_buckets=3)
    assert mem.allow("auth", "hot-user", limit=2)[0] is True
    assert mem.allow("auth", "dummy-1", limit=2)[0] is True
    assert mem.allow("auth", "dummy-2", limit=2)[0] is True
    # Re-touch hot-user so dummy-1 is LRU
    assert mem.allow("auth", "hot-user", limit=2)[0] is True
    assert mem.allow("auth", "dummy-3", limit=2)[0] is True
    # hot-user is still tracked at limit=2 and blocked on 3rd attempt
    assert mem.allow("auth", "hot-user", limit=2)[0] is False

    # Outage policy: sensitive endpoints fail closed (503), auth uses tightened per-worker emergency throttle,
    # health/live remains available while health/ready reports degraded (503).
    with tempfile.TemporaryDirectory() as folder:
        base = Path(folder)
        dbp = base / "rl.db"
        up_dir = base / "uploads"
        monkeypatch.setattr(store, "DB", dbp)
        monkeypatch.setattr(store, "UPLOAD_DIR", up_dir)
        monkeypatch.setenv("SKILLGRAPH_ENV", "test")
        monkeypatch.setenv("SKILLGRAPH_SIGNING_KEY", "m13-rl-outage-test-key-32-chars-minimum")
        monkeypatch.setenv("SKILLGRAPH_ENABLE_DEMO", "true")
        monkeypatch.setenv("SKILLGRAPH_SEED_DEMO", "true")
        monkeypatch.setenv("SKILLGRAPH_COOKIE_SECURE", "false")
        rate_limiter.reset()
        store.init_db()

        with TestClient(app) as c:
            rahul_h = _auth(c, "rahul@northstar.demo")

            monkeypatch.setenv("SKILLGRAPH_DB_BACKEND", "postgres")
            monkeypatch.setenv("SKILLGRAPH_RATE_LIMIT_BACKEND", "postgres")
            monkeypatch.setenv("SKILLGRAPH_DATABASE_URL", "postgresql://127.0.0.1:1/down")
            monkeypatch.setenv("SKILLGRAPH_PG_CONNECT_TIMEOUT", "1")
            monkeypatch.setenv("SKILLGRAPH_EXPECTED_WORKERS", "4")

            # Sensitive bucket fails closed cleanly via RateLimiterOutageError -> HTTP 503
            with pytest.raises(RateLimiterOutageError):
                PostgresRateLimiter().allow("sensitive", "127.0.0.1", limit=10)

            res_erasure = c.post("/api/me/erasure", headers=rahul_h, json={"password": "DemoPass123!"})
            assert res_erasure.status_code == 503
            assert "Retry-After" in res_erasure.headers

            # Auth uses scaled emergency cap (limit=8, workers=4 -> max 2 per worker) across 2 simulated workers
            w1 = PostgresRateLimiter(cleanup_interval=10)
            w2 = PostgresRateLimiter(cleanup_interval=10)
            w1_outcomes = [w1.allow("auth", "brute@example", limit=8, window_seconds=60)[0] for _ in range(4)]
            w2_outcomes = [w2.allow("auth", "brute@example", limit=8, window_seconds=60)[0] for _ in range(4)]
            assert sum(w1_outcomes) == 2 and sum(w2_outcomes) == 2
            assert w1.status()["shared_enforcement_active"] is False
            assert w1.status()["mode"] == "degraded_per_worker_emergency_local_throttle"

            # Trigger degraded state on global rate_limiter and check /api/health/live (200) vs /api/health/ready (503)
            monkeypatch.setenv("SKILLGRAPH_DB_BACKEND", "sqlite")
            monkeypatch.setenv("SKILLGRAPH_RATE_LIMIT_BACKEND", "postgres")
            # Directly invoke global _pg on a failing PG URL to flag _degraded while sqlite DB check stays separate
            monkeypatch.setattr(
                store,
                "connection",
                lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("sim_rl_outage")),
            )
            _ = rate_limiter._pg.allow("api", "127.0.0.1", limit=10)
            assert c.get("/api/health/live").status_code == 200
            r_ready = c.get("/api/health/ready")
            assert r_ready.status_code == 503
            assert r_ready.json()["checks"]["rate_limiter"] == "degraded"
            assert r_ready.json()["checks"]["rate_limit_shared_active"] is False


def test_storage_tampering_retries_and_two_phase_migration_safety(monkeypatch):
    with tempfile.TemporaryDirectory() as folder:
        base = Path(folder)
        dbp = base / "stor.db"
        up_dir = base / "uploads"
        monkeypatch.setattr(store, "DB", dbp)
        monkeypatch.setattr(store, "UPLOAD_DIR", up_dir)
        monkeypatch.setenv("SKILLGRAPH_ENV", "test")
        monkeypatch.setenv("SKILLGRAPH_SIGNING_KEY", "m13-storage-safety-key-32-chars-minimum")
        monkeypatch.setenv("SKILLGRAPH_ENABLE_DEMO", "true")
        monkeypatch.setenv("SKILLGRAPH_SEED_DEMO", "true")
        monkeypatch.setenv("SKILLGRAPH_COOKIE_SECURE", "false")
        rate_limiter.reset()
        store.init_db()

        # Key traversal/encoding edge cases fail closed
        for bad_key in (
            "1/../2/evil.pdf",
            "1/%2e%2e/evil.pdf",
            "1/bad\\sep.pdf",
            "1/file with space.pdf",
            "1/unicod\u00e9.pdf",
            "0/zero_tenant.pdf",
            "/1/abs_path.pdf",
            "2/other_tenant.pdf",
        ):
            with pytest.raises(StorageKeyError):
                LocalFilesystemStorage(up_dir).get_object(bad_key, tenant_id=1)

        with TestClient(app) as c:
            rahul_h = _auth(c, "rahul@northstar.demo")
            payload = b"%PDF-1.4\nTamper test payload\n%%EOF\n"
            up = c.post(
                "/api/evidence/1/attachments",
                headers=rahul_h,
                json={
                    "filename": "clean.pdf",
                    "content_type": "application/pdf",
                    "content_base64": base64.b64encode(payload).decode("ascii"),
                },
            )
            assert up.status_code == 201
            att_id = up.json()["id"]

            # Tamper stored object bytes on disk -> download fails closed 500 instead of serving tampered artifact
            stored_files = list((up_dir / "1").glob("*.pdf"))
            assert len(stored_files) == 1
            orig_bytes = stored_files[0].read_bytes()
            stored_files[0].write_bytes(b"%PDF-1.4\nCORRUPTED\n%%EOF\n")
            dl_tampered = c.get(f"/api/evidence/1/attachments/{att_id}", headers=rahul_h)
            assert dl_tampered.status_code == 500
            # Restore valid bytes for migration safety test
            stored_files[0].write_bytes(orig_bytes)

            # Safe migration tests with fake S3 backend
            class _BrokenReadbackS3:
                backend_name = "s3"

                def __init__(self, *, corrupt_readback: bool = False):
                    self.objs: dict[str, tuple[bytes, str]] = {}
                    self.corrupt_readback = corrupt_readback

                def put_object(self, key, data, *, content_type, tenant_id, metadata=None):
                    self.objs[key] = (data, content_type)
                    return None

                def head_object(self, key, *, tenant_id):
                    if key not in self.objs:
                        return None
                    return {"key": key, "size_bytes": len(self.objs[key][0]), "backend": "s3"}

                def get_object(self, key, *, tenant_id):
                    data = self.objs[key][0]
                    return (b"tampered" if self.corrupt_readback else data)

            local_st = LocalFilesystemStorage(up_dir)
            # 1) Refuses local deletion when confirm_delete=False
            r1 = migrate_local_to_s3(local=local_st, s3=_BrokenReadbackS3(), delete_local=True, confirm_delete=False, force_while_local_active=True)
            assert r1["deleted_local"] == 0 and r1["ok"] is False and stored_files[0].exists()
            # 2) Refuses local deletion while local backend active without override
            r2 = migrate_local_to_s3(local=local_st, s3=_BrokenReadbackS3(), delete_local=True, confirm_delete=True, force_while_local_active=False)
            assert r2["deleted_local"] == 0 and r2["ok"] is False and stored_files[0].exists()
            # 3) Refuses local deletion if S3 readback SHA-256 fails
            r3 = migrate_local_to_s3(local=local_st, s3=_BrokenReadbackS3(corrupt_readback=True), delete_local=True, confirm_delete=True, force_while_local_active=True)
            assert r3["deleted_local"] == 0 and r3["ok"] is False and len(r3["readback_failures"]) == 1 and stored_files[0].exists()

        # Verify S3 _request transient retry + Content-Length truncation protection
        attempts = {"n": 0}

        class _FlakyResp:
            def __init__(self, status_code: int, content: bytes, headers: dict[str, str]):
                self.status_code = status_code
                self.content = content
                self.headers = headers
                self.text = ""

        class _FlakyClient:
            def __init__(self, *a, **kw):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def request(self, method, url, headers=None, content=None):
                attempts["n"] += 1
                if attempts["n"] == 1:
                    return _FlakyResp(503, b"", {})
                return _FlakyResp(200, b"1234", {"content-length": "10"})  # truncated!

        monkeypatch.setattr(httpx, "Client", _FlakyClient)
        s3_cli = S3CompatibleStorage(
            endpoint_url="http://127.0.0.1:9000",
            bucket="b",
            region="us-east-1",
            access_key_id="a",
            secret_access_key="s",
            max_retries=3,
        )
        with pytest.raises(StorageBackendError, match="truncated"):
            s3_cli.get_object("1/valid_key_001.pdf", tenant_id=1)
        assert attempts["n"] == 2


def test_database_object_recovery_consistency_and_corruption_detection(monkeypatch):
    with tempfile.TemporaryDirectory() as folder:
        base = Path(folder)
        dbp = base / "rec.db"
        up_dir = base / "uploads"
        monkeypatch.setattr(store, "DB", dbp)
        monkeypatch.setattr(store, "UPLOAD_DIR", up_dir)
        monkeypatch.setenv("SKILLGRAPH_ENV", "test")
        monkeypatch.setenv("SKILLGRAPH_SIGNING_KEY", "m13-recovery-key-32-chars-minimum-ok")
        monkeypatch.setenv("SKILLGRAPH_ENABLE_DEMO", "true")
        monkeypatch.setenv("SKILLGRAPH_SEED_DEMO", "true")
        monkeypatch.setenv("SKILLGRAPH_COOKIE_SECURE", "false")
        monkeypatch.setenv("SKILLGRAPH_DB", str(dbp))
        monkeypatch.setenv("SKILLGRAPH_UPLOAD_DIR", str(up_dir))
        rate_limiter.reset()
        store.init_db()

        with TestClient(app) as c:
            rahul_h = _auth(c, "rahul@northstar.demo")
            up = c.post(
                "/api/evidence/1/attachments",
                headers=rahul_h,
                json={
                    "filename": "rec_test.pdf",
                    "content_type": "application/pdf",
                    "content_base64": base64.b64encode(b"%PDF-1.4\nConsistent recovery bytes\n%%EOF\n").decode("ascii"),
                },
            )
            assert up.status_code == 201

        # Add unreferenced orphan file on disk; must be reported, NEVER deleted during backup/verify
        orphan = up_dir / "1" / "orphan_file_12345.pdf"
        orphan.write_bytes(b"%PDF-1.4\nOrphan\n%%EOF\n")

        bundles_out = base / "bundles"
        assert cmd_bundle_backup(bundles_out, db_path=dbp) == 0
        assert orphan.exists()
        bundle_dir = sorted(bundles_out.glob("bundle-*"))[0]
        rec_manifest = json.loads((bundle_dir / "recovery_manifest.json").read_text(encoding="utf-8"))
        assert rec_manifest["recovery_point_status"] == "VERIFIED_CONSISTENT"
        assert rec_manifest["point_in_time_coordination"] == "snapshot_then_object_verification"
        assert rec_manifest["db_referenced_count"] == 1
        assert len(rec_manifest["unreferenced_objects_in_storage"]) == 1

        # Non-destructive verification passes cleanly
        assert cmd_bundle_verify(bundle_dir) == 0

        # Disposable restoration drill succeeds and verifies restored DB + object checksum
        assert cmd_bundle_restore_verify(bundle_dir, base / "restored_ok") == 0

        # Tamper backed-up object -> non-destructive verify and disposable restore MUST fail closed
        obj_file = next((bundle_dir / "objects" / "1").glob("*.pdf"))
        saved_obj = obj_file.read_bytes()
        obj_file.write_bytes(b"TAMPERED")
        assert cmd_bundle_verify(bundle_dir) == 1
        assert cmd_bundle_restore_verify(bundle_dir, base / "restored_bad") == 1
        obj_file.write_bytes(saved_obj)

        # Simulate concurrent deletion of live object before backup -> backup fails (INCONSISTENT_INCOMPLETE)
        live_obj = next(p for p in (up_dir / "1").glob("*.pdf") if p.name != orphan.name)
        live_obj.unlink()
        bundles_torn = base / "bundles_torn"
        assert cmd_bundle_backup(bundles_torn, db_path=dbp) == 1
        torn_dir = sorted(bundles_torn.glob("bundle-*"))[0]
        torn_manifest = json.loads((torn_dir / "recovery_manifest.json").read_text(encoding="utf-8"))
        assert torn_manifest["recovery_point_status"] == "INCONSISTENT_INCOMPLETE"
        assert len(torn_manifest["missing_referenced_objects"]) == 1


def test_migrations_interrupted_recovery_and_ops_failure_matrix(monkeypatch):
    with tempfile.TemporaryDirectory() as folder:
        base = Path(folder)
        dbp = base / "mig.db"
        conn = sqlite3.connect(str(dbp))
        try:
            # Simulate interruption during migration 10: inject failing migration 10, ensure partial fail keeps version=9
            orig_mig10 = migrations.MIGRATIONS[-1]
            def _boom(_c):
                raise RuntimeError("simulated_mid_migration_crash")

            migrations.MIGRATIONS[-1] = (orig_mig10[0], orig_mig10[1], _boom)
            try:
                with pytest.raises(RuntimeError, match="simulated_mid_migration_crash"):
                    migrations.apply_migrations(conn)
            finally:
                migrations.MIGRATIONS[-1] = orig_mig10

            applied_mid = [m["version"] for m in migrations.get_applied_migrations(conn)]
            assert applied_mid == list(range(1, 10))

            # Retry recovers cleanly to 10 with zero corruption
            ran = migrations.apply_migrations(conn)
            assert ran == ["010_shared_rate_limits_and_storage_meta"]
            assert [r[0] for r in conn.execute("PRAGMA integrity_check").fetchall()] == ["ok"]
            assert len(conn.execute("PRAGMA foreign_key_check").fetchall()) == 0
        finally:
            conn.close()


def test_postgres_pool_isolation_timeouts_rollback_and_rls_adversarial(monkeypatch):
    dsn = os.environ.get("SKILLGRAPH_TEST_PG_DSN", "").strip()
    if not dsn:
        if os.environ.get("SKILLGRAPH_REQUIRE_LIVE_PG") == "1":
            pytest.fail("SKILLGRAPH_REQUIRE_LIVE_PG=1 but SKILLGRAPH_TEST_PG_DSN is not set")
        pytest.skip("Set SKILLGRAPH_TEST_PG_DSN to run live PostgreSQL pool & adversarial RLS tests")

    import psycopg

    # Ensure clean schema
    with psycopg.connect(dsn, autocommit=True) as raw:
        raw.execute("DROP SCHEMA IF EXISTS skillgraph CASCADE")

    with tempfile.TemporaryDirectory() as folder:
        base = Path(folder)
        monkeypatch.setattr(store, "UPLOAD_DIR", base / "uploads")
        monkeypatch.setenv("SKILLGRAPH_ENV", "test")
        monkeypatch.setenv("SKILLGRAPH_SIGNING_KEY", "m13-pg-pool-rls-adversarial-key-32-chars")
        monkeypatch.setenv("SKILLGRAPH_DB_BACKEND", "postgres")
        monkeypatch.setenv("SKILLGRAPH_DATABASE_URL", dsn)
        monkeypatch.setenv("SKILLGRAPH_PG_POOL_MIN", "1")
        monkeypatch.setenv("SKILLGRAPH_PG_POOL_MAX", "1")
        monkeypatch.setenv("SKILLGRAPH_PG_CONNECT_TIMEOUT", "1")
        monkeypatch.setenv("SKILLGRAPH_PG_STATEMENT_TIMEOUT_MS", "600")
        monkeypatch.setenv("SKILLGRAPH_ENABLE_DEMO", "true")
        monkeypatch.setenv("SKILLGRAPH_SEED_DEMO", "true")
        monkeypatch.setenv("SKILLGRAPH_COOKIE_SECURE", "false")
        store.close_db_pools()
        rate_limiter.reset()
        store.init_db()

        try:
            # 1) All 24 tenant-scoped tables must have ENABLE + FORCE RLS active
            rd = store.check_db_readiness()
            assert rd["rls_active"] is True
            assert rd["rls_tables_verified"] == rd["rls_tables_expected"] == 24

            # 2) Adversarial GUC values fail closed to NULL instead of throwing SQL 22P02 error
            with store.connection(tenant_id=None) as c:
                for bad_guc in ("", "   ", "abc", "0", "-5", "1; DROP TABLE users"):
                    val = c.execute(
                        "SELECT set_config('app.current_tenant_id', ?, true), skillgraph.current_tenant_id() AS tid",
                        (bad_guc,),
                    ).fetchone()
                    assert val["tid"] is None
                    assert c.execute("SELECT COUNT(*) AS n FROM users").fetchone()["n"] == 0

            # 3) Single-connection pool reuse across Tenant 1 exception rollback -> Tenant 2 sees zero T1 data
            with pytest.raises(RuntimeError, match="abort_t1"):
                with store.connection(tenant_id=1) as c1:
                    assert c1.execute("SELECT COUNT(*) AS n FROM users WHERE tenant_id=1").fetchone()["n"] >= 1
                    raise RuntimeError("abort_t1")
            with store.connection(tenant_id=2) as c2:
                assert c2.execute("SELECT COUNT(*) AS n FROM users WHERE tenant_id=1").fetchone()["n"] == 0
                assert c2.execute("SELECT COUNT(*) AS n FROM users WHERE tenant_id=2").fetchone()["n"] >= 1

            # 4) Pool exhaustion & non-deadlocking log_security_failure inside pool_max=1 checkout
            with store.connection(tenant_id=1):
                store.log_security_failure(
                    tenant_id=1,
                    actor_id=1,
                    operation="TEST:pool_max_1",
                    failure_code="NON_DEADLOCK_AUDIT",
                    http_status=400,
                    detail="Must write on independent connection without PoolTimeout",
                )
                # Another concurrent pool.connection() checkout waits connect_timeout=1s and raises PoolTimeout cleanly
                with pytest.raises(Exception):
                    with store.connection(tenant_id=2):
                        pass

            # 5) Statement timeout enforced & connection recovered cleanly for subsequent tenant
            with pytest.raises(Exception):
                with store.connection(tenant_id=1) as ct:
                    ct.execute("SELECT pg_sleep(1.5)")
            with store.connection(tenant_id=2) as c_after:
                assert c_after.execute("SELECT COUNT(*) AS n FROM users WHERE tenant_id=2").fetchone()["n"] >= 1

            # 6) _reset_pg_conn failure explicitly closes broken/contaminated connection rather than reusing
            class _FailingCursor:
                def __enter__(self): return self
                def __exit__(self, *a): return False
                def execute(self, sql): raise RuntimeError("discard_all_failed")

            class _FailingConn:
                def __init__(self):
                    self.autocommit = False
                    self.closed = False
                    self.info = SimpleNamespace(transaction_status=SimpleNamespace(__ne__=lambda *a: False))
                def cursor(self): return _FailingCursor()
                def rollback(self): pass
                def close(self): self.closed = True

            fake = _FailingConn()
            with pytest.raises(RuntimeError, match="discard_all_failed"):
                store._reset_pg_conn(fake)
            assert fake.closed is True

            # 7) Non-privileged public role lacks EXECUTE on SECURITY DEFINER login helper
            with store.connection(as_owner=True) as ca:
                pub_exec = ca.execute(
                    "SELECT has_function_privilege('public', 'skillgraph.lookup_user_for_login(text)', 'EXECUTE') AS ok"
                ).fetchone()
                assert pub_exec["ok"] is False
        finally:
            store.close_db_pools()
            with psycopg.connect(dsn, autocommit=True) as raw:
                raw.execute("DROP SCHEMA IF EXISTS skillgraph CASCADE")


def test_minio_real_s3_interoperability_and_migration(monkeypatch):
    endpoint = os.environ.get("SKILLGRAPH_TEST_MINIO_ENDPOINT", "").strip()
    if not endpoint:
        if os.environ.get("SKILLGRAPH_REQUIRE_LIVE_MINIO") == "1":
            pytest.fail("SKILLGRAPH_REQUIRE_LIVE_MINIO=1 but SKILLGRAPH_TEST_MINIO_ENDPOINT is not set")
        pytest.skip("Set SKILLGRAPH_TEST_MINIO_ENDPOINT to run live MinIO S3 interoperability tests")

    access_key = os.environ.get("SKILLGRAPH_TEST_MINIO_ACCESS_KEY", "minioadmin")
    secret_key = os.environ.get("SKILLGRAPH_TEST_MINIO_SECRET_KEY", "minioadmin123")
    bucket = f"sg-minio-{int(time.time())}"

    s3 = S3CompatibleStorage(
        endpoint_url=endpoint,
        bucket=bucket,
        region="us-east-1",
        access_key_id=access_key,
        secret_access_key=secret_key,
        prefix="sg-private",
    )
    mk = s3._request("PUT")
    assert mk.status_code in (200, 204), f"MinIO bucket create failed: {mk.status_code} {mk.text}"

    try:
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            dbp = base / "minio.db"
            up_dir = base / "uploads"
            monkeypatch.setattr(store, "DB", dbp)
            monkeypatch.setattr(store, "UPLOAD_DIR", up_dir)
            monkeypatch.setenv("SKILLGRAPH_ENV", "test")
            monkeypatch.setenv("SKILLGRAPH_SIGNING_KEY", "m13-minio-interop-key-32-chars-minimum")
            monkeypatch.setenv("SKILLGRAPH_ENABLE_DEMO", "true")
            monkeypatch.setenv("SKILLGRAPH_SEED_DEMO", "true")
            monkeypatch.setenv("SKILLGRAPH_COOKIE_SECURE", "false")
            monkeypatch.setenv("SKILLGRAPH_STORAGE_BACKEND", "s3")
            monkeypatch.setenv("SKILLGRAPH_S3_ENDPOINT_URL", endpoint)
            monkeypatch.setenv("SKILLGRAPH_S3_BUCKET", bucket)
            monkeypatch.setenv("SKILLGRAPH_S3_ACCESS_KEY_ID", access_key)
            monkeypatch.setenv("SKILLGRAPH_S3_SECRET_ACCESS_KEY", secret_key)
            monkeypatch.setenv("SKILLGRAPH_S3_PREFIX", "sg-private")
            monkeypatch.setenv("SKILLGRAPH_DB", str(dbp))
            rate_limiter.reset()
            store.init_db()

            with TestClient(app) as c:
                rahul_h = _auth(c, "rahul@northstar.demo")
                harbor_h = _auth(c, "officer@harbor.demo")

                # Ready check verifies live MinIO bucket connectivity
                ready = c.get("/api/health/ready")
                assert ready.status_code == 200
                assert ready.json()["checks"]["storage_backend"] == "s3"

                # Large PDF (>512KB) upload through API -> real MinIO
                pdf_large = b"%PDF-1.4\n" + (b"MINIO_LARGE_STREAM_BLOCK_" * 25000) + b"\n%%EOF\n"
                up = c.post(
                    "/api/evidence/1/attachments",
                    headers=rahul_h,
                    json={
                        "filename": "large_portfolio.pdf",
                        "content_type": "application/pdf",
                        "content_base64": base64.b64encode(pdf_large).decode("ascii"),
                    },
                )
                assert up.status_code == 201, up.text
                att_id = up.json()["id"]

                dl = c.get(f"/api/evidence/1/attachments/{att_id}", headers=rahul_h)
                assert dl.status_code == 200 and dl.content == pdf_large
                assert c.get(f"/api/evidence/1/attachments/{att_id}", headers=harbor_h).status_code == 404

                keys = s3.list_keys("1/")
                assert len(keys) == 1
                obj_key = keys[0]

                # Presigned URL fetch + tampered 403 + anonymous direct bucket GET 403 against real MinIO
                purl = s3.presign_get_url(obj_key, tenant_id=1, ttl_seconds=30, filename="large~portfolio.pdf")
                r_pre = httpx.get(purl, timeout=5.0)
                assert r_pre.status_code == 200 and r_pre.content == pdf_large
                assert httpx.get(purl + "f", timeout=5.0).status_code == 403
                assert httpx.get(f"{endpoint}/{bucket}/sg-private/{obj_key}", timeout=5.0).status_code == 403

                # Coordinated recovery bundle backup from MinIO + verification + disposable restore drill
                b_out = base / "minio_bundles"
                assert cmd_bundle_backup(b_out, db_path=dbp) == 0
                b_dir = sorted(b_out.glob("bundle-*"))[0]
                assert cmd_bundle_verify(b_dir) == 0
                assert cmd_bundle_restore_verify(b_dir, base / "minio_restored") == 0

                # Reversible S3 -> Local -> S3 two-phase migration with full readback SHA-256 verification
                local_st = LocalFilesystemStorage(base / "migrated_local")
                m_down = migrate_s3_to_local(s3=s3, local=local_st)
                assert m_down["ok"] is True and m_down["verified"] == 1
                m_up = migrate_local_to_s3(local=local_st, s3=s3, delete_local=True, confirm_delete=True)
                assert m_up["ok"] is True and m_up["verified"] == 1 and m_up["deleted_local"] == 1
    finally:
        # Clean up all keys & test bucket on real MinIO
        for k in s3.list_keys():
            s3.delete_orphan_object(k)
        s3._request("DELETE")
