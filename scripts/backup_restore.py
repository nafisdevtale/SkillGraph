#!/usr/bin/env python3
"""WAL-safe SQLite backup, integrity verification, and restore CLI."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import sys
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

PG_RESTORE_TABLE_ORDER = [
    "tenants",
    "users",
    "student_profiles",
    "sessions",
    "claims",
    "evidence",
    "evidence_attachments",
    "jobs",
    "applications",
    "application_stage_transitions",
    "placement_schedules",
    "schedule_history",
    "placement_offers",
    "offer_outcomes_audit",
    "appeals",
    "learning_progress",
    "learning_actions",
    "learning_action_evidence",
    "eligibility_decisions",
    "consent_history",
    "mocks",
    "mock_reviews",
    "reviewer_coi_declarations",
    "student_experiences",
    "mentor_assignments",
    "workflow_escalations",
    "learning_recommendation_decisions",
    "intelligence_snapshots",
    "ucev_cacg_nodes",
    "ucev_cacg_edges",
    "ucev_contradictions",
    "care_plans",
    "fair_evaluations",
    "rise_facilities",
    "rise_reservations",
    "rise_execution_proofs",
    "engine_handoff_events",
    "agent_invocations",
    "audit_events",
    "platform_audit_events",
    "security_failure_audit",
    "idempotency_records",
    "shared_rate_limit_counters",
]


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _verify_sqlite(path: Path) -> dict:
    c = sqlite3.connect(str(path))
    try:
        ic = [r[0] for r in c.execute("PRAGMA integrity_check").fetchall()]
        fk = c.execute("PRAGMA foreign_key_check").fetchall()
        tables = [
            r[0]
            for r in c.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            ).fetchall()
        ]
        counts = {t: c.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in tables}
    finally:
        c.close()
    return {
        "integrity_check": ic,
        "foreign_key_errors": len(fk),
        "table_counts": counts,
        "ok": ic == ["ok"] and len(fk) == 0,
    }


def cmd_backup(db_path: Path, out_dir: Path) -> int:
    if not db_path.is_file():
        print(f"ERROR: database not found: {db_path}", file=sys.stderr)
        return 1
    out_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(out_dir, 0o700)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    dest = out_dir / f"{db_path.stem}-{stamp}.db"
    src = sqlite3.connect(str(db_path))
    dst = sqlite3.connect(str(dest))
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()
    os.chmod(dest, 0o600)
    verify = _verify_sqlite(dest)
    digest = _sha256(dest)
    meta = {
        "source": str(db_path),
        "backup_file": str(dest),
        "created_at_utc": stamp,
        "size_bytes": dest.stat().st_size,
        "sha256": digest,
        "verification": verify,
    }
    meta_path = dest.with_suffix(".db.meta.json")
    meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    os.chmod(meta_path, 0o600)
    print(json.dumps(meta, indent=2))
    return 0 if verify["ok"] else 1


def cmd_verify(backup_path: Path) -> int:
    if not backup_path.is_file():
        print(f"ERROR: backup file not found: {backup_path}", file=sys.stderr)
        return 1
    verify = _verify_sqlite(backup_path)
    digest = _sha256(backup_path)
    meta_path = backup_path.with_suffix(".db.meta.json")
    meta_match = None
    if meta_path.is_file():
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        meta_match = meta.get("sha256") == digest
    result = {"backup_file": str(backup_path), "sha256": digest, "meta_sha256_match": meta_match, "verification": verify}
    print(json.dumps(result, indent=2))
    return 0 if (verify["ok"] and (meta_match is not False)) else 1


def cmd_restore(backup_path: Path, target_path: Path, overwrite: bool) -> int:
    if not backup_path.is_file():
        print(f"ERROR: backup file not found: {backup_path}", file=sys.stderr)
        return 1
    if target_path.exists() and not overwrite:
        print(f"ERROR: target exists (pass --overwrite to replace): {target_path}", file=sys.stderr)
        return 1
    verify_src = _verify_sqlite(backup_path)
    if not verify_src["ok"]:
        print("ERROR: backup failed integrity check; aborting restore", file=sys.stderr)
        return 1
    target_path.parent.mkdir(parents=True, exist_ok=True)
    src = sqlite3.connect(str(backup_path))
    dst = sqlite3.connect(str(target_path))
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()
    os.chmod(target_path, 0o600)
    verify_dst = _verify_sqlite(target_path)
    print(json.dumps({"restored_to": str(target_path), "verification": verify_dst}, indent=2))
    return 0 if verify_dst["ok"] else 1


def _pg_json_default(obj):
    if isinstance(obj, datetime):
        return obj.astimezone(timezone.utc).isoformat(timespec="seconds")
    return str(obj)


def cmd_pg_backup(dsn: str, out_dir: Path) -> int:
    import psycopg

    started = time.monotonic()
    out_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(out_dir, 0o700)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    dest = out_dir / f"skillgraph-pg-{stamp}.json"
    tables_data: dict[str, list[dict]] = {}
    counts: dict[str, int] = {}
    migrations_rows: list[dict] = []

    with psycopg.connect(dsn, connect_timeout=5) as conn:
        with conn.cursor() as cur:
            cur.execute("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
            cur.execute("SET LOCAL search_path TO skillgraph, public")
            if cur.execute("SELECT to_regclass('skillgraph.schema_migrations')").fetchone()[0]:
                cur.execute("SELECT version, name, checksum, applied_at FROM schema_migrations ORDER BY version ASC")
                cols = [d.name for d in cur.description]
                migrations_rows = [dict(zip(cols, row)) for row in cur.fetchall()]
            for tbl in PG_RESTORE_TABLE_ORDER:
                if not cur.execute(f"SELECT to_regclass('skillgraph.{tbl}')").fetchone()[0]:
                    continue
                cur.execute(f"SELECT * FROM {tbl}")
                cols = [d.name for d in cur.description]
                order_clause = " ORDER BY id ASC" if "id" in cols else ""
                if order_clause:
                    cur.execute(f"SELECT * FROM {tbl}{order_clause}")
                rows = [dict(zip(cols, row)) for row in cur.fetchall()]
                tables_data[tbl] = rows
                counts[tbl] = len(rows)
        conn.rollback()

    payload = {
        "backup_format": "skillgraph-pg-snapshot-v1",
        "created_at_utc": stamp,
        "schema_migrations": migrations_rows,
        "table_counts": counts,
        "tables": tables_data,
    }
    dest.write_text(json.dumps(payload, indent=2, default=_pg_json_default) + "\n", encoding="utf-8")
    os.chmod(dest, 0o600)
    digest = _sha256(dest)
    meta = {
        "source": "postgresql",
        "backup_file": str(dest),
        "created_at_utc": stamp,
        "size_bytes": dest.stat().st_size,
        "sha256": digest,
        "table_counts": counts,
        "elapsed_ms": round((time.monotonic() - started) * 1000, 2),
        "ok": True,
    }
    meta_path = dest.with_suffix(".json.meta.json")
    meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    os.chmod(meta_path, 0o600)
    print(json.dumps(meta, indent=2))
    return 0


def cmd_pg_restore_verify(backup_path: Path, target_dsn: str) -> int:
    import psycopg
    from psycopg import sql as psql

    started = time.monotonic()
    if not backup_path.is_file():
        print(f"ERROR: backup file not found: {backup_path}", file=sys.stderr)
        return 1
    digest = _sha256(backup_path)
    meta_path = backup_path.with_suffix(".json.meta.json")
    if meta_path.is_file():
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        if meta.get("sha256") != digest:
            print("ERROR: PostgreSQL backup SHA-256 mismatch", file=sys.stderr)
            return 1

    snap = json.loads(backup_path.read_text(encoding="utf-8"))
    schema_sql = (ROOT / "db" / "postgres" / "001_schema_rls.sql").read_text(encoding="utf-8")
    with psycopg.connect(target_dsn, autocommit=True, connect_timeout=5) as raw:
        with raw.cursor() as cur:
            if not cur.execute("SELECT to_regclass('skillgraph.tenants')").fetchone()[0]:
                raw.execute(schema_sql)
        raw.execute(
            """
            SET search_path TO skillgraph, public;
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version    INTEGER PRIMARY KEY,
                name       TEXT NOT NULL,
                checksum   TEXT NOT NULL,
                applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );
            """
        )

    with psycopg.connect(target_dsn, connect_timeout=5) as conn:
        with conn.cursor() as cur:
            cur.execute("SET LOCAL search_path TO skillgraph, public")
            for mr in snap.get("schema_migrations", []):
                cur.execute(
                    "INSERT INTO schema_migrations(version, name, checksum, applied_at) "
                    "VALUES (%s, %s, %s, %s) ON CONFLICT (version) DO NOTHING",
                    (mr["version"], mr["name"], mr["checksum"], mr["applied_at"]),
                )
            for tbl in PG_RESTORE_TABLE_ORDER:
                rows = snap.get("tables", {}).get(tbl, [])
                if not rows:
                    continue
                cols = list(rows[0].keys())
                # Convert Python dict/list values cleanly for JSONB bind params
                col_idents = psql.SQL(", ").join(psql.Identifier(c) for c in cols)
                placeholders = psql.SQL(", ").join(psql.Placeholder() for _ in cols)
                stmt = psql.SQL("INSERT INTO {} ({}) VALUES ({}) ON CONFLICT DO NOTHING").format(
                    psql.Identifier(tbl), col_idents, placeholders
                )
                norm_rows = [
                    [json.dumps(r[c]) if isinstance(r[c], (dict, list)) else r[c] for c in cols]
                    for r in rows
                ]
                cur.executemany(stmt, norm_rows)
                if "id" in cols:
                    cur.execute(
                        f"SELECT setval(pg_get_serial_sequence('skillgraph.{tbl}', 'id'), COALESCE((SELECT MAX(id) FROM skillgraph.{tbl}), 1), true)"
                    )
        conn.commit()

    from app.store import _TENANT_SCOPED_PG_TABLES

    restored_counts: dict[str, int] = {}
    missing_rls_tables: list[str] = []
    missing_policy_tables: list[str] = []
    rls_tables_verified = 0
    with psycopg.connect(target_dsn, connect_timeout=5) as conn:
        with conn.cursor() as cur:
            cur.execute("SET LOCAL search_path TO skillgraph, public")
            for tbl in snap.get("table_counts", {}):
                restored_counts[tbl] = int(cur.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0])
            rls_rows = cur.execute(
                "SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity "
                "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                "WHERE n.nspname='skillgraph' AND c.relname = ANY(%s)",
                (list(_TENANT_SCOPED_PG_TABLES),),
            ).fetchall()
            rls_map = {str(r[0]): (bool(r[1]), bool(r[2])) for r in rls_rows}
            pol_rows = cur.execute(
                "SELECT tablename FROM pg_policies "
                "WHERE schemaname='skillgraph' AND policyname='tenant_isolation' AND tablename = ANY(%s)",
                (list(_TENANT_SCOPED_PG_TABLES),),
            ).fetchall()
            pol_set = {str(r[0]) for r in pol_rows}
            for tbl in _TENANT_SCOPED_PG_TABLES:
                flags = rls_map.get(tbl)
                if not flags or not (flags[0] and flags[1]):
                    missing_rls_tables.append(tbl)
                    continue
                if tbl not in pol_set:
                    missing_policy_tables.append(tbl)
                    continue
                rls_tables_verified += 1

    rls_tables_expected = len(_TENANT_SCOPED_PG_TABLES)
    rls_tables_ok = (rls_tables_verified == rls_tables_expected) and not missing_rls_tables and not missing_policy_tables
    ok = restored_counts == snap.get("table_counts", {}) and rls_tables_ok
    out = {
        "restored": ok,
        "sha256": digest,
        "expected_counts": snap.get("table_counts", {}),
        "restored_counts": restored_counts,
        "rls_enforced": rls_tables_ok,
        "rls_tables_verified": rls_tables_verified,
        "rls_tables_expected": rls_tables_expected,
        "missing_rls_tables": missing_rls_tables,
        "missing_policy_tables": missing_policy_tables,
        "elapsed_ms": round((time.monotonic() - started) * 1000, 2),
    }
    print(json.dumps(out, indent=2))
    return 0 if ok else 1


def _load_snapshot_attachments(snap_db_path: Path | None, snap_pg_json: Path | None) -> list[dict]:
    if snap_pg_json is not None and snap_pg_json.is_file():
        snap = json.loads(snap_pg_json.read_text(encoding="utf-8"))
        return list(snap.get("tables", {}).get("evidence_attachments", []))
    if snap_db_path is not None and snap_db_path.is_file():
        conn = sqlite3.connect(str(snap_db_path))
        conn.row_factory = sqlite3.Row
        try:
            has_tbl = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='evidence_attachments'"
            ).fetchone()
            if not has_tbl:
                return []
            return [
                dict(r)
                for r in conn.execute(
                    "SELECT id, tenant_id, evidence_id, storage_relpath, size_bytes, sha256 "
                    "FROM evidence_attachments ORDER BY id ASC"
                ).fetchall()
            ]
        finally:
            conn.close()
    return []


def _find_bundle_snapshots(bundle_dir: Path) -> tuple[Path | None, Path | None]:
    pg_snaps = sorted(p for p in bundle_dir.glob("skillgraph-pg-*.json") if not p.name.endswith(".meta.json"))
    sq_snaps = sorted(bundle_dir.glob("*.db"))
    return (sq_snaps[0] if sq_snaps else None, pg_snaps[0] if pg_snaps else None)


def cmd_bundle_backup(out_dir: Path, db_path: Path | None = None, pg_dsn: str | None = None) -> int:
    from app.config import load_settings
    from app.storage import StorageError, get_storage_backend

    started = time.monotonic()
    cfg = load_settings()
    out_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(out_dir, 0o700)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup_id = f"sg-rp-{stamp}-{uuid.uuid4().hex[:8]}"
    bundle_dir = out_dir / f"bundle-{stamp}"
    if bundle_dir.exists():
        bundle_dir = out_dir / f"bundle-{stamp}-{uuid.uuid4().hex[:6]}"
    bundle_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(bundle_dir, 0o700)

    is_pg = bool(pg_dsn or cfg.db_backend == "postgres")
    if is_pg:
        rc = cmd_pg_backup(pg_dsn or cfg.database_url, bundle_dir)
    else:
        rc = cmd_backup(db_path or (ROOT / "skillgraph.db"), bundle_dir)
    if rc != 0:
        return rc

    sq_snap, pg_snap = _find_bundle_snapshots(bundle_dir)
    db_attachments = _load_snapshot_attachments(sq_snap, pg_snap)
    storage = get_storage_backend(cfg)
    obj_dir = bundle_dir / "objects"
    obj_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(obj_dir, 0o700)

    manifest: list[dict] = []
    missing_referenced: list[str] = []
    checksum_mismatches: list[dict] = []
    size_mismatches: list[dict] = []
    referenced_keys: set[str] = set()

    for rec in db_attachments:
        key = str(rec["storage_relpath"])
        tid = int(rec["tenant_id"])
        expected_sha = str(rec["sha256"])
        expected_size = int(rec["size_bytes"])
        referenced_keys.add(key)
        try:
            blob = storage.get_object(key, tenant_id=tid)
        except (StorageError, OSError):
            missing_referenced.append(key)
            continue

        actual_sha = hashlib.sha256(blob).hexdigest()
        actual_size = len(blob)
        if actual_size != expected_size:
            size_mismatches.append({"key": key, "expected": expected_size, "actual": actual_size})
            continue
        if actual_sha != expected_sha:
            checksum_mismatches.append({"key": key, "expected": expected_sha, "actual": actual_sha})
            continue

        target = obj_dir / key
        target.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(target.parent, 0o700)
        target.write_bytes(blob)
        os.chmod(target, 0o600)
        written_sha = _sha256(target)
        if written_sha != expected_sha:
            checksum_mismatches.append({"key": key, "expected": expected_sha, "actual": written_sha})
            continue

        manifest.append({
            "attachment_id": rec["id"],
            "tenant_id": tid,
            "evidence_id": rec["evidence_id"],
            "key": key,
            "size_bytes": actual_size,
            "sha256": actual_sha,
        })

    # Non-destructive scan of live storage solely to report unreferenced objects
    unreferenced_keys: list[str] = []
    try:
        unreferenced_keys = sorted(k for k in storage.list_keys() if k not in referenced_keys)
    except Exception:
        pass

    consistent = not missing_referenced and not checksum_mismatches and not size_mismatches and len(manifest) == len(db_attachments)
    status_label = "VERIFIED_CONSISTENT" if consistent else "INCONSISTENT_INCOMPLETE"

    s_manifest = {
        "backup_id": backup_id,
        "created_at_utc": stamp,
        "backend": storage.backend_name,
        "point_in_time_coordination": "snapshot_then_object_verification",
        "recovery_point_status": status_label,
        "db_referenced_count": len(db_attachments),
        "objects": manifest,
        "missing_referenced_objects": missing_referenced,
        "checksum_mismatches": checksum_mismatches,
        "size_mismatches": size_mismatches,
        "unreferenced_objects_in_storage": unreferenced_keys,
    }
    (bundle_dir / "storage_manifest.json").write_text(json.dumps(s_manifest, indent=2) + "\n", encoding="utf-8")
    os.chmod(bundle_dir / "storage_manifest.json", 0o600)

    rec_manifest = {
        "manifest_version": "2.0",
        **s_manifest,
        "db_backend": "postgresql" if pg_snap else "sqlite",
        "db_snapshot_file": (pg_snap or sq_snap).name if (pg_snap or sq_snap) else None,
        "db_snapshot_sha256": _sha256(pg_snap or sq_snap) if (pg_snap or sq_snap) else None,
        "elapsed_ms": round((time.monotonic() - started) * 1000, 2),
        "ok": consistent,
    }
    (bundle_dir / "recovery_manifest.json").write_text(json.dumps(rec_manifest, indent=2) + "\n", encoding="utf-8")
    os.chmod(bundle_dir / "recovery_manifest.json", 0o600)

    print(json.dumps({
        "backup_id": backup_id,
        "bundle_dir": str(bundle_dir),
        "storage_backend": storage.backend_name,
        "point_in_time_coordination": "snapshot_then_object_verification",
        "recovery_point_status": status_label,
        "db_referenced_count": len(db_attachments),
        "objects_backed_up": len(manifest),
        "missing_referenced_objects": missing_referenced,
        "checksum_mismatches": checksum_mismatches,
        "size_mismatches": size_mismatches,
        "unreferenced_objects_in_storage": len(unreferenced_keys),
        "elapsed_ms": rec_manifest["elapsed_ms"],
        "ok": consistent,
    }, indent=2))
    return 0 if consistent else 1


def cmd_bundle_verify(bundle_dir: Path) -> int:
    """Non-destructive consistency verification of a recovery bundle."""
    if not bundle_dir.is_dir():
        print(json.dumps({"ok": False, "error": "Bundle directory not found"}))
        return 1
    sq_snap, pg_snap = _find_bundle_snapshots(bundle_dir)
    snap_file = pg_snap or sq_snap
    if snap_file is None:
        print(json.dumps({"ok": False, "error": "No database snapshot found in bundle"}))
        return 1

    db_ok = False
    if sq_snap is not None:
        meta_path = sq_snap.with_suffix(".db.meta.json")
        meta_ok = True
        if meta_path.is_file():
            meta_ok = json.loads(meta_path.read_text(encoding="utf-8")).get("sha256") == _sha256(sq_snap)
        db_ok = _verify_sqlite(sq_snap)["ok"] and meta_ok
    else:
        meta_path = pg_snap.with_suffix(".json.meta.json")
        meta_ok = True
        if meta_path.is_file():
            meta_ok = json.loads(meta_path.read_text(encoding="utf-8")).get("sha256") == _sha256(pg_snap)
        db_ok = meta_ok

    rec_manifest_path = bundle_dir / "recovery_manifest.json"
    manifest_only = not rec_manifest_path.is_file()
    if rec_manifest_path.is_file():
        rm = json.loads(rec_manifest_path.read_text(encoding="utf-8"))
        if rm.get("db_snapshot_sha256") and rm.get("db_snapshot_sha256") != _sha256(snap_file):
            db_ok = False

    db_attachments = _load_snapshot_attachments(sq_snap, pg_snap)
    obj_dir = bundle_dir / "objects"
    missing_objects: list[str] = []
    checksum_mismatches: list[str] = []
    size_mismatches: list[str] = []
    referenced_keys: set[str] = set()
    verified_objects = 0

    for rec in db_attachments:
        key = str(rec["storage_relpath"])
        referenced_keys.add(key)
        fp = (obj_dir / key).resolve()
        if not fp.is_relative_to(obj_dir.resolve()) or not fp.is_file():
            missing_objects.append(key)
            continue
        if fp.stat().st_size != int(rec["size_bytes"]):
            size_mismatches.append(key)
            continue
        if _sha256(fp) != str(rec["sha256"]):
            checksum_mismatches.append(key)
            continue
        verified_objects += 1

    unreferenced_in_bundle: list[str] = []
    if obj_dir.is_dir():
        for fp in sorted(obj_dir.rglob("*")):
            if fp.is_file():
                rel = fp.relative_to(obj_dir).as_posix()
                if rel not in referenced_keys:
                    unreferenced_in_bundle.append(rel)

    ok = db_ok and not missing_objects and not checksum_mismatches and not size_mismatches and verified_objects == len(db_attachments)
    out = {
        "bundle_dir": str(bundle_dir),
        "manifest_only_legacy_format": manifest_only,
        "recovery_point_status": "VERIFIED_CONSISTENT" if (ok and not manifest_only) else ("VERIFIED_LEGACY_CONSISTENT" if ok else "INCONSISTENT_INCOMPLETE"),
        "db_snapshot_valid": db_ok,
        "db_referenced_count": len(db_attachments),
        "verified_objects": verified_objects,
        "missing_objects": missing_objects,
        "checksum_mismatches": checksum_mismatches,
        "size_mismatches": size_mismatches,
        "unreferenced_in_bundle": unreferenced_in_bundle,
        "ok": ok,
    }
    print(json.dumps(out, indent=2))
    return 0 if ok else 1


def cmd_bundle_restore_verify(bundle_dir: Path, target_dir: Path, target_dsn: str | None = None) -> int:
    """Restore a bundle into a disposable target directory / PG schema and verify full DB + object consistency."""
    import shutil

    started = time.monotonic()
    target_dir = target_dir.resolve()
    target_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(target_dir, 0o700)
    sq_snap, pg_snap = _find_bundle_snapshots(bundle_dir)
    if sq_snap is None and pg_snap is None:
        print(json.dumps({"ok": False, "error": "No snapshot found in bundle"}))
        return 1

    restored_obj_dir = target_dir / "objects"
    restored_obj_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(restored_obj_dir, 0o700)

    if pg_snap is not None:
        if not target_dsn:
            print(json.dumps({"ok": False, "error": "target_dsn required for PostgreSQL bundle restore"}))
            return 1
        rc = cmd_pg_restore_verify(pg_snap, target_dsn)
        if rc != 0:
            return rc
    elif sq_snap is not None:
        target_db = target_dir / "restored_skillgraph.db"
        rc = cmd_restore(sq_snap, target_db, overwrite=True)
        if rc != 0:
            return rc

    src_obj_dir = bundle_dir / "objects"
    db_attachments = _load_snapshot_attachments(sq_snap, pg_snap)
    missing: list[str] = []
    mismatches: list[str] = []
    restored_verified = 0
    for rec in db_attachments:
        key = str(rec["storage_relpath"])
        src_fp = (src_obj_dir / key).resolve()
        if not src_fp.is_relative_to(src_obj_dir.resolve()) or not src_fp.is_file():
            missing.append(key)
            continue
        dst_fp = (restored_obj_dir / key).resolve()
        if not dst_fp.is_relative_to(restored_obj_dir):
            mismatches.append(key)
            continue
        dst_fp.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_fp, dst_fp)
        os.chmod(dst_fp, 0o600)
        if _sha256(dst_fp) != str(rec["sha256"]) or dst_fp.stat().st_size != int(rec["size_bytes"]):
            mismatches.append(key)
            continue
        restored_verified += 1

    ok = not missing and not mismatches and restored_verified == len(db_attachments)
    print(json.dumps({
        "bundle_dir": str(bundle_dir),
        "restored_dir": str(target_dir),
        "restored_objects_verified": restored_verified,
        "db_referenced_count": len(db_attachments),
        "missing_objects": missing,
        "checksum_mismatches": mismatches,
        "elapsed_ms": round((time.monotonic() - started) * 1000, 2),
        "ok": ok,
    }, indent=2))
    return 0 if ok else 1


def main() -> int:
    ap = argparse.ArgumentParser(description="SkillGraph dual-backend backup/verify/restore utility")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_b = sub.add_parser("backup")
    p_b.add_argument("--db", type=Path, required=True)
    p_b.add_argument("--out", type=Path, required=True)

    p_v = sub.add_parser("verify")
    p_v.add_argument("--backup", type=Path, required=True)

    p_r = sub.add_parser("restore")
    p_r.add_argument("--backup", type=Path, required=True)
    p_r.add_argument("--target", type=Path, required=True)
    p_r.add_argument("--overwrite", action="store_true")

    p_pb = sub.add_parser("pg-backup")
    p_pb.add_argument("--dsn", required=True)
    p_pb.add_argument("--out", type=Path, required=True)

    p_pr = sub.add_parser("pg-restore-verify")
    p_pr.add_argument("--backup", type=Path, required=True)
    p_pr.add_argument("--target-dsn", required=True)

    p_bb = sub.add_parser("bundle-backup")
    p_bb.add_argument("--out", type=Path, required=True)
    p_bb.add_argument("--db", type=Path, default=None)
    p_bb.add_argument("--dsn", default=None)

    p_bv = sub.add_parser("bundle-verify")
    p_bv.add_argument("--bundle", type=Path, required=True)

    p_br = sub.add_parser("bundle-restore-verify")
    p_br.add_argument("--bundle", type=Path, required=True)
    p_br.add_argument("--target-dir", type=Path, required=True)
    p_br.add_argument("--target-dsn", default=None)

    args = ap.parse_args()
    if args.cmd == "backup":
        return cmd_backup(args.db, args.out)
    if args.cmd == "verify":
        return cmd_verify(args.backup)
    if args.cmd == "restore":
        return cmd_restore(args.backup, args.target, args.overwrite)
    if args.cmd == "pg-backup":
        return cmd_pg_backup(args.dsn, args.out)
    if args.cmd == "pg-restore-verify":
        return cmd_pg_restore_verify(args.backup, args.target_dsn)
    if args.cmd == "bundle-verify":
        return cmd_bundle_verify(args.bundle)
    if args.cmd == "bundle-restore-verify":
        return cmd_bundle_restore_verify(args.bundle, args.target_dir, target_dsn=args.target_dsn)
    return cmd_bundle_backup(args.out, db_path=args.db, pg_dsn=args.dsn)


if __name__ == "__main__":
    raise SystemExit(main())
