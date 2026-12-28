#!/usr/bin/env python3
"""WAL-safe SQLite backup, integrity verification, and restore CLI."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import sys
import time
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

        restored_counts: dict[str, int] = {}
        with conn.cursor() as cur:
            cur.execute("SET LOCAL search_path TO skillgraph, public")
            for tbl in snap.get("table_counts", {}):
                restored_counts[tbl] = int(cur.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0])

    ok = restored_counts == snap.get("table_counts", {})
    out = {
        "restored": ok,
        "sha256": digest,
        "expected_counts": snap.get("table_counts", {}),
        "restored_counts": restored_counts,
        "elapsed_ms": round((time.monotonic() - started) * 1000, 2),
    }
    print(json.dumps(out, indent=2))
    return 0 if ok else 1


def cmd_bundle_backup(out_dir: Path, db_path: Path | None = None, pg_dsn: str | None = None) -> int:
    from app.config import load_settings
    from app.storage import get_storage_backend

    started = time.monotonic()
    cfg = load_settings()
    out_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(out_dir, 0o700)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    bundle_dir = out_dir / f"bundle-{stamp}"
    bundle_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(bundle_dir, 0o700)

    if pg_dsn or cfg.db_backend == "postgres":
        rc = cmd_pg_backup(pg_dsn or cfg.database_url, bundle_dir)
    else:
        rc = cmd_backup(db_path or (ROOT / "skillgraph.db"), bundle_dir)
    if rc != 0:
        return rc

    storage = get_storage_backend(cfg)
    obj_dir = bundle_dir / "objects"
    obj_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(obj_dir, 0o700)
    manifest: list[dict] = []
    for key in storage.list_keys():
        tid_str = key.split("/", 1)[0]
        if not tid_str.isdigit():
            continue
        blob = storage.get_object(key, tenant_id=int(tid_str))
        target = obj_dir / key
        target.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(target.parent, 0o700)
        target.write_bytes(blob)
        os.chmod(target, 0o600)
        manifest.append({
            "key": key,
            "size_bytes": len(blob),
            "sha256": hashlib.sha256(blob).hexdigest(),
        })
    m_path = bundle_dir / "storage_manifest.json"
    m_path.write_text(json.dumps({"objects": manifest, "backend": storage.backend_name}, indent=2) + "\n", encoding="utf-8")
    os.chmod(m_path, 0o600)
    print(json.dumps({
        "bundle_dir": str(bundle_dir),
        "storage_backend": storage.backend_name,
        "objects_backed_up": len(manifest),
        "elapsed_ms": round((time.monotonic() - started) * 1000, 2),
        "ok": True,
    }, indent=2))
    return 0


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
    return cmd_bundle_backup(args.out, db_path=args.db, pg_dsn=args.dsn)


if __name__ == "__main__":
    raise SystemExit(main())
