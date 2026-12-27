#!/usr/bin/env python3
"""WAL-safe SQLite backup, integrity verification, and restore CLI."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path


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


def main() -> int:
    ap = argparse.ArgumentParser(description="SkillGraph SQLite backup/verify/restore utility")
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

    args = ap.parse_args()
    if args.cmd == "backup":
        return cmd_backup(args.db, args.out)
    if args.cmd == "verify":
        return cmd_verify(args.backup)
    return cmd_restore(args.backup, args.target, args.overwrite)


if __name__ == "__main__":
    raise SystemExit(main())
