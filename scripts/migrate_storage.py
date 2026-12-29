#!/usr/bin/env python3
"""Explicit, reversible object-storage migration and reconciliation CLI (Local <-> S3-compatible)."""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import store  # noqa: E402
from app.config import load_settings  # noqa: E402
from app.storage import LocalFilesystemStorage, S3CompatibleStorage  # noqa: E402


def _s3_from_settings() -> S3CompatibleStorage:
    cfg = load_settings()
    return S3CompatibleStorage(
        endpoint_url=cfg.s3_endpoint_url,
        bucket=cfg.s3_bucket,
        region=cfg.s3_region,
        access_key_id=cfg.s3_access_key_id,
        secret_access_key=cfg.s3_secret_access_key,
        prefix=cfg.s3_prefix,
        use_path_style=cfg.s3_use_path_style,
    )


def _load_attachment_records() -> list[dict]:
    cfg = load_settings()
    if cfg.db_backend == "postgres":
        # Non-nested tenant reads prevent connection-pool self-deadlock when pool_max=1
        with store.connection(tenant_id=None) as c:
            tenant_ids = [int(r["id"]) for r in c.execute("SELECT id FROM tenants ORDER BY id ASC").fetchall()]
        rows: list[dict] = []
        for tid in tenant_ids:
            with store.connection(tenant_id=tid) as ct:
                rows.extend(
                    store.as_dict(r)
                    for r in ct.execute(
                        "SELECT id, tenant_id, storage_relpath, mime_type, size_bytes, sha256 "
                        "FROM evidence_attachments WHERE tenant_id=? ORDER BY id ASC",
                        (tid,),
                    ).fetchall()
                )
        return rows
    with store.connection(tenant_id=None) as c:
        return [
            store.as_dict(r)
            for r in c.execute(
                "SELECT id, tenant_id, storage_relpath, mime_type, size_bytes, sha256 "
                "FROM evidence_attachments ORDER BY id ASC"
            ).fetchall()
        ]


def migrate_local_to_s3(
    *,
    local: LocalFilesystemStorage,
    s3: S3CompatibleStorage,
    delete_local: bool = False,
    confirm_delete: bool = False,
    force_while_local_active: bool = False,
) -> dict:
    cfg = load_settings()
    records = _load_attachment_records()
    copied = 0
    verified_entries: list[tuple[str, int]] = []
    missing_local: list[str] = []
    digest_mismatches: list[str] = []
    readback_failures: list[str] = []

    # Phase 1: Copy all objects and perform full readback + SHA-256 verification before any deletion.
    for rec in records:
        key = str(rec["storage_relpath"])
        tid = int(rec["tenant_id"])
        expected_sha = str(rec["sha256"])
        expected_size = int(rec["size_bytes"])
        try:
            data = local.get_object(key, tenant_id=tid)
        except Exception:
            missing_local.append(key)
            continue
        sha = hashlib.sha256(data).hexdigest()
        if sha != expected_sha or len(data) != expected_size:
            digest_mismatches.append(key)
            continue
        s3.put_object(key, data, content_type=str(rec["mime_type"]), tenant_id=tid, metadata={"sha256": sha})
        copied += 1
        head = s3.head_object(key, tenant_id=tid)
        try:
            rb = s3.get_object(key, tenant_id=tid)
            rb_sha = hashlib.sha256(rb).hexdigest()
        except Exception:
            rb = b""
            rb_sha = ""
        if (
            head is not None
            and head.get("size_bytes") == expected_size
            and len(rb) == expected_size
            and rb_sha == expected_sha
        ):
            verified_entries.append((key, tid))
        else:
            readback_failures.append(key)

    all_verified = (
        not missing_local
        and not digest_mismatches
        and not readback_failures
        and copied == len(verified_entries) == len(records)
    )
    deleted_local = 0
    deletion_blocked_reason: str | None = None
    if delete_local:
        if not all_verified:
            deletion_blocked_reason = "Incomplete copy or destination SHA-256 readback verification failed"
        elif not confirm_delete:
            deletion_blocked_reason = "Explicit --confirm-delete-local confirmation flag required"
        elif cfg.storage_backend == "local" and not force_while_local_active:
            deletion_blocked_reason = "Active runtime still configured with SKILLGRAPH_STORAGE_BACKEND=local"
        else:
            for key, tid in verified_entries:
                if local.delete_object(key, tenant_id=tid):
                    deleted_local += 1

    return {
        "direction": "local_to_s3",
        "records_total": len(records),
        "copied": copied,
        "verified": len(verified_entries),
        "deleted_local": deleted_local,
        "deletion_blocked_reason": deletion_blocked_reason,
        "missing_local": missing_local,
        "digest_mismatches": digest_mismatches,
        "readback_failures": readback_failures,
        "ok": all_verified and (not delete_local or deleted_local == len(verified_entries)),
    }


def migrate_s3_to_local(*, s3: S3CompatibleStorage, local: LocalFilesystemStorage) -> dict:
    records = _load_attachment_records()
    restored = 0
    verified = 0
    missing_remote: list[str] = []
    digest_mismatches: list[str] = []
    for rec in records:
        key = str(rec["storage_relpath"])
        tid = int(rec["tenant_id"])
        expected_sha = str(rec["sha256"])
        expected_size = int(rec["size_bytes"])
        try:
            data = s3.get_object(key, tenant_id=tid)
        except Exception:
            missing_remote.append(key)
            continue
        sha = hashlib.sha256(data).hexdigest()
        if sha != expected_sha or len(data) != expected_size:
            digest_mismatches.append(key)
            continue
        local.put_object(key, data, content_type=str(rec["mime_type"]), tenant_id=tid)
        restored += 1
        rb = local.get_object(key, tenant_id=tid)
        if len(rb) == expected_size and hashlib.sha256(rb).hexdigest() == expected_sha:
            verified += 1
    return {
        "direction": "s3_to_local",
        "records_total": len(records),
        "restored": restored,
        "verified": verified,
        "missing_remote": missing_remote,
        "digest_mismatches": digest_mismatches,
        "ok": not missing_remote and not digest_mismatches and restored == verified == len(records),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="SkillGraph reversible object storage migration tool")
    ap.add_argument("action", choices=["copy-to-s3", "sync-to-local"])
    ap.add_argument("--delete-verified-local", action="store_true")
    ap.add_argument("--confirm-delete-local", action="store_true")
    ap.add_argument("--force-while-local-active", action="store_true")
    args = ap.parse_args(argv)
    local = LocalFilesystemStorage()
    s3 = _s3_from_settings()
    if args.action == "copy-to-s3":
        res = migrate_local_to_s3(
            local=local,
            s3=s3,
            delete_local=args.delete_verified_local,
            confirm_delete=args.confirm_delete_local,
            force_while_local_active=args.force_while_local_active,
        )
    else:
        res = migrate_s3_to_local(s3=s3, local=local)
    print(json.dumps(res, indent=2))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
