#!/usr/bin/env python3
"""Non-destructive database migration and platform-admin bootstrap CLI."""
from __future__ import annotations

import argparse
import getpass
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import store
from app.migrations import MIGRATIONS, apply_migrations, get_applied_migrations
from app.security import pw_hash, validate_password_strength


def cmd_status() -> int:
    with store.connection() as c:
        applied = get_applied_migrations(c)
        applied_versions = {m["version"] for m in applied}
        pending = [{"version": v, "name": n} for v, n, _ in MIGRATIONS if v not in applied_versions]
        print(json.dumps({"db": str(store.DB), "applied": applied, "pending": pending}, indent=2))
    return 0


def cmd_upgrade(backup_dir: Path | None) -> int:
    if backup_dir is not None and store.DB.is_file():
        import subprocess
        res = subprocess.run(
            [sys.executable, str(ROOT / "scripts/backup_restore.py"), "backup", "--db", str(store.DB), "--out", str(backup_dir)],
            capture_output=True, text=True,
        )
        if res.returncode != 0:
            print(res.stderr, file=sys.stderr)
            return 1
    with store.connection() as c:
        ran = apply_migrations(c)
        ic = [r[0] for r in c.execute("PRAGMA integrity_check").fetchall()]
        fk = c.execute("PRAGMA foreign_key_check").fetchall()
        print(json.dumps({"db": str(store.DB), "applied_now": ran, "integrity_check": ic, "foreign_key_errors": len(fk)}, indent=2))
        return 0 if (ic == ["ok"] and len(fk) == 0) else 1


def cmd_bootstrap_admin(email: str, name: str, tenant_name: str, tenant_slug: str) -> int:
    password = getpass.getpass("Platform admin password (10+ chars, strong): ")
    errs = validate_password_strength(password)
    if errs:
        print("ERROR: " + " ".join(errs), file=sys.stderr)
        return 1
    now = store.utc_now()
    with store.connection() as c:
        apply_migrations(c)
        t = c.execute("SELECT id FROM tenants WHERE slug=?", (tenant_slug,)).fetchone()
        if t:
            tid = t["id"]
        else:
            tid = c.execute(
                "INSERT INTO tenants(name, slug, status, created_at) VALUES (?, ?, 'active', ?)",
                (tenant_name, tenant_slug, now),
            ).lastrowid
        if c.execute("SELECT id FROM users WHERE email=?", (email.strip().lower(),)).fetchone():
            print("ERROR: user email already exists", file=sys.stderr)
            return 1
        uid = c.execute(
            """
            INSERT INTO users(tenant_id, name, email, password_hash, role, branch, cgpa, backlogs,
                              github_consent, share_with_recruiters, is_active, created_at, updated_at, password_changed_at)
            VALUES (?, ?, ?, ?, 'platform_admin', 'Platform Ops', 0, 0, 0, 0, 1, ?, ?, ?)
            """,
            (tid, name.strip(), email.strip().lower(), pw_hash(password), now, now, now),
        ).lastrowid
        store.log_platform_event(c, uid, "platform.admin_bootstrapped", {"tenant_id": tid})
        print(json.dumps({"tenant_id": tid, "admin_user_id": uid, "email": email.strip().lower()}))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="SkillGraph migration CLI")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status")
    p_up = sub.add_parser("upgrade")
    p_up.add_argument("--backup-dir", type=Path, default=None)
    p_ba = sub.add_parser("bootstrap-admin")
    p_ba.add_argument("--email", required=True)
    p_ba.add_argument("--name", required=True)
    p_ba.add_argument("--tenant-name", default="SkillGraph Platform")
    p_ba.add_argument("--tenant-slug", default="platform")

    args = ap.parse_args()
    if args.cmd == "status":
        return cmd_status()
    if args.cmd == "upgrade":
        return cmd_upgrade(args.backup_dir)
    return cmd_bootstrap_admin(args.email, args.name, args.tenant_name, args.tenant_slug)


if __name__ == "__main__":
    raise SystemExit(main())
