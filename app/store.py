"""SQLite persistence layer with versioned migrations, WAL mode, and hash-chained audits."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from .config import load_settings
from .migrations import apply_migrations
from .security import pw_check, pw_hash, pw_needs_rehash  # noqa: F401 (re-exported)

DB = Path(os.environ.get("SKILLGRAPH_DB", str(Path(__file__).resolve().parents[1] / "skillgraph.db")))
UPLOAD_DIR = Path(os.environ.get("SKILLGRAPH_UPLOAD_DIR", str(Path(__file__).resolve().parents[1] / "uploads")))


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@contextmanager
def connection():
    DB.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(str(DB), timeout=15)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA busy_timeout=15000")
    c.execute("PRAGMA synchronous=NORMAL")
    try:
        yield c
        c.commit()
    except Exception:
        c.rollback()
        raise
    finally:
        c.close()


def as_dict(row):
    return dict(row) if row else None


def log_event(c, tenant_id: int, actor_id: int, action: str, data: dict):
    prior = c.execute(
        "SELECT digest FROM audit_events WHERE tenant_id=? ORDER BY id DESC LIMIT 1",
        (tenant_id,),
    ).fetchone()
    prev = prior["digest"] if prior else "GENESIS"
    stamp = utc_now()
    payload = json.dumps(
        {
            "tenant_id": tenant_id,
            "actor_id": actor_id,
            "action": action,
            "data": data,
            "stamp": stamp,
            "prev": prev,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    c.execute(
        "INSERT INTO audit_events (tenant_id, actor_id, action, payload, created_at, prev_digest, digest) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (tenant_id, actor_id, action, json.dumps(data, sort_keys=True), stamp, prev, digest),
    )


def log_platform_event(c, actor_id: int, action: str, data: dict):
    """Append a hash-chained governance event isolated from college tenant audit logs."""
    prior = c.execute(
        "SELECT digest FROM platform_audit_events ORDER BY id DESC LIMIT 1"
    ).fetchone()
    prev = prior["digest"] if prior else "GENESIS"
    stamp = utc_now()
    payload = json.dumps(
        {
            "scope": "platform",
            "actor_id": actor_id,
            "action": action,
            "data": data,
            "stamp": stamp,
            "prev": prev,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    c.execute(
        "INSERT INTO platform_audit_events (actor_id, action, payload, created_at, prev_digest, digest) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (actor_id, action, json.dumps(data, sort_keys=True), stamp, prev, digest),
    )


def verify_platform_audit(c) -> dict:
    events = c.execute(
        "SELECT * FROM platform_audit_events ORDER BY id ASC"
    ).fetchall()
    previous = "GENESIS"
    failures = []
    for e in events:
        data = json.loads(e["payload"])
        payload = json.dumps(
            {
                "scope": "platform",
                "actor_id": e["actor_id"],
                "action": e["action"],
                "data": data,
                "stamp": e["created_at"],
                "prev": previous,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        if e["prev_digest"] != previous or e["digest"] != digest:
            failures.append(e["id"])
        previous = e["digest"]
    return {
        "integrity": "chain_matches" if not failures else "chain_mismatch",
        "events_checked": len(events),
        "failed_event_ids": failures,
        "limitation": "Database administrators can rewrite all records and recalculate hashes; not externally anchored",
    }


def init_db() -> None:
    cfg = load_settings()
    with connection() as c:
        apply_migrations(c)
        if not cfg.seed_demo:
            return
        if c.execute("SELECT COUNT(*) AS n FROM tenants").fetchone()["n"]:
            return
        now = utc_now()
        c.executemany(
            "INSERT INTO tenants(id, name, slug, status, created_at) VALUES (?, ?, ?, ?, ?)",
            [
                (1, "Northstar Engineering College", "northstar", "active", now),
                (2, "Harbor Institute of Technology", "harbor", "active", now),
            ],
        )
        pass_hash = pw_hash("DemoPass123!")
        users = [
            (1, 1, "Rahul Sharma", "rahul@northstar.demo", pass_hash, "student", "Computer Engineering", 8.2, 0, 1, now, 0, 0, 1, now, now),
            (2, 1, "Priya Kulkarni", "priya@northstar.demo", pass_hash, "student", "Electronics Engineering", 7.6, 1, 1, now, 0, 0, 1, now, now),
            (3, 1, "Dr. Meera Rao", "officer@northstar.demo", pass_hash, "officer", "Placement Office", 0, 0, 0, None, 0, 0, 1, now, now),
            (4, 1, "Samir Iyer", "recruiter@northstar.demo", pass_hash, "recruiter", "Recruitment", 0, 0, 0, None, 0, 0, 1, now, now),
            (5, 2, "Aarav Desai", "aarav@harbor.demo", pass_hash, "student", "Computer Engineering", 9.1, 0, 1, now, 0, 0, 1, now, now),
            (6, 2, "Dr. Leena Nair", "officer@harbor.demo", pass_hash, "officer", "Placement Office", 0, 0, 0, None, 0, 0, 1, now, now),
            (7, 1, "Prof. Arjun Menon", "reviewer@northstar.demo", pass_hash, "reviewer", "Faculty Review Board", 0, 0, 0, None, 0, 0, 1, now, now),
            (8, 1, "Ananya Joshi", "admin@northstar.demo", pass_hash, "college_admin", "Administration", 0, 0, 0, None, 0, 0, 1, now, now),
            (9, 1, "Platform Governance", "platform@skillgraph.demo", pass_hash, "platform_admin", "Platform Ops", 0, 0, 0, None, 0, 0, 1, now, now),
            (10, 2, "Prof. Vikram Sen", "reviewer@harbor.demo", pass_hash, "reviewer", "Faculty Review Board", 0, 0, 0, None, 0, 0, 1, now, now),
        ]
        c.executemany(
            """
            INSERT INTO users(
                id, tenant_id, name, email, password_hash, role, branch, cgpa, backlogs,
                academic_verified, academic_verified_at,
                github_consent, share_with_recruiters, is_active, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            users,
        )
        for tenant, user, skills in [
            (1, 1, ["Python", "SQL", "REST APIs", "Git"]),
            (1, 2, ["C++", "PCB Design", "Embedded Systems"]),
            (2, 5, ["Python", "SQL"]),
        ]:
            for skill in skills:
                c.execute(
                    "INSERT INTO claims(tenant_id, user_id, skill, created_at) VALUES (?, ?, ?, ?)",
                    (tenant, user, skill, now),
                )
        # Seed as DEMO evidence, explicitly not verified. No simulated student is falsely certified.
        c.executemany(
            "INSERT INTO evidence(tenant_id, user_id, skill, kind, title, source_url, details, status, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (1, 1, "Python", "project", "Demo: API project source record", "", "Synthetic seed evidence, not externally validated", "submitted", now),
                (1, 1, "REST APIs", "project", "Demo: REST endpoint design", "", "Synthetic seed evidence, not externally validated", "submitted", now),
                (1, 2, "PCB Design", "lab", "Demo: PCB design lab record", "", "Synthetic seed evidence, not externally validated", "submitted", now),
                (2, 5, "Python", "project", "Demo: Python assignment", "", "Synthetic seed evidence, not externally validated", "submitted", now),
            ],
        )
        c.executemany(
            "INSERT INTO jobs(id, tenant_id, company, title, role_type, min_cgpa, max_backlogs, required_skills, date_text, rule_version) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (1, 1, "Nimbus Systems", "Backend Developer", "backend", 7.0, 0, json.dumps(["Python", "SQL", "REST APIs"]), "2027-01-12", 1),
                (2, 1, "Aster Robotics", "Embedded Systems Engineer", "embedded", 7.0, 1, json.dumps(["C++", "Embedded Systems", "PCB Design"]), "2027-01-17", 1),
                (3, 1, "Bluebird Labs", "Full Stack Engineer", "fullstack", 7.5, 0, json.dumps(["JavaScript", "SQL", "Git"]), "2027-01-20", 1),
                (4, 2, "Harbor Tech", "Backend Engineer", "backend", 7.5, 0, json.dumps(["Python", "SQL"]), "2027-01-22", 1),
            ],
        )
        log_event(c, 1, 3, "demo.seed", {"note": "synthetic data only; no skills verified"})
        log_event(c, 2, 6, "demo.seed", {"note": "synthetic data only; no skills verified"})
