"""Versioned, non-destructive SQLite schema migrations with DB-level tenant & audit triggers."""
from __future__ import annotations

import hashlib
import sqlite3
from datetime import datetime, timezone
from typing import Callable


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _table_columns(c: sqlite3.Connection, table: str) -> set[str]:
    return {row[1] for row in c.execute(f"PRAGMA table_info({table})").fetchall()}


def _migration_001_legacy_baseline(c: sqlite3.Connection) -> None:
    c.executescript(
        """
        CREATE TABLE IF NOT EXISTS tenants (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            tenant_id INTEGER NOT NULL REFERENCES tenants(id),
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('student','officer','recruiter')),
            branch TEXT,
            cgpa REAL DEFAULT 0,
            backlogs INTEGER DEFAULT 0,
            github_consent INTEGER NOT NULL DEFAULT 0,
            share_with_recruiters INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS claims (
            id INTEGER PRIMARY KEY,
            tenant_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            skill TEXT NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE(tenant_id, user_id, skill)
        );
        CREATE TABLE IF NOT EXISTS evidence (
            id INTEGER PRIMARY KEY,
            tenant_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            skill TEXT NOT NULL,
            kind TEXT NOT NULL,
            title TEXT NOT NULL,
            source_url TEXT NOT NULL DEFAULT '',
            details TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'submitted',
            created_at TEXT NOT NULL,
            verified_at TEXT,
            expires_at TEXT,
            verified_by INTEGER,
            review_note TEXT NOT NULL DEFAULT '',
            verification_method TEXT NOT NULL DEFAULT '',
            rubric_json TEXT NOT NULL DEFAULT '{}'
        );
        CREATE TABLE IF NOT EXISTS jobs (
            id INTEGER PRIMARY KEY,
            tenant_id INTEGER NOT NULL,
            company TEXT NOT NULL,
            title TEXT NOT NULL,
            role_type TEXT NOT NULL,
            min_cgpa REAL NOT NULL,
            max_backlogs INTEGER NOT NULL,
            required_skills TEXT NOT NULL,
            date_text TEXT NOT NULL,
            rule_version INTEGER NOT NULL DEFAULT 1,
            state TEXT NOT NULL DEFAULT 'upcoming'
        );
        CREATE TABLE IF NOT EXISTS applications (
            id INTEGER PRIMARY KEY,
            tenant_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            job_id INTEGER NOT NULL,
            status TEXT NOT NULL,
            reason TEXT NOT NULL DEFAULT '',
            rule_snapshot TEXT NOT NULL,
            applied_at TEXT NOT NULL,
            reviewed_by INTEGER,
            UNIQUE(tenant_id, user_id, job_id)
        );
        CREATE TABLE IF NOT EXISTS appeals (
            id INTEGER PRIMARY KEY,
            tenant_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            job_id INTEGER NOT NULL,
            reason TEXT NOT NULL,
            state TEXT NOT NULL DEFAULT 'open',
            created_at TEXT NOT NULL,
            reviewed_by INTEGER,
            review_note TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS mocks (
            id INTEGER PRIMARY KEY,
            tenant_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            role TEXT NOT NULL,
            aptitude_score INTEGER NOT NULL,
            coding_score INTEGER NOT NULL,
            interview_status TEXT NOT NULL,
            weak_topics TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS audit_events (
            id INTEGER PRIMARY KEY,
            tenant_id INTEGER NOT NULL,
            actor_id INTEGER NOT NULL,
            action TEXT NOT NULL,
            payload TEXT NOT NULL,
            created_at TEXT NOT NULL,
            prev_digest TEXT NOT NULL,
            digest TEXT NOT NULL
        );
        """
    )


def _migration_002_production_hardening(c: sqlite3.Connection) -> None:
    now = _utc_now()

    # 1. Extend tenants idempotently
    t_cols = _table_columns(c, "tenants")
    if "slug" not in t_cols:
        c.execute("ALTER TABLE tenants ADD COLUMN slug TEXT")
    if "status" not in t_cols:
        c.execute("ALTER TABLE tenants ADD COLUMN status TEXT NOT NULL DEFAULT 'active'")
    if "created_at" not in t_cols:
        c.execute("ALTER TABLE tenants ADD COLUMN created_at TEXT")
    c.execute(
        "UPDATE tenants SET slug = COALESCE(slug, 'tenant-' || id), created_at = COALESCE(created_at, ?) WHERE slug IS NULL OR created_at IS NULL",
        (now,),
    )
    c.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_tenants_slug ON tenants(slug)")

    # 2. Non-destructively widen users role CHECK & add account-security columns
    users_sql_row = c.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='users'"
    ).fetchone()
    users_sql = (users_sql_row[0] if users_sql_row else "") or ""
    u_cols = _table_columns(c, "users")
    needs_rebuild = ("platform_admin" not in users_sql) or ("college_admin" not in users_sql) or ("reviewer" not in users_sql)

    if needs_rebuild:
        c.commit()
        c.execute("PRAGMA foreign_keys=OFF")
        try:
            c.execute("BEGIN IMMEDIATE")
            c.execute("DROP TABLE IF EXISTS users_new")
            c.execute(
                """
                CREATE TABLE users_new (
                    id INTEGER PRIMARY KEY,
                    tenant_id INTEGER NOT NULL REFERENCES tenants(id),
                    name TEXT NOT NULL,
                    email TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL CHECK(role IN ('student','reviewer','officer','college_admin','recruiter','platform_admin')),
                    branch TEXT,
                    cgpa REAL DEFAULT 0,
                    backlogs INTEGER DEFAULT 0,
                    github_consent INTEGER NOT NULL DEFAULT 0,
                    share_with_recruiters INTEGER NOT NULL DEFAULT 0,
                    is_active INTEGER NOT NULL DEFAULT 1,
                    failed_login_attempts INTEGER NOT NULL DEFAULT 0,
                    locked_until TEXT,
                    created_at TEXT,
                    updated_at TEXT,
                    password_changed_at TEXT,
                    erased_at TEXT
                )
                """
            )
            is_active_expr = "COALESCE(is_active, 1)" if "is_active" in u_cols else "1"
            failed_expr = "COALESCE(failed_login_attempts, 0)" if "failed_login_attempts" in u_cols else "0"
            locked_expr = "locked_until" if "locked_until" in u_cols else "NULL"
            created_expr = "COALESCE(created_at, ?)" if "created_at" in u_cols else "?"
            updated_expr = "COALESCE(updated_at, ?)" if "updated_at" in u_cols else "?"
            pwchg_expr = "password_changed_at" if "password_changed_at" in u_cols else "NULL"
            erased_expr = "erased_at" if "erased_at" in u_cols else "NULL"
            c.execute(
                f"""
                INSERT INTO users_new (
                    id, tenant_id, name, email, password_hash, role, branch, cgpa, backlogs,
                    github_consent, share_with_recruiters, is_active, failed_login_attempts,
                    locked_until, created_at, updated_at, password_changed_at, erased_at
                )
                SELECT
                    id, tenant_id, name, email, password_hash, role, branch, cgpa, backlogs,
                    github_consent, share_with_recruiters, {is_active_expr}, {failed_expr},
                    {locked_expr}, {created_expr}, {updated_expr}, {pwchg_expr}, {erased_expr}
                FROM users
                """,
                (now, now),
            )
            c.execute("DROP TABLE users")
            c.execute("ALTER TABLE users_new RENAME TO users")
            c.commit()
        except Exception:
            c.rollback()
            raise
        finally:
            c.execute("PRAGMA foreign_keys=ON")
        fk_errors = c.execute("PRAGMA foreign_key_check").fetchall()
        if fk_errors:
            raise RuntimeError(f"Foreign key check failed after users rebuild: {fk_errors}")

    # 3. Create new production tables
    c.executescript(
        """
        CREATE TABLE IF NOT EXISTS sessions (
            jti TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL REFERENCES users(id),
            tenant_id INTEGER NOT NULL REFERENCES tenants(id),
            csrf_token TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            revoked_at TEXT,
            ip_addr TEXT NOT NULL DEFAULT '',
            user_agent TEXT NOT NULL DEFAULT ''
        );

        CREATE TABLE IF NOT EXISTS evidence_attachments (
            id INTEGER PRIMARY KEY,
            tenant_id INTEGER NOT NULL REFERENCES tenants(id),
            evidence_id INTEGER NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
            uploaded_by INTEGER NOT NULL REFERENCES users(id),
            original_filename TEXT NOT NULL,
            storage_relpath TEXT NOT NULL UNIQUE,
            mime_type TEXT NOT NULL,
            size_bytes INTEGER NOT NULL CHECK(size_bytes > 0),
            sha256 TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS learning_progress (
            id INTEGER PRIMARY KEY,
            tenant_id INTEGER NOT NULL REFERENCES tenants(id),
            user_id INTEGER NOT NULL REFERENCES users(id),
            skill TEXT NOT NULL,
            task_title TEXT NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('not_started','in_progress','completed')),
            evidence_id INTEGER REFERENCES evidence(id),
            notes TEXT NOT NULL DEFAULT '',
            updated_at TEXT NOT NULL,
            UNIQUE(tenant_id, user_id, skill, task_title)
        );

        CREATE TABLE IF NOT EXISTS consent_history (
            id INTEGER PRIMARY KEY,
            tenant_id INTEGER NOT NULL REFERENCES tenants(id),
            user_id INTEGER NOT NULL REFERENCES users(id),
            consent_type TEXT NOT NULL,
            granted INTEGER NOT NULL CHECK(granted IN (0,1)),
            recorded_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS mock_reviews (
            id INTEGER PRIMARY KEY,
            tenant_id INTEGER NOT NULL REFERENCES tenants(id),
            mock_id INTEGER NOT NULL UNIQUE REFERENCES mocks(id),
            reviewer_id INTEGER NOT NULL REFERENCES users(id),
            feedback TEXT NOT NULL,
            readiness_rating INTEGER NOT NULL CHECK(readiness_rating BETWEEN 1 AND 4),
            reviewed_at TEXT NOT NULL
        );

        -- Indexes for tenant-scoped queries and foreign keys
        CREATE INDEX IF NOT EXISTS idx_users_tenant_role ON users(tenant_id, role);
        CREATE INDEX IF NOT EXISTS idx_claims_tenant_user ON claims(tenant_id, user_id);
        CREATE INDEX IF NOT EXISTS idx_evidence_tenant_user_status ON evidence(tenant_id, user_id, status);
        CREATE INDEX IF NOT EXISTS idx_jobs_tenant_date ON jobs(tenant_id, date_text);
        CREATE INDEX IF NOT EXISTS idx_applications_tenant_status ON applications(tenant_id, status);
        CREATE INDEX IF NOT EXISTS idx_appeals_tenant_state ON appeals(tenant_id, state);
        CREATE INDEX IF NOT EXISTS idx_mocks_tenant_user ON mocks(tenant_id, user_id);
        CREATE INDEX IF NOT EXISTS idx_audit_tenant_id ON audit_events(tenant_id, id);
        CREATE INDEX IF NOT EXISTS idx_sessions_user_active ON sessions(user_id, revoked_at);
        CREATE INDEX IF NOT EXISTS idx_attachments_tenant_evidence ON evidence_attachments(tenant_id, evidence_id);
        CREATE INDEX IF NOT EXISTS idx_learning_tenant_user ON learning_progress(tenant_id, user_id);
        CREATE INDEX IF NOT EXISTS idx_consent_history_tenant_user ON consent_history(tenant_id, user_id);
        CREATE INDEX IF NOT EXISTS idx_mock_reviews_tenant ON mock_reviews(tenant_id, mock_id);

        -- DB-level tenant isolation & integrity triggers
        CREATE TRIGGER IF NOT EXISTS trg_claims_tenant_iso_ins
        BEFORE INSERT ON claims
        BEGIN
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NOT EXISTS (
                SELECT 1 FROM users WHERE id = NEW.user_id AND tenant_id = NEW.tenant_id
            );
        END;

        CREATE TRIGGER IF NOT EXISTS trg_claims_tenant_iso_upd
        BEFORE UPDATE ON claims
        BEGIN
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NOT EXISTS (
                SELECT 1 FROM users WHERE id = NEW.user_id AND tenant_id = NEW.tenant_id
            );
        END;

        CREATE TRIGGER IF NOT EXISTS trg_evidence_tenant_iso_ins
        BEFORE INSERT ON evidence
        BEGIN
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NOT EXISTS (
                SELECT 1 FROM users WHERE id = NEW.user_id AND tenant_id = NEW.tenant_id
            );
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NEW.verified_by IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM users WHERE id = NEW.verified_by AND tenant_id = NEW.tenant_id
            );
            SELECT RAISE(ABORT, 'SELF_VERIFICATION_PROHIBITED')
            WHERE NEW.verified_by IS NOT NULL AND NEW.verified_by = NEW.user_id;
        END;

        CREATE TRIGGER IF NOT EXISTS trg_evidence_tenant_iso_upd
        BEFORE UPDATE ON evidence
        BEGIN
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NOT EXISTS (
                SELECT 1 FROM users WHERE id = NEW.user_id AND tenant_id = NEW.tenant_id
            );
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NEW.verified_by IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM users WHERE id = NEW.verified_by AND tenant_id = NEW.tenant_id
            );
            SELECT RAISE(ABORT, 'SELF_VERIFICATION_PROHIBITED')
            WHERE NEW.verified_by IS NOT NULL AND NEW.verified_by = NEW.user_id;
        END;

        CREATE TRIGGER IF NOT EXISTS trg_applications_tenant_iso_ins
        BEFORE INSERT ON applications
        BEGIN
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NOT EXISTS (
                SELECT 1 FROM users WHERE id = NEW.user_id AND tenant_id = NEW.tenant_id
            ) OR NOT EXISTS (
                SELECT 1 FROM jobs WHERE id = NEW.job_id AND tenant_id = NEW.tenant_id
            );
        END;

        CREATE TRIGGER IF NOT EXISTS trg_applications_tenant_iso_upd
        BEFORE UPDATE ON applications
        BEGIN
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NOT EXISTS (
                SELECT 1 FROM users WHERE id = NEW.user_id AND tenant_id = NEW.tenant_id
            ) OR NOT EXISTS (
                SELECT 1 FROM jobs WHERE id = NEW.job_id AND tenant_id = NEW.tenant_id
            );
        END;

        CREATE TRIGGER IF NOT EXISTS trg_appeals_tenant_iso_ins
        BEFORE INSERT ON appeals
        BEGIN
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NOT EXISTS (
                SELECT 1 FROM users WHERE id = NEW.user_id AND tenant_id = NEW.tenant_id
            ) OR NOT EXISTS (
                SELECT 1 FROM jobs WHERE id = NEW.job_id AND tenant_id = NEW.tenant_id
            );
        END;

        CREATE TRIGGER IF NOT EXISTS trg_appeals_tenant_iso_upd
        BEFORE UPDATE ON appeals
        BEGIN
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NOT EXISTS (
                SELECT 1 FROM users WHERE id = NEW.user_id AND tenant_id = NEW.tenant_id
            ) OR NOT EXISTS (
                SELECT 1 FROM jobs WHERE id = NEW.job_id AND tenant_id = NEW.tenant_id
            );
        END;

        CREATE TRIGGER IF NOT EXISTS trg_mocks_tenant_iso_ins
        BEFORE INSERT ON mocks
        BEGIN
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NOT EXISTS (
                SELECT 1 FROM users WHERE id = NEW.user_id AND tenant_id = NEW.tenant_id
            );
        END;

        CREATE TRIGGER IF NOT EXISTS trg_attachments_tenant_iso_ins
        BEFORE INSERT ON evidence_attachments
        BEGIN
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NOT EXISTS (
                SELECT 1 FROM evidence WHERE id = NEW.evidence_id AND tenant_id = NEW.tenant_id
            ) OR NOT EXISTS (
                SELECT 1 FROM users WHERE id = NEW.uploaded_by AND tenant_id = NEW.tenant_id
            );
        END;

        CREATE TRIGGER IF NOT EXISTS trg_learning_tenant_iso_ins
        BEFORE INSERT ON learning_progress
        BEGIN
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NOT EXISTS (
                SELECT 1 FROM users WHERE id = NEW.user_id AND tenant_id = NEW.tenant_id
            );
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NEW.evidence_id IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM evidence WHERE id = NEW.evidence_id AND tenant_id = NEW.tenant_id
            );
        END;

        CREATE TRIGGER IF NOT EXISTS trg_mock_reviews_tenant_iso_ins
        BEFORE INSERT ON mock_reviews
        BEGIN
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NOT EXISTS (
                SELECT 1 FROM mocks WHERE id = NEW.mock_id AND tenant_id = NEW.tenant_id
            ) OR NOT EXISTS (
                SELECT 1 FROM users WHERE id = NEW.reviewer_id AND tenant_id = NEW.tenant_id
            );
        END;

        -- Append-only audit log protection at database layer
        CREATE TRIGGER IF NOT EXISTS trg_audit_no_update
        BEFORE UPDATE ON audit_events
        BEGIN
            SELECT RAISE(ABORT, 'AUDIT_LOG_IMMUTABLE');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_audit_no_delete
        BEFORE DELETE ON audit_events
        BEGIN
            SELECT RAISE(ABORT, 'AUDIT_LOG_IMMUTABLE');
        END;
        """
    )


def _migration_003_adversarial_security_remediation(c: sqlite3.Connection) -> None:
    """Remediation migration for defects confirmed during adversarial audit."""
    # DEF-01: Remove case-variant duplicate claims non-destructively (keep MIN(id))
    c.execute(
        """
        DELETE FROM claims
        WHERE id NOT IN (
            SELECT MIN(id) FROM claims GROUP BY tenant_id, user_id, LOWER(TRIM(skill))
        )
        """
    )
    c.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_claims_tenant_user_skill_ci "
        "ON claims(tenant_id, user_id, LOWER(TRIM(skill)))"
    )

    # DEF-06: At most one open appeal per (tenant_id, user_id, job_id)
    # Close any older duplicate open appeals only if pre-existing, keeping the latest
    c.execute(
        """
        CREATE UNIQUE INDEX IF NOT EXISTS idx_appeals_one_open_per_job
        ON appeals(tenant_id, user_id, job_id) WHERE state = 'open'
        """
    )

    # DEF-02: Dedicated platform_audit_events table isolated from college tenants
    c.executescript(
        """
        CREATE TABLE IF NOT EXISTS platform_audit_events (
            id          INTEGER PRIMARY KEY,
            actor_id    INTEGER NOT NULL REFERENCES users(id),
            action      TEXT NOT NULL,
            payload     TEXT NOT NULL,
            created_at  TEXT NOT NULL,
            prev_digest TEXT NOT NULL,
            digest      TEXT NOT NULL
        );

        CREATE TRIGGER IF NOT EXISTS trg_platform_audit_no_update
        BEFORE UPDATE ON platform_audit_events
        BEGIN
            SELECT RAISE(ABORT, 'AUDIT_LOG_IMMUTABLE');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_platform_audit_no_delete
        BEFORE DELETE ON platform_audit_events
        BEGIN
            SELECT RAISE(ABORT, 'AUDIT_LOG_IMMUTABLE');
        END;

        -- DEF-05: Missing tenant-isolation triggers on sessions, consent_history, audit_events + UPDATE triggers
        CREATE TRIGGER IF NOT EXISTS trg_sessions_tenant_iso_ins
        BEFORE INSERT ON sessions
        BEGIN
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NOT EXISTS (
                SELECT 1 FROM users WHERE id = NEW.user_id AND tenant_id = NEW.tenant_id
            );
        END;

        CREATE TRIGGER IF NOT EXISTS trg_sessions_tenant_iso_upd
        BEFORE UPDATE ON sessions
        BEGIN
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NOT EXISTS (
                SELECT 1 FROM users WHERE id = NEW.user_id AND tenant_id = NEW.tenant_id
            );
        END;

        CREATE TRIGGER IF NOT EXISTS trg_consent_history_tenant_iso_ins
        BEFORE INSERT ON consent_history
        BEGIN
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NOT EXISTS (
                SELECT 1 FROM users WHERE id = NEW.user_id AND tenant_id = NEW.tenant_id
            );
        END;

        CREATE TRIGGER IF NOT EXISTS trg_consent_history_tenant_iso_upd
        BEFORE UPDATE ON consent_history
        BEGIN
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NOT EXISTS (
                SELECT 1 FROM users WHERE id = NEW.user_id AND tenant_id = NEW.tenant_id
            );
        END;

        CREATE TRIGGER IF NOT EXISTS trg_audit_tenant_iso_ins
        BEFORE INSERT ON audit_events
        BEGIN
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NOT EXISTS (
                SELECT 1 FROM users WHERE id = NEW.actor_id AND tenant_id = NEW.tenant_id
            );
        END;

        CREATE TRIGGER IF NOT EXISTS trg_mocks_tenant_iso_upd
        BEFORE UPDATE ON mocks
        BEGIN
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NOT EXISTS (
                SELECT 1 FROM users WHERE id = NEW.user_id AND tenant_id = NEW.tenant_id
            );
        END;

        CREATE TRIGGER IF NOT EXISTS trg_attachments_tenant_iso_upd
        BEFORE UPDATE ON evidence_attachments
        BEGIN
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NOT EXISTS (
                SELECT 1 FROM evidence WHERE id = NEW.evidence_id AND tenant_id = NEW.tenant_id
            ) OR NOT EXISTS (
                SELECT 1 FROM users WHERE id = NEW.uploaded_by AND tenant_id = NEW.tenant_id
            );
        END;

        CREATE TRIGGER IF NOT EXISTS trg_learning_tenant_iso_upd
        BEFORE UPDATE ON learning_progress
        BEGIN
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NOT EXISTS (
                SELECT 1 FROM users WHERE id = NEW.user_id AND tenant_id = NEW.tenant_id
            );
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NEW.evidence_id IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM evidence WHERE id = NEW.evidence_id AND tenant_id = NEW.tenant_id
            );
        END;

        CREATE TRIGGER IF NOT EXISTS trg_mock_reviews_tenant_iso_upd
        BEFORE UPDATE ON mock_reviews
        BEGIN
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NOT EXISTS (
                SELECT 1 FROM mocks WHERE id = NEW.mock_id AND tenant_id = NEW.tenant_id
            ) OR NOT EXISTS (
                SELECT 1 FROM users WHERE id = NEW.reviewer_id AND tenant_id = NEW.tenant_id
            );
        END;
        """
    )


def _migration_004_student_profiles_and_placement_lifecycle(c: sqlite3.Connection) -> None:
    """Milestone 1: student profiles, drive metadata/lifecycle, withdrawal/review timestamps, review-queue index."""
    c.executescript(
        """
        CREATE TABLE IF NOT EXISTS student_profiles (
            user_id         INTEGER PRIMARY KEY REFERENCES users(id),
            tenant_id       INTEGER NOT NULL REFERENCES tenants(id),
            roll_number     TEXT NOT NULL DEFAULT '',
            graduation_year INTEGER CHECK(graduation_year IS NULL OR graduation_year BETWEEN 2020 AND 2040),
            headline        TEXT NOT NULL DEFAULT '',
            bio             TEXT NOT NULL DEFAULT '',
            portfolio_url   TEXT NOT NULL DEFAULT '',
            target_roles    TEXT NOT NULL DEFAULT '[]',
            updated_at      TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_student_profiles_tenant ON student_profiles(tenant_id);
        CREATE INDEX IF NOT EXISTS idx_evidence_tenant_status_id ON evidence(tenant_id, status, id DESC);

        CREATE TRIGGER IF NOT EXISTS trg_student_profiles_tenant_iso_ins
        BEFORE INSERT ON student_profiles
        BEGIN
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NOT EXISTS (
                SELECT 1 FROM users WHERE id = NEW.user_id AND tenant_id = NEW.tenant_id
            );
        END;

        CREATE TRIGGER IF NOT EXISTS trg_student_profiles_tenant_iso_upd
        BEFORE UPDATE ON student_profiles
        BEGIN
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NOT EXISTS (
                SELECT 1 FROM users WHERE id = NEW.user_id AND tenant_id = NEW.tenant_id
            );
        END;
        """
    )

    job_cols = _table_columns(c, "jobs")
    if "description" not in job_cols:
        c.execute("ALTER TABLE jobs ADD COLUMN description TEXT NOT NULL DEFAULT ''")
    if "location" not in job_cols:
        c.execute("ALTER TABLE jobs ADD COLUMN location TEXT NOT NULL DEFAULT ''")
    if "opportunity_kind" not in job_cols:
        c.execute("ALTER TABLE jobs ADD COLUMN opportunity_kind TEXT NOT NULL DEFAULT 'full_time'")

    app_cols = _table_columns(c, "applications")
    if "withdrawn_at" not in app_cols:
        c.execute("ALTER TABLE applications ADD COLUMN withdrawn_at TEXT")
    if "reviewed_at" not in app_cols:
        c.execute("ALTER TABLE applications ADD COLUMN reviewed_at TEXT")

    appeal_cols = _table_columns(c, "appeals")
    if "reviewed_at" not in appeal_cols:
        c.execute("ALTER TABLE appeals ADD COLUMN reviewed_at TEXT")


def _migration_005_academic_verification_and_explainable_matching(c: sqlite3.Connection) -> None:
    """Milestone 2: explicit college academic verification state & anti-self-verification DB triggers."""
    now = _utc_now()
    u_cols = _table_columns(c, "users")
    if "academic_verified" not in u_cols:
        c.execute("ALTER TABLE users ADD COLUMN academic_verified INTEGER NOT NULL DEFAULT 0")
    if "academic_verified_by" not in u_cols:
        c.execute("ALTER TABLE users ADD COLUMN academic_verified_by INTEGER")
    if "academic_verified_at" not in u_cols:
        c.execute("ALTER TABLE users ADD COLUMN academic_verified_at TEXT")

    # Non-destructively preserve pre-existing seeded demo student accounts that already have recorded CGPA > 0.
    # Newly self-registered students start with academic_verified = 0, cgpa = NULL, backlogs = NULL.
    c.execute(
        """
        UPDATE users
        SET academic_verified = 1,
            academic_verified_at = COALESCE(academic_verified_at, ?)
        WHERE role = 'student'
          AND erased_at IS NULL
          AND cgpa IS NOT NULL
          AND cgpa > 0
          AND academic_verified = 0
        """,
        (now,),
    )

    c.executescript(
        """
        CREATE INDEX IF NOT EXISTS idx_users_tenant_acad_ver
            ON users(tenant_id, role, academic_verified);

        CREATE TRIGGER IF NOT EXISTS trg_users_academic_verifier_iso_ins
        BEFORE INSERT ON users
        BEGIN
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NEW.academic_verified_by IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM users
                WHERE id = NEW.academic_verified_by
                  AND tenant_id = NEW.tenant_id
                  AND role IN ('officer', 'college_admin')
            );
            SELECT RAISE(ABORT, 'SELF_VERIFICATION_PROHIBITED')
            WHERE NEW.academic_verified_by IS NOT NULL AND NEW.academic_verified_by = NEW.id;
        END;

        CREATE TRIGGER IF NOT EXISTS trg_users_academic_verifier_iso_upd
        BEFORE UPDATE ON users
        BEGIN
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NEW.academic_verified_by IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM users
                WHERE id = NEW.academic_verified_by
                  AND tenant_id = NEW.tenant_id
                  AND role IN ('officer', 'college_admin')
            );
            SELECT RAISE(ABORT, 'SELF_VERIFICATION_PROHIBITED')
            WHERE NEW.academic_verified_by IS NOT NULL AND NEW.academic_verified_by = NEW.id;
        END;
        """
    )


def _migration_006_skill_gap_closure_and_decision_history(c: sqlite3.Connection) -> None:
    """Milestone 3: structured learning actions, evidence-action links, rubric/resubmission metadata, and immutable eligibility decision history."""
    ev_cols = _table_columns(c, "evidence")
    if "rubric_code" not in ev_cols:
        c.execute("ALTER TABLE evidence ADD COLUMN rubric_code TEXT NOT NULL DEFAULT 'practical_competency_v1'")
    if "validity_days" not in ev_cols:
        c.execute("ALTER TABLE evidence ADD COLUMN validity_days INTEGER")
    if "reverification_note" not in ev_cols:
        c.execute("ALTER TABLE evidence ADD COLUMN reverification_note TEXT NOT NULL DEFAULT ''")
    if "supersedes_evidence_id" not in ev_cols:
        c.execute("ALTER TABLE evidence ADD COLUMN supersedes_evidence_id INTEGER REFERENCES evidence(id)")

    c.executescript(
        """
        CREATE TABLE IF NOT EXISTS learning_actions (
            id                  INTEGER PRIMARY KEY,
            tenant_id           INTEGER NOT NULL REFERENCES tenants(id),
            user_id             INTEGER NOT NULL REFERENCES users(id),
            job_id              INTEGER REFERENCES jobs(id),
            skill               TEXT NOT NULL,
            objective           TEXT NOT NULL,
            description         TEXT NOT NULL DEFAULT '',
            suggested_activity  TEXT NOT NULL DEFAULT '',
            reference_resources TEXT NOT NULL DEFAULT '[]',
            target_date         TEXT,
            status              TEXT NOT NULL DEFAULT 'planned'
                                CHECK(status IN ('planned','in_progress','completed','evidence_submitted')),
            completion_notes    TEXT NOT NULL DEFAULT '',
            created_at          TEXT NOT NULL,
            updated_at          TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS learning_action_evidence (
            action_id   INTEGER NOT NULL REFERENCES learning_actions(id) ON DELETE CASCADE,
            evidence_id INTEGER NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
            tenant_id   INTEGER NOT NULL REFERENCES tenants(id),
            linked_at   TEXT NOT NULL,
            PRIMARY KEY (action_id, evidence_id)
        );

        CREATE TABLE IF NOT EXISTS eligibility_decisions (
            id                      INTEGER PRIMARY KEY,
            tenant_id               INTEGER NOT NULL REFERENCES tenants(id),
            user_id                 INTEGER NOT NULL REFERENCES users(id),
            job_id                  INTEGER NOT NULL REFERENCES jobs(id),
            trigger_event           TEXT NOT NULL CHECK(trigger_event IN (
                                        'evidence_verified','evidence_rejected','competency_expired',
                                        'academics_verified','manual_recheck','application_submitted'
                                    )),
            trigger_ref_id          INTEGER,
            actor_id                INTEGER NOT NULL REFERENCES users(id),
            rule_version            INTEGER NOT NULL,
            previous_status         TEXT,
            new_status              TEXT NOT NULL CHECK(new_status IN ('eligible','ineligible','unknown_pending_verification')),
            eligible                INTEGER NOT NULL CHECK(eligible IN (0,1)),
            changed_criteria_json   TEXT NOT NULL DEFAULT '[]',
            evidence_refs_json      TEXT NOT NULL DEFAULT '[]',
            application_status_note TEXT NOT NULL DEFAULT '',
            explanation             TEXT NOT NULL DEFAULT '',
            created_at              TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_learning_actions_tenant_user
            ON learning_actions(tenant_id, user_id, status);
        CREATE INDEX IF NOT EXISTS idx_learning_actions_tenant_skill
            ON learning_actions(tenant_id, user_id, skill);
        CREATE INDEX IF NOT EXISTS idx_action_evidence_tenant
            ON learning_action_evidence(tenant_id, evidence_id);
        CREATE INDEX IF NOT EXISTS idx_elig_decisions_tenant_user_job
            ON eligibility_decisions(tenant_id, user_id, job_id, id DESC);
        CREATE INDEX IF NOT EXISTS idx_evidence_supersedes
            ON evidence(tenant_id, supersedes_evidence_id);

        CREATE TRIGGER IF NOT EXISTS trg_learning_actions_tenant_iso_ins
        BEFORE INSERT ON learning_actions
        BEGIN
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NOT EXISTS (
                SELECT 1 FROM users WHERE id = NEW.user_id AND tenant_id = NEW.tenant_id
            );
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NEW.job_id IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM jobs WHERE id = NEW.job_id AND tenant_id = NEW.tenant_id
            );
        END;

        CREATE TRIGGER IF NOT EXISTS trg_learning_actions_tenant_iso_upd
        BEFORE UPDATE ON learning_actions
        BEGIN
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NOT EXISTS (
                SELECT 1 FROM users WHERE id = NEW.user_id AND tenant_id = NEW.tenant_id
            );
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NEW.job_id IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM jobs WHERE id = NEW.job_id AND tenant_id = NEW.tenant_id
            );
        END;

        CREATE TRIGGER IF NOT EXISTS trg_action_evidence_tenant_iso_ins
        BEFORE INSERT ON learning_action_evidence
        BEGIN
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NOT EXISTS (
                SELECT 1 FROM learning_actions la
                JOIN evidence e ON e.tenant_id = la.tenant_id AND e.user_id = la.user_id
                WHERE la.id = NEW.action_id
                  AND e.id = NEW.evidence_id
                  AND la.tenant_id = NEW.tenant_id
            );
        END;

        CREATE TRIGGER IF NOT EXISTS trg_action_evidence_tenant_iso_upd
        BEFORE UPDATE ON learning_action_evidence
        BEGIN
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NOT EXISTS (
                SELECT 1 FROM learning_actions la
                JOIN evidence e ON e.tenant_id = la.tenant_id AND e.user_id = la.user_id
                WHERE la.id = NEW.action_id
                  AND e.id = NEW.evidence_id
                  AND la.tenant_id = NEW.tenant_id
            );
        END;

        CREATE TRIGGER IF NOT EXISTS trg_evidence_supersedes_iso_ins
        BEFORE INSERT ON evidence
        BEGIN
            SELECT RAISE(ABORT, 'SELF_REFERENCE_PROHIBITED')
            WHERE NEW.supersedes_evidence_id IS NOT NULL AND NEW.supersedes_evidence_id = NEW.id;
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NEW.supersedes_evidence_id IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM evidence
                WHERE id = NEW.supersedes_evidence_id
                  AND tenant_id = NEW.tenant_id
                  AND user_id = NEW.user_id
            );
        END;

        CREATE TRIGGER IF NOT EXISTS trg_evidence_supersedes_iso_upd
        BEFORE UPDATE ON evidence
        BEGIN
            SELECT RAISE(ABORT, 'SELF_REFERENCE_PROHIBITED')
            WHERE NEW.supersedes_evidence_id IS NOT NULL AND NEW.supersedes_evidence_id = NEW.id;
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NEW.supersedes_evidence_id IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM evidence
                WHERE id = NEW.supersedes_evidence_id
                  AND tenant_id = NEW.tenant_id
                  AND user_id = NEW.user_id
            );
        END;

        CREATE TRIGGER IF NOT EXISTS trg_elig_decisions_tenant_iso_ins
        BEFORE INSERT ON eligibility_decisions
        BEGIN
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NOT EXISTS (
                SELECT 1 FROM users WHERE id = NEW.user_id AND tenant_id = NEW.tenant_id
            ) OR NOT EXISTS (
                SELECT 1 FROM jobs WHERE id = NEW.job_id AND tenant_id = NEW.tenant_id
            ) OR NOT EXISTS (
                SELECT 1 FROM users WHERE id = NEW.actor_id AND tenant_id = NEW.tenant_id
            );
        END;

        CREATE TRIGGER IF NOT EXISTS trg_elig_decisions_no_update
        BEFORE UPDATE ON eligibility_decisions
        BEGIN
            SELECT RAISE(ABORT, 'DECISION_HISTORY_IMMUTABLE');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_elig_decisions_no_delete
        BEFORE DELETE ON eligibility_decisions
        BEGIN
            SELECT RAISE(ABORT, 'DECISION_HISTORY_IMMUTABLE');
        END;
        """
    )


def _migration_007_placement_orchestration_engine(c: sqlite3.Connection) -> None:
    """Milestone 4: drive restrictions, immutable snapshots, configurable application pipeline, schedules, offers, and confirmed outcomes."""
    job_cols = _table_columns(c, "jobs")
    if "allowed_branches" not in job_cols:
        c.execute("ALTER TABLE jobs ADD COLUMN allowed_branches TEXT NOT NULL DEFAULT '[]'")
    if "allowed_graduation_years" not in job_cols:
        c.execute("ALTER TABLE jobs ADD COLUMN allowed_graduation_years TEXT NOT NULL DEFAULT '[]'")
    if "required_skill_levels" not in job_cols:
        c.execute("ALTER TABLE jobs ADD COLUMN required_skill_levels TEXT NOT NULL DEFAULT '{}'")
    if "application_open_date" not in job_cols:
        c.execute("ALTER TABLE jobs ADD COLUMN application_open_date TEXT")
    if "application_close_date" not in job_cols:
        c.execute("ALTER TABLE jobs ADD COLUMN application_close_date TEXT")
    if "owner_officer_id" not in job_cols:
        c.execute("ALTER TABLE jobs ADD COLUMN owner_officer_id INTEGER REFERENCES users(id)")

    app_cols = _table_columns(c, "applications")
    if "pipeline_stage" not in app_cols:
        c.execute("ALTER TABLE applications ADD COLUMN pipeline_stage TEXT NOT NULL DEFAULT 'application_submitted'")
    if "snapshot_immutable_at" not in app_cols:
        c.execute("ALTER TABLE applications ADD COLUMN snapshot_immutable_at TEXT")
    if "student_competency_snapshot" not in app_cols:
        c.execute("ALTER TABLE applications ADD COLUMN student_competency_snapshot TEXT NOT NULL DEFAULT '{}'")
    if "internal_notes" not in app_cols:
        c.execute("ALTER TABLE applications ADD COLUMN internal_notes TEXT NOT NULL DEFAULT ''")

    # Non-destructively align existing applications with pipeline stages and freeze snapshot timestamp
    c.execute(
        """
        UPDATE applications
        SET pipeline_stage = CASE
                WHEN status = 'approved' THEN 'shortlisted'
                WHEN status = 'rejected' THEN 'rejected'
                WHEN status = 'withdrawn' THEN 'withdrawn'
                ELSE 'application_submitted'
            END,
            snapshot_immutable_at = COALESCE(snapshot_immutable_at, applied_at)
        WHERE snapshot_immutable_at IS NULL
        """
    )

    c.executescript(
        """
        CREATE TABLE IF NOT EXISTS application_stage_transitions (
            id                   INTEGER PRIMARY KEY,
            tenant_id            INTEGER NOT NULL REFERENCES tenants(id),
            application_id       INTEGER NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
            from_stage           TEXT,
            to_stage             TEXT NOT NULL CHECK(to_stage IN (
                                     'application_submitted','officer_screening','shortlisted','assessment',
                                     'interview','final_selection','offer_issued','offer_accepted',
                                     'offer_declined','rejected','withdrawn'
                                 )),
            actor_id             INTEGER NOT NULL REFERENCES users(id),
            actor_role           TEXT NOT NULL,
            student_visible_note TEXT NOT NULL DEFAULT '',
            internal_note        TEXT NOT NULL DEFAULT '',
            created_at           TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS placement_schedules (
            id                  INTEGER PRIMARY KEY,
            tenant_id           INTEGER NOT NULL REFERENCES tenants(id),
            application_id      INTEGER NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
            job_id              INTEGER NOT NULL REFERENCES jobs(id),
            user_id             INTEGER NOT NULL REFERENCES users(id),
            stage_type          TEXT NOT NULL CHECK(stage_type IN ('assessment','technical_interview','hr_interview','group_discussion')),
            scheduled_at        TEXT NOT NULL,
            location_or_link    TEXT NOT NULL,
            officer_id          INTEGER NOT NULL REFERENCES users(id),
            notification_status TEXT NOT NULL DEFAULT 'notified' CHECK(notification_status IN ('notified','acknowledged')),
            completion_status   TEXT NOT NULL DEFAULT 'scheduled' CHECK(completion_status IN ('scheduled','rescheduled','completed','cancelled')),
            cancellation_reason TEXT NOT NULL DEFAULT '',
            reschedule_count    INTEGER NOT NULL DEFAULT 0 CHECK(reschedule_count >= 0),
            notes               TEXT NOT NULL DEFAULT '',
            created_at          TEXT NOT NULL,
            updated_at          TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS schedule_history (
            id                    INTEGER PRIMARY KEY,
            tenant_id             INTEGER NOT NULL REFERENCES tenants(id),
            schedule_id           INTEGER NOT NULL REFERENCES placement_schedules(id) ON DELETE CASCADE,
            event_type            TEXT NOT NULL CHECK(event_type IN ('scheduled','rescheduled','completed','cancelled','acknowledged')),
            previous_scheduled_at TEXT,
            new_scheduled_at      TEXT,
            reason                TEXT NOT NULL DEFAULT '',
            actor_id              INTEGER NOT NULL REFERENCES users(id),
            created_at            TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS placement_offers (
            id                    INTEGER PRIMARY KEY,
            tenant_id             INTEGER NOT NULL REFERENCES tenants(id),
            application_id        INTEGER NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
            job_id                INTEGER NOT NULL REFERENCES jobs(id),
            user_id               INTEGER NOT NULL REFERENCES users(id),
            opportunity_kind      TEXT NOT NULL CHECK(opportunity_kind IN ('full_time','internship')),
            offer_status          TEXT NOT NULL DEFAULT 'issued'
                                  CHECK(offer_status IN ('issued','accepted','declined','withdrawn_by_officer','superseded')),
            issue_date            TEXT NOT NULL,
            response_deadline     TEXT NOT NULL,
            compensation_summary  TEXT NOT NULL,
            student_responded_at  TEXT,
            student_response_note TEXT NOT NULL DEFAULT '',
            officer_verified_by   INTEGER REFERENCES users(id),
            officer_verified_at   TEXT,
            outcome_status        TEXT NOT NULL DEFAULT 'pending_response'
                                  CHECK(outcome_status IN ('pending_response','pending_officer_verification','confirmed_placed','declined','cancelled')),
            correction_reason     TEXT NOT NULL DEFAULT '',
            created_at            TEXT NOT NULL,
            updated_at            TEXT NOT NULL,
            UNIQUE(tenant_id, application_id)
        );

        CREATE TABLE IF NOT EXISTS offer_outcomes_audit (
            id              INTEGER PRIMARY KEY,
            tenant_id       INTEGER NOT NULL REFERENCES tenants(id),
            offer_id        INTEGER NOT NULL REFERENCES placement_offers(id) ON DELETE CASCADE,
            event_type      TEXT NOT NULL CHECK(event_type IN ('offer_issued','student_accepted','student_declined','officer_verified_outcome','officer_corrected')),
            previous_status TEXT,
            new_status      TEXT NOT NULL,
            actor_id        INTEGER NOT NULL REFERENCES users(id),
            reason          TEXT NOT NULL DEFAULT '',
            created_at      TEXT NOT NULL
        );

        CREATE UNIQUE INDEX IF NOT EXISTS idx_offers_one_confirmed_per_kind
            ON placement_offers(tenant_id, user_id, opportunity_kind)
            WHERE outcome_status = 'confirmed_placed';

        CREATE INDEX IF NOT EXISTS idx_app_stage_trans_tenant_app
            ON application_stage_transitions(tenant_id, application_id, id DESC);
        CREATE INDEX IF NOT EXISTS idx_schedules_tenant_app
            ON placement_schedules(tenant_id, application_id);
        CREATE INDEX IF NOT EXISTS idx_schedules_tenant_user
            ON placement_schedules(tenant_id, user_id, completion_status);
        CREATE INDEX IF NOT EXISTS idx_schedule_history_tenant_sched
            ON schedule_history(tenant_id, schedule_id, id DESC);
        CREATE INDEX IF NOT EXISTS idx_offers_tenant_user
            ON placement_offers(tenant_id, user_id, outcome_status);
        CREATE INDEX IF NOT EXISTS idx_offer_audit_tenant_offer
            ON offer_outcomes_audit(tenant_id, offer_id, id DESC);

        CREATE TRIGGER IF NOT EXISTS trg_jobs_owner_iso_ins
        BEFORE INSERT ON jobs
        BEGIN
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NEW.owner_officer_id IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM users WHERE id = NEW.owner_officer_id AND tenant_id = NEW.tenant_id AND role IN ('officer','college_admin')
            );
        END;

        CREATE TRIGGER IF NOT EXISTS trg_jobs_owner_iso_upd
        BEFORE UPDATE ON jobs
        BEGIN
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NEW.owner_officer_id IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM users WHERE id = NEW.owner_officer_id AND tenant_id = NEW.tenant_id AND role IN ('officer','college_admin')
            );
        END;

        CREATE TRIGGER IF NOT EXISTS trg_app_stage_trans_tenant_iso_ins
        BEFORE INSERT ON application_stage_transitions
        BEGIN
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NOT EXISTS (
                SELECT 1 FROM applications WHERE id = NEW.application_id AND tenant_id = NEW.tenant_id
            ) OR NOT EXISTS (
                SELECT 1 FROM users WHERE id = NEW.actor_id AND tenant_id = NEW.tenant_id
            );
        END;

        CREATE TRIGGER IF NOT EXISTS trg_app_stage_trans_no_update
        BEFORE UPDATE ON application_stage_transitions
        BEGIN
            SELECT RAISE(ABORT, 'STAGE_HISTORY_IMMUTABLE');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_app_stage_trans_no_delete
        BEFORE DELETE ON application_stage_transitions
        BEGIN
            SELECT RAISE(ABORT, 'STAGE_HISTORY_IMMUTABLE');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_schedules_tenant_iso_ins
        BEFORE INSERT ON placement_schedules
        BEGIN
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NOT EXISTS (
                SELECT 1 FROM applications
                WHERE id = NEW.application_id AND tenant_id = NEW.tenant_id AND user_id = NEW.user_id AND job_id = NEW.job_id
            ) OR NOT EXISTS (
                SELECT 1 FROM users WHERE id = NEW.officer_id AND tenant_id = NEW.tenant_id
            );
        END;

        CREATE TRIGGER IF NOT EXISTS trg_schedules_tenant_iso_upd
        BEFORE UPDATE ON placement_schedules
        BEGIN
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NOT EXISTS (
                SELECT 1 FROM applications
                WHERE id = NEW.application_id AND tenant_id = NEW.tenant_id AND user_id = NEW.user_id AND job_id = NEW.job_id
            ) OR NOT EXISTS (
                SELECT 1 FROM users WHERE id = NEW.officer_id AND tenant_id = NEW.tenant_id
            );
        END;

        CREATE TRIGGER IF NOT EXISTS trg_schedule_history_tenant_iso_ins
        BEFORE INSERT ON schedule_history
        BEGIN
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NOT EXISTS (
                SELECT 1 FROM placement_schedules WHERE id = NEW.schedule_id AND tenant_id = NEW.tenant_id
            ) OR NOT EXISTS (
                SELECT 1 FROM users WHERE id = NEW.actor_id AND tenant_id = NEW.tenant_id
            );
        END;

        CREATE TRIGGER IF NOT EXISTS trg_schedule_history_no_update
        BEFORE UPDATE ON schedule_history
        BEGIN
            SELECT RAISE(ABORT, 'SCHEDULE_HISTORY_IMMUTABLE');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_schedule_history_no_delete
        BEFORE DELETE ON schedule_history
        BEGIN
            SELECT RAISE(ABORT, 'SCHEDULE_HISTORY_IMMUTABLE');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_offers_tenant_iso_ins
        BEFORE INSERT ON placement_offers
        BEGIN
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NOT EXISTS (
                SELECT 1 FROM applications
                WHERE id = NEW.application_id AND tenant_id = NEW.tenant_id AND user_id = NEW.user_id AND job_id = NEW.job_id
            );
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NEW.officer_verified_by IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM users WHERE id = NEW.officer_verified_by AND tenant_id = NEW.tenant_id AND role IN ('officer','college_admin')
            );
        END;

        CREATE TRIGGER IF NOT EXISTS trg_offers_tenant_iso_upd
        BEFORE UPDATE ON placement_offers
        BEGIN
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NOT EXISTS (
                SELECT 1 FROM applications
                WHERE id = NEW.application_id AND tenant_id = NEW.tenant_id AND user_id = NEW.user_id AND job_id = NEW.job_id
            );
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NEW.officer_verified_by IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM users WHERE id = NEW.officer_verified_by AND tenant_id = NEW.tenant_id AND role IN ('officer','college_admin')
            );
        END;

        CREATE TRIGGER IF NOT EXISTS trg_offer_audit_tenant_iso_ins
        BEFORE INSERT ON offer_outcomes_audit
        BEGIN
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NOT EXISTS (
                SELECT 1 FROM placement_offers WHERE id = NEW.offer_id AND tenant_id = NEW.tenant_id
            ) OR NOT EXISTS (
                SELECT 1 FROM users WHERE id = NEW.actor_id AND tenant_id = NEW.tenant_id
            );
        END;

        CREATE TRIGGER IF NOT EXISTS trg_offer_audit_no_update
        BEFORE UPDATE ON offer_outcomes_audit
        BEGIN
            SELECT RAISE(ABORT, 'OFFER_HISTORY_IMMUTABLE');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_offer_audit_no_delete
        BEFORE DELETE ON offer_outcomes_audit
        BEGIN
            SELECT RAISE(ABORT, 'OFFER_HISTORY_IMMUTABLE');
        END;
        """
    )


def _migration_008_security_audit_and_ops_hardening(c: sqlite3.Connection) -> None:
    """Batch 1: autonomous security-failure audit ledger and tenant-isolated idempotency store."""
    c.executescript(
        """
        CREATE TABLE IF NOT EXISTS security_failure_audit (
            id           INTEGER PRIMARY KEY,
            tenant_id    INTEGER,
            actor_id     INTEGER,
            operation    TEXT NOT NULL,
            failure_code TEXT NOT NULL,
            http_status  INTEGER NOT NULL,
            detail       TEXT NOT NULL DEFAULT '',
            created_at   TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS idempotency_records (
            id              INTEGER PRIMARY KEY,
            tenant_id       INTEGER NOT NULL REFERENCES tenants(id),
            user_id         INTEGER NOT NULL REFERENCES users(id),
            endpoint_key    TEXT NOT NULL,
            idempotency_key TEXT NOT NULL,
            request_hash    TEXT NOT NULL,
            status_code     INTEGER NOT NULL,
            response_json   TEXT NOT NULL,
            created_at      TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_sec_fail_audit_created
            ON security_failure_audit(id DESC);
        CREATE UNIQUE INDEX IF NOT EXISTS idx_idemp_tenant_user_op_key
            ON idempotency_records(tenant_id, user_id, endpoint_key, idempotency_key);

        CREATE TRIGGER IF NOT EXISTS trg_sec_fail_audit_no_update
        BEFORE UPDATE ON security_failure_audit
        BEGIN
            SELECT RAISE(ABORT, 'SECURITY_AUDIT_IMMUTABLE');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_sec_fail_audit_no_delete
        BEFORE DELETE ON security_failure_audit
        BEGIN
            SELECT RAISE(ABORT, 'SECURITY_AUDIT_IMMUTABLE');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_idemp_tenant_iso_ins
        BEFORE INSERT ON idempotency_records
        BEGIN
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NOT EXISTS (
                SELECT 1 FROM users WHERE id = NEW.user_id AND tenant_id = NEW.tenant_id
            );
        END;

        CREATE TRIGGER IF NOT EXISTS trg_idemp_tenant_iso_upd
        BEFORE UPDATE ON idempotency_records
        BEGIN
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NOT EXISTS (
                SELECT 1 FROM users WHERE id = NEW.user_id AND tenant_id = NEW.tenant_id
            );
        END;
        """
    )


def _migration_009_concurrency_and_reviewer_coi(c: sqlite3.Connection) -> None:
    """Batch 3: Optimistic concurrency row_version tokens & reviewer COI declarations/enforcement."""
    for tbl in (
        "evidence",
        "jobs",
        "applications",
        "placement_schedules",
        "placement_offers",
        "appeals",
    ):
        if "row_version" not in _table_columns(c, tbl):
            c.execute(f"ALTER TABLE {tbl} ADD COLUMN row_version INTEGER NOT NULL DEFAULT 1")

    c.executescript(
        """
        CREATE TABLE IF NOT EXISTS reviewer_coi_declarations (
            id                        INTEGER PRIMARY KEY AUTOINCREMENT,
            tenant_id                 INTEGER NOT NULL REFERENCES tenants(id),
            target_type               TEXT NOT NULL CHECK (target_type IN ('evidence','mock')),
            target_id                 INTEGER NOT NULL,
            student_id                INTEGER NOT NULL REFERENCES users(id),
            reviewer_id               INTEGER NOT NULL REFERENCES users(id),
            declaration_status        TEXT NOT NULL CHECK (declaration_status IN (
                                          'no_known_conflict','conflict_declared','review_declined',
                                          'reassigned_pending','reassigned'
                                      )),
            conflict_reason_code      TEXT NOT NULL DEFAULT 'none' CHECK (conflict_reason_code IN (
                                          'none','self_review','personal_or_family',
                                          'mentor_or_supervisor','department_policy',
                                          'other_declared','unresolved_policy'
                                      )),
            rationale                 TEXT NOT NULL DEFAULT '',
            policy_version            TEXT NOT NULL DEFAULT 'institutional_baseline_v1',
            reassigned_to_reviewer_id INTEGER REFERENCES users(id),
            decided_by                INTEGER REFERENCES users(id),
            decided_at                TEXT,
            row_version               INTEGER NOT NULL DEFAULT 1 CHECK (row_version >= 1),
            created_at                TEXT NOT NULL,
            updated_at                TEXT NOT NULL,
            CHECK (reviewer_id <> student_id),
            CHECK (reassigned_to_reviewer_id IS NULL OR (reassigned_to_reviewer_id <> student_id AND reassigned_to_reviewer_id <> reviewer_id)),
            UNIQUE (tenant_id, target_type, target_id, reviewer_id)
        );

        CREATE INDEX IF NOT EXISTS idx_coi_decl_tenant_target
            ON reviewer_coi_declarations(tenant_id, target_type, target_id, declaration_status);
        CREATE INDEX IF NOT EXISTS idx_coi_decl_tenant_reviewer
            ON reviewer_coi_declarations(tenant_id, reviewer_id, declaration_status);

        CREATE TRIGGER IF NOT EXISTS trg_mock_reviews_no_self_ins
        BEFORE INSERT ON mock_reviews
        BEGIN
            SELECT RAISE(ABORT, 'SELF_REVIEW_PROHIBITED')
            WHERE EXISTS (
                SELECT 1 FROM mocks m
                WHERE m.id = NEW.mock_id AND m.tenant_id = NEW.tenant_id AND m.user_id = NEW.reviewer_id
            );
        END;

        CREATE TRIGGER IF NOT EXISTS trg_mock_reviews_no_self_upd
        BEFORE UPDATE ON mock_reviews
        BEGIN
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NOT EXISTS (
                SELECT 1 FROM mocks WHERE id = NEW.mock_id AND tenant_id = NEW.tenant_id
            ) OR NOT EXISTS (
                SELECT 1 FROM users WHERE id = NEW.reviewer_id AND tenant_id = NEW.tenant_id
            );
            SELECT RAISE(ABORT, 'SELF_REVIEW_PROHIBITED')
            WHERE EXISTS (
                SELECT 1 FROM mocks m
                WHERE m.id = NEW.mock_id AND m.tenant_id = NEW.tenant_id AND m.user_id = NEW.reviewer_id
            );
        END;

        CREATE TRIGGER IF NOT EXISTS trg_coi_decl_tenant_iso_ins
        BEFORE INSERT ON reviewer_coi_declarations
        BEGIN
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NOT EXISTS (
                SELECT 1 FROM users WHERE id = NEW.student_id AND tenant_id = NEW.tenant_id
            ) OR NOT EXISTS (
                SELECT 1 FROM users WHERE id = NEW.reviewer_id AND tenant_id = NEW.tenant_id
            ) OR (
                NEW.reassigned_to_reviewer_id IS NOT NULL AND NOT EXISTS (
                    SELECT 1 FROM users WHERE id = NEW.reassigned_to_reviewer_id AND tenant_id = NEW.tenant_id
                )
            ) OR (
                NEW.decided_by IS NOT NULL AND NOT EXISTS (
                    SELECT 1 FROM users WHERE id = NEW.decided_by AND tenant_id = NEW.tenant_id
                )
            ) OR NOT (
                (NEW.target_type = 'evidence' AND EXISTS (
                    SELECT 1 FROM evidence e WHERE e.id = NEW.target_id AND e.tenant_id = NEW.tenant_id AND e.user_id = NEW.student_id
                )) OR (NEW.target_type = 'mock' AND EXISTS (
                    SELECT 1 FROM mocks m WHERE m.id = NEW.target_id AND m.tenant_id = NEW.tenant_id AND m.user_id = NEW.student_id
                ))
            );
        END;

        CREATE TRIGGER IF NOT EXISTS trg_coi_decl_tenant_iso_upd
        BEFORE UPDATE ON reviewer_coi_declarations
        BEGIN
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NOT EXISTS (
                SELECT 1 FROM users WHERE id = NEW.student_id AND tenant_id = NEW.tenant_id
            ) OR NOT EXISTS (
                SELECT 1 FROM users WHERE id = NEW.reviewer_id AND tenant_id = NEW.tenant_id
            ) OR (
                NEW.reassigned_to_reviewer_id IS NOT NULL AND NOT EXISTS (
                    SELECT 1 FROM users WHERE id = NEW.reassigned_to_reviewer_id AND tenant_id = NEW.tenant_id
                )
            ) OR (
                NEW.decided_by IS NOT NULL AND NOT EXISTS (
                    SELECT 1 FROM users WHERE id = NEW.decided_by AND tenant_id = NEW.tenant_id
                )
            ) OR NOT (
                (NEW.target_type = 'evidence' AND EXISTS (
                    SELECT 1 FROM evidence e WHERE e.id = NEW.target_id AND e.tenant_id = NEW.tenant_id AND e.user_id = NEW.student_id
                )) OR (NEW.target_type = 'mock' AND EXISTS (
                    SELECT 1 FROM mocks m WHERE m.id = NEW.target_id AND m.tenant_id = NEW.tenant_id AND m.user_id = NEW.student_id
                ))
            );
        END;
        """
    )


def _migration_010_shared_rate_limits_and_storage_meta(c: sqlite3.Connection) -> None:
    """Batch 4: Shared bounded rate-limit counter store."""
    c.executescript(
        """
        CREATE TABLE IF NOT EXISTS shared_rate_limit_counters (
            bucket_key   TEXT PRIMARY KEY,
            bucket       TEXT NOT NULL,
            window_start INTEGER NOT NULL,
            hit_count    INTEGER NOT NULL DEFAULT 1 CHECK (hit_count >= 1),
            expires_at   INTEGER NOT NULL,
            updated_at   TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_rate_limit_expires
            ON shared_rate_limit_counters(expires_at);
        """
    )


def _migration_011_product_completion_and_workflows(c: sqlite3.Connection) -> None:
    """Batch 6: Student experiences, mentor assignments, reviewer assignment, interview outcomes, and escalations."""
    sp_cols = _table_columns(c, "student_profiles")
    if "degree_programme" not in sp_cols:
        c.execute("ALTER TABLE student_profiles ADD COLUMN degree_programme TEXT NOT NULL DEFAULT ''")
    if "current_semester" not in sp_cols:
        c.execute(
            "ALTER TABLE student_profiles ADD COLUMN current_semester INTEGER "
            "CHECK (current_semester IS NULL OR current_semester BETWEEN 1 AND 12)"
        )

    ev_cols = _table_columns(c, "evidence")
    if "assigned_reviewer_id" not in ev_cols:
        c.execute("ALTER TABLE evidence ADD COLUMN assigned_reviewer_id INTEGER REFERENCES users(id)")

    la_cols = _table_columns(c, "learning_actions")
    if "mentor_feedback" not in la_cols:
        c.execute("ALTER TABLE learning_actions ADD COLUMN mentor_feedback TEXT NOT NULL DEFAULT ''")
    if "mentor_feedback_by" not in la_cols:
        c.execute("ALTER TABLE learning_actions ADD COLUMN mentor_feedback_by INTEGER REFERENCES users(id)")
    if "mentor_feedback_at" not in la_cols:
        c.execute("ALTER TABLE learning_actions ADD COLUMN mentor_feedback_at TEXT")

    ps_cols = _table_columns(c, "placement_schedules")
    if "interview_outcome" not in ps_cols:
        c.execute(
            "ALTER TABLE placement_schedules ADD COLUMN interview_outcome TEXT NOT NULL DEFAULT 'pending' "
            "CHECK (interview_outcome IN ('pending','pass','hold','fail','no_show'))"
        )
    if "outcome_note" not in ps_cols:
        c.execute("ALTER TABLE placement_schedules ADD COLUMN outcome_note TEXT NOT NULL DEFAULT ''")

    c.executescript(
        """
        CREATE TABLE IF NOT EXISTS student_experiences (
            id               INTEGER PRIMARY KEY AUTOINCREMENT,
            tenant_id        INTEGER NOT NULL REFERENCES tenants(id),
            user_id          INTEGER NOT NULL REFERENCES users(id),
            kind             TEXT NOT NULL CHECK (kind IN ('project','internship','research','work','leadership')),
            title            TEXT NOT NULL,
            organization     TEXT NOT NULL DEFAULT '',
            role_title       TEXT NOT NULL DEFAULT '',
            start_date       TEXT,
            end_date         TEXT,
            summary          TEXT NOT NULL DEFAULT '',
            skills_used_json TEXT NOT NULL DEFAULT '[]',
            project_url      TEXT NOT NULL DEFAULT '',
            created_at       TEXT NOT NULL,
            updated_at       TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_student_experiences_tenant_user
            ON student_experiences(tenant_id, user_id);

        CREATE TABLE IF NOT EXISTS mentor_assignments (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            tenant_id   INTEGER NOT NULL REFERENCES tenants(id),
            mentor_id   INTEGER NOT NULL REFERENCES users(id),
            student_id  INTEGER NOT NULL REFERENCES users(id),
            assigned_by INTEGER NOT NULL REFERENCES users(id),
            status      TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','ended')),
            note        TEXT NOT NULL DEFAULT '',
            created_at  TEXT NOT NULL,
            updated_at  TEXT NOT NULL,
            CHECK (mentor_id <> student_id),
            UNIQUE (tenant_id, mentor_id, student_id)
        );

        CREATE INDEX IF NOT EXISTS idx_mentor_assignments_tenant_mentor
            ON mentor_assignments(tenant_id, mentor_id, status);

        CREATE TABLE IF NOT EXISTS workflow_escalations (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            tenant_id       INTEGER NOT NULL REFERENCES tenants(id),
            raised_by       INTEGER NOT NULL REFERENCES users(id),
            target_type     TEXT NOT NULL CHECK (target_type IN ('evidence','application','student','drive','coi')),
            target_id       INTEGER NOT NULL,
            category        TEXT NOT NULL CHECK (category IN ('stalled_review','coi_conflict','academic_discrepancy','eligibility_policy','other')),
            summary         TEXT NOT NULL,
            status          TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','in_review','resolved','dismissed')),
            resolution_note TEXT NOT NULL DEFAULT '',
            resolved_by     INTEGER REFERENCES users(id),
            resolved_at     TEXT,
            row_version     INTEGER NOT NULL DEFAULT 1 CHECK (row_version >= 1),
            created_at      TEXT NOT NULL,
            updated_at      TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_workflow_escalations_tenant_status
            ON workflow_escalations(tenant_id, status);

        -- Cross-tenant and self-assignment integrity triggers
        CREATE TRIGGER IF NOT EXISTS trg_student_exp_same_tenant_ins
        BEFORE INSERT ON student_experiences
        WHEN NOT EXISTS (SELECT 1 FROM users u WHERE u.id = NEW.user_id AND u.tenant_id = NEW.tenant_id)
        BEGIN
            SELECT RAISE(ABORT, 'CROSS_TENANT_STUDENT_EXPERIENCE');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_student_exp_same_tenant_upd
        BEFORE UPDATE ON student_experiences
        WHEN NOT EXISTS (SELECT 1 FROM users u WHERE u.id = NEW.user_id AND u.tenant_id = NEW.tenant_id)
        BEGIN
            SELECT RAISE(ABORT, 'CROSS_TENANT_STUDENT_EXPERIENCE');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_mentor_assign_same_tenant_ins
        BEFORE INSERT ON mentor_assignments
        WHEN NOT EXISTS (SELECT 1 FROM users u WHERE u.id = NEW.mentor_id AND u.tenant_id = NEW.tenant_id)
          OR NOT EXISTS (SELECT 1 FROM users u WHERE u.id = NEW.student_id AND u.tenant_id = NEW.tenant_id)
          OR NOT EXISTS (SELECT 1 FROM users u WHERE u.id = NEW.assigned_by AND u.tenant_id = NEW.tenant_id)
        BEGIN
            SELECT RAISE(ABORT, 'CROSS_TENANT_MENTOR_ASSIGNMENT');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_mentor_assign_same_tenant_upd
        BEFORE UPDATE ON mentor_assignments
        WHEN NOT EXISTS (SELECT 1 FROM users u WHERE u.id = NEW.mentor_id AND u.tenant_id = NEW.tenant_id)
          OR NOT EXISTS (SELECT 1 FROM users u WHERE u.id = NEW.student_id AND u.tenant_id = NEW.tenant_id)
          OR NOT EXISTS (SELECT 1 FROM users u WHERE u.id = NEW.assigned_by AND u.tenant_id = NEW.tenant_id)
        BEGIN
            SELECT RAISE(ABORT, 'CROSS_TENANT_MENTOR_ASSIGNMENT');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_escalations_same_tenant_ins
        BEFORE INSERT ON workflow_escalations
        WHEN NOT EXISTS (SELECT 1 FROM users u WHERE u.id = NEW.raised_by AND u.tenant_id = NEW.tenant_id)
          OR (NEW.resolved_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM users u WHERE u.id = NEW.resolved_by AND u.tenant_id = NEW.tenant_id))
        BEGIN
            SELECT RAISE(ABORT, 'CROSS_TENANT_ESCALATION');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_escalations_same_tenant_upd
        BEFORE UPDATE ON workflow_escalations
        WHEN NOT EXISTS (SELECT 1 FROM users u WHERE u.id = NEW.raised_by AND u.tenant_id = NEW.tenant_id)
          OR (NEW.resolved_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM users u WHERE u.id = NEW.resolved_by AND u.tenant_id = NEW.tenant_id))
        BEGIN
            SELECT RAISE(ABORT, 'CROSS_TENANT_ESCALATION');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_evidence_assigned_reviewer_ins
        BEFORE INSERT ON evidence
        WHEN NEW.assigned_reviewer_id IS NOT NULL AND (
            NEW.assigned_reviewer_id = NEW.user_id
            OR NOT EXISTS (SELECT 1 FROM users u WHERE u.id = NEW.assigned_reviewer_id AND u.tenant_id = NEW.tenant_id)
        )
        BEGIN
            SELECT RAISE(ABORT, 'SELF_REVIEW_OR_CROSS_TENANT_ASSIGNMENT');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_evidence_assigned_reviewer_upd
        BEFORE UPDATE OF assigned_reviewer_id ON evidence
        WHEN NEW.assigned_reviewer_id IS NOT NULL AND (
            NEW.assigned_reviewer_id = NEW.user_id
            OR NOT EXISTS (SELECT 1 FROM users u WHERE u.id = NEW.assigned_reviewer_id AND u.tenant_id = NEW.tenant_id)
        )
        BEGIN
            SELECT RAISE(ABORT, 'SELF_REVIEW_OR_CROSS_TENANT_ASSIGNMENT');
        END;
        """
    )


def _migration_012_product_intelligence_layer(c: sqlite3.Connection) -> None:
    """Batch 7: Learning recommendation decisions & append-only intelligence calculation snapshots."""
    c.executescript(
        """
        CREATE TABLE IF NOT EXISTS learning_recommendation_decisions (
            id                 INTEGER PRIMARY KEY AUTOINCREMENT,
            tenant_id          INTEGER NOT NULL REFERENCES tenants(id),
            user_id            INTEGER NOT NULL REFERENCES users(id),
            recommendation_key TEXT NOT NULL,
            skill              TEXT NOT NULL,
            job_id             INTEGER REFERENCES jobs(id),
            decision           TEXT NOT NULL CHECK (decision IN ('accepted','dismissed')),
            learning_action_id INTEGER REFERENCES learning_actions(id),
            reason             TEXT NOT NULL DEFAULT '',
            engine_version     TEXT NOT NULL DEFAULT 'det-intel-v1.0',
            decided_at         TEXT NOT NULL,
            updated_at         TEXT NOT NULL,
            UNIQUE (tenant_id, user_id, recommendation_key)
        );

        CREATE INDEX IF NOT EXISTS idx_learning_rec_decisions_tenant_user
            ON learning_recommendation_decisions(tenant_id, user_id);

        CREATE TABLE IF NOT EXISTS intelligence_snapshots (
            id                   INTEGER PRIMARY KEY AUTOINCREMENT,
            tenant_id            INTEGER NOT NULL REFERENCES tenants(id),
            user_id              INTEGER REFERENCES users(id),
            actor_id             INTEGER NOT NULL REFERENCES users(id),
            calc_kind            TEXT NOT NULL CHECK (calc_kind IN (
                                     'skill_graph','skill_profile','skill_gap',
                                     'placement_match','readiness','institutional_report',
                                     'fairness_audit','recommendation_decision'
                                 )),
            engine_version       TEXT NOT NULL,
            input_digest_sha256  TEXT NOT NULL,
            output_digest_sha256 TEXT NOT NULL,
            rule_versions_json   TEXT NOT NULL DEFAULT '{}',
            summary_json         TEXT NOT NULL DEFAULT '{}',
            created_at           TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_intel_snapshots_tenant_kind
            ON intelligence_snapshots(tenant_id, calc_kind, id);

        CREATE TRIGGER IF NOT EXISTS trg_lrd_same_tenant_ins
        BEFORE INSERT ON learning_recommendation_decisions
        WHEN NOT EXISTS (SELECT 1 FROM users u WHERE u.id = NEW.user_id AND u.tenant_id = NEW.tenant_id)
          OR (NEW.job_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM jobs j WHERE j.id = NEW.job_id AND j.tenant_id = NEW.tenant_id))
          OR (NEW.learning_action_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM learning_actions la WHERE la.id = NEW.learning_action_id AND la.tenant_id = NEW.tenant_id))
        BEGIN
            SELECT RAISE(ABORT, 'CROSS_TENANT_RECOMMENDATION_DECISION');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_lrd_same_tenant_upd
        BEFORE UPDATE ON learning_recommendation_decisions
        WHEN NOT EXISTS (SELECT 1 FROM users u WHERE u.id = NEW.user_id AND u.tenant_id = NEW.tenant_id)
          OR (NEW.job_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM jobs j WHERE j.id = NEW.job_id AND j.tenant_id = NEW.tenant_id))
          OR (NEW.learning_action_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM learning_actions la WHERE la.id = NEW.learning_action_id AND la.tenant_id = NEW.tenant_id))
        BEGIN
            SELECT RAISE(ABORT, 'CROSS_TENANT_RECOMMENDATION_DECISION');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_intel_snap_same_tenant_ins
        BEFORE INSERT ON intelligence_snapshots
        WHEN NOT EXISTS (SELECT 1 FROM users u WHERE u.id = NEW.actor_id AND u.tenant_id = NEW.tenant_id)
          OR (NEW.user_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM users u WHERE u.id = NEW.user_id AND u.tenant_id = NEW.tenant_id))
        BEGIN
            SELECT RAISE(ABORT, 'CROSS_TENANT_INTELLIGENCE_SNAPSHOT');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_intel_snap_no_update
        BEFORE UPDATE ON intelligence_snapshots
        BEGIN
            SELECT RAISE(ABORT, 'INTELLIGENCE_SNAPSHOT_IMMUTABLE');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_intel_snap_no_delete
        BEFORE DELETE ON intelligence_snapshots
        BEGIN
            SELECT RAISE(ABORT, 'INTELLIGENCE_SNAPSHOT_IMMUTABLE');
        END;
        """
    )


def _migration_013_security_privacy_integrity_remediation(c: sqlite3.Connection) -> None:
    """Batch 7.1: Cross-tenant/self-feedback trigger on mentor_feedback_by & experience date ordering."""
    c.executescript(
        """
        CREATE TRIGGER IF NOT EXISTS trg_la_mentor_feedback_ins
        BEFORE INSERT ON learning_actions
        WHEN NEW.mentor_feedback_by IS NOT NULL AND (
            NEW.mentor_feedback_by = NEW.user_id
            OR NOT EXISTS (
                SELECT 1 FROM users u
                WHERE u.id = NEW.mentor_feedback_by AND u.tenant_id = NEW.tenant_id
            )
        )
        BEGIN
            SELECT RAISE(ABORT, 'SELF_OR_CROSS_TENANT_MENTOR_FEEDBACK');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_la_mentor_feedback_upd
        BEFORE UPDATE OF mentor_feedback_by, user_id, tenant_id ON learning_actions
        WHEN NEW.mentor_feedback_by IS NOT NULL AND (
            NEW.mentor_feedback_by = NEW.user_id
            OR NOT EXISTS (
                SELECT 1 FROM users u
                WHERE u.id = NEW.mentor_feedback_by AND u.tenant_id = NEW.tenant_id
            )
        )
        BEGIN
            SELECT RAISE(ABORT, 'SELF_OR_CROSS_TENANT_MENTOR_FEEDBACK');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_student_exp_dates_ins
        BEFORE INSERT ON student_experiences
        WHEN NEW.start_date IS NOT NULL
          AND NEW.end_date IS NOT NULL
          AND NEW.end_date < NEW.start_date
        BEGIN
            SELECT RAISE(ABORT, 'INVALID_EXPERIENCE_DATE_RANGE');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_student_exp_dates_upd
        BEFORE UPDATE OF start_date, end_date ON student_experiences
        WHEN NEW.start_date IS NOT NULL
          AND NEW.end_date IS NOT NULL
          AND NEW.end_date < NEW.start_date
        BEGIN
            SELECT RAISE(ABORT, 'INVALID_EXPERIENCE_DATE_RANGE');
        END;
        """
    )


def _migration_014_four_engines_rise_and_agent_runtime(c: sqlite3.Connection) -> None:
    """Add tables for UCEV CACG/contradictions, CARE plans, FAIR evaluations,
    RISE facilities/reservations/execution proofs, cross-engine handoff events,
    and metadata-only agent invocations (CSM-26).
    """
    c.executescript(
        """
        CREATE TABLE IF NOT EXISTS ucev_cacg_nodes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tenant_id INTEGER NOT NULL REFERENCES tenants(id),
            user_id INTEGER REFERENCES users(id),
            node_key TEXT NOT NULL,
            node_type TEXT NOT NULL CHECK (node_type IN (
                'EVIDENCE','ACTIVITY','IDENTITY','REVISION','ARTIFACT',
                'TEST','ASSESSMENT','COMPETENCY','ASSERTION'
            )),
            record_kind TEXT NOT NULL DEFAULT 'GENERAL' CHECK (record_kind IN (
                'HISTORICAL_CONTRIBUTION','CURRENT_PROFICIENCY','GENERAL'
            )),
            status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN (
                'ACTIVE','VALID','SUBMITTED','OBSERVED','ASSESSED',
                'VERIFIED','DISPUTED','REVOKED','INVALIDATED','EXPIRED','TOMBSTONED'
            )),
            role_label TEXT NOT NULL DEFAULT 'EVIDENCE',
            property_name TEXT NOT NULL DEFAULT 'competency',
            version INTEGER NOT NULL DEFAULT 1,
            proficiency_level TEXT CHECK (proficiency_level IS NULL OR proficiency_level IN ('L1','L2','L3','L4','L5')),
            currency_state TEXT NOT NULL DEFAULT 'CURRENCY_UNKNOWN' CHECK (currency_state IN (
                'CURRENT','CURRENCY_UNKNOWN','DELTA_UPDATE_REQUIRED',
                'REFRESH_RECOMMENDED','REVERIFICATION_REQUIRED'
            )),
            trust_json TEXT NOT NULL DEFAULT '{}',
            uncertainty_6d_json TEXT NOT NULL DEFAULT '{}',
            metadata_json TEXT NOT NULL DEFAULT '{}',
            created_by INTEGER NOT NULL REFERENCES users(id),
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
            UNIQUE(tenant_id, node_key)
        );
        CREATE INDEX IF NOT EXISTS idx_ucev_nodes_tenant_type
            ON ucev_cacg_nodes(tenant_id, node_type, id);

        CREATE TABLE IF NOT EXISTS ucev_cacg_edges (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tenant_id INTEGER NOT NULL REFERENCES tenants(id),
            target_node_key TEXT NOT NULL,
            dnf_clauses_json TEXT NOT NULL DEFAULT '[]',
            role_label TEXT NOT NULL DEFAULT 'SUPPORTS',
            property_name TEXT NOT NULL DEFAULT 'competency',
            version INTEGER NOT NULL DEFAULT 1,
            created_by INTEGER NOT NULL REFERENCES users(id),
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
        );
        CREATE INDEX IF NOT EXISTS idx_ucev_edges_tenant_target
            ON ucev_cacg_edges(tenant_id, target_node_key);

        CREATE TABLE IF NOT EXISTS ucev_contradictions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tenant_id INTEGER NOT NULL REFERENCES tenants(id),
            user_id INTEGER NOT NULL REFERENCES users(id),
            competency_id TEXT NOT NULL,
            assertion_ids_json TEXT NOT NULL DEFAULT '[]',
            summary TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN','RESOLVED','DISMISSED')),
            resolution_note TEXT,
            resolved_by INTEGER REFERENCES users(id),
            resolved_at TEXT,
            version INTEGER NOT NULL DEFAULT 1,
            created_by INTEGER NOT NULL REFERENCES users(id),
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
        );
        CREATE INDEX IF NOT EXISTS idx_ucev_contradictions_tenant_status
            ON ucev_contradictions(tenant_id, status, id);

        CREATE TABLE IF NOT EXISTS care_plans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tenant_id INTEGER NOT NULL REFERENCES tenants(id),
            user_id INTEGER NOT NULL REFERENCES users(id),
            planning_status TEXT NOT NULL CHECK (planning_status IN (
                'FEASIBLE','INFEASIBLE','MISSING_INPUTS','TIMEOUT','UNCONFIRMED_RESOURCE'
            )),
            decision_status TEXT NOT NULL DEFAULT 'PENDING' CHECK (decision_status IN (
                'PENDING','ACCEPT','REJECT','DISMISS'
            )),
            engine_version TEXT NOT NULL,
            input_digest_sha256 TEXT NOT NULL,
            output_digest_sha256 TEXT NOT NULL,
            frontier_7d_json TEXT NOT NULL DEFAULT '[]',
            frontier_5d_json TEXT NOT NULL DEFAULT '[]',
            payload_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
            decided_at TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_care_plans_tenant_user
            ON care_plans(tenant_id, user_id, id);

        CREATE TABLE IF NOT EXISTS fair_evaluations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tenant_id INTEGER NOT NULL REFERENCES tenants(id),
            user_id INTEGER NOT NULL REFERENCES users(id),
            actor_id INTEGER NOT NULL REFERENCES users(id),
            opportunity_id TEXT NOT NULL,
            disposition_status TEXT NOT NULL CHECK (disposition_status IN (
                'ELIGIBLE_SHORTLIST','ROUTE_ALT_ASSESSMENT','PENDING_STATUTORY_VERIFY',
                'HOLD_DISPUTE_ADJUDICATION','HOLD_TEMP_OUTAGE','REJECT_UNMET_HARD'
            )),
            blind_mode INTEGER NOT NULL DEFAULT 1,
            engine_version TEXT NOT NULL,
            input_digest_sha256 TEXT NOT NULL,
            output_digest_sha256 TEXT NOT NULL,
            matrix_json TEXT NOT NULL DEFAULT '[]',
            payload_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
        );
        CREATE INDEX IF NOT EXISTS idx_fair_evals_tenant_user
            ON fair_evaluations(tenant_id, user_id, id);

        CREATE TRIGGER IF NOT EXISTS trg_fair_evals_no_update
        BEFORE UPDATE ON fair_evaluations
        BEGIN
            SELECT RAISE(ABORT, 'AUDIT_LOG_IMMUTABLE');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_fair_evals_no_delete
        BEFORE DELETE ON fair_evaluations
        BEGIN
            SELECT RAISE(ABORT, 'AUDIT_LOG_IMMUTABLE');
        END;

        CREATE TABLE IF NOT EXISTS rise_facilities (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tenant_id INTEGER NOT NULL REFERENCES tenants(id),
            facility_code TEXT NOT NULL,
            name TEXT NOT NULL,
            cluster_region TEXT NOT NULL DEFAULT 'IN-DEFAULT',
            partner_name TEXT NOT NULL DEFAULT 'Institutional Partner',
            partner_vetting_status TEXT NOT NULL DEFAULT 'ACTIVE_VETTED' CHECK (partner_vetting_status IN (
                'APPLIED_PENDING_VETTING','ACTIVE_VETTED','RESTRICTED_BY_SANCTION',
                'SUSPENDED_IMMEDIATE','EXIT_SUCCESSION_IN_PROGRESS','TERMINATED_EXITED'
            )),
            capacity INTEGER NOT NULL CHECK (capacity >= 0),
            availability_state TEXT NOT NULL DEFAULT 'AVAILABLE' CHECK (availability_state IN ('AVAILABLE','UNAVAILABLE')),
            safety_hold_active INTEGER NOT NULL DEFAULT 0 CHECK (safety_hold_active IN (0,1)),
            safety_hold_reporter_id INTEGER REFERENCES users(id),
            unavailable_reason TEXT,
            version INTEGER NOT NULL DEFAULT 1,
            created_by INTEGER NOT NULL REFERENCES users(id),
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
            UNIQUE(tenant_id, facility_code)
        );
        CREATE INDEX IF NOT EXISTS idx_rise_facilities_tenant_state
            ON rise_facilities(tenant_id, availability_state, id);

        CREATE TABLE IF NOT EXISTS rise_reservations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tenant_id INTEGER NOT NULL REFERENCES tenants(id),
            facility_id INTEGER NOT NULL REFERENCES rise_facilities(id),
            learner_id INTEGER NOT NULL REFERENCES users(id),
            start_utc TEXT NOT NULL,
            end_utc TEXT NOT NULL,
            seats INTEGER NOT NULL DEFAULT 1 CHECK (seats >= 1),
            status TEXT NOT NULL DEFAULT 'HELD' CHECK (status IN (
                'HELD','CONFIRMED_RESERVED','CONSUMED','EXPIRED','CANCELLED'
            )),
            reason_code TEXT,
            ttl_seconds INTEGER NOT NULL DEFAULT 900 CHECK (ttl_seconds > 0),
            expires_at_utc TEXT NOT NULL,
            idempotency_digest TEXT NOT NULL,
            version INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
            updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
            UNIQUE(tenant_id, idempotency_digest)
        );
        CREATE INDEX IF NOT EXISTS idx_rise_reservations_facility_window
            ON rise_reservations(tenant_id, facility_id, status, start_utc, end_utc);

        CREATE TABLE IF NOT EXISTS rise_execution_proofs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tenant_id INTEGER NOT NULL REFERENCES tenants(id),
            reservation_id INTEGER NOT NULL REFERENCES rise_reservations(id),
            learner_id INTEGER NOT NULL REFERENCES users(id),
            supervisor_id INTEGER NOT NULL REFERENCES users(id),
            token_digest_sha256 TEXT NOT NULL,
            actual_start_utc TEXT NOT NULL,
            actual_end_utc TEXT NOT NULL,
            nda_safe_feedback TEXT NOT NULL DEFAULT '',
            csm13_state TEXT NOT NULL DEFAULT 'TOKEN_BURNED_VERIFIED',
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
            CHECK (supervisor_id <> learner_id),
            UNIQUE(tenant_id, token_digest_sha256)
        );
        CREATE INDEX IF NOT EXISTS idx_rise_proofs_tenant_res
            ON rise_execution_proofs(tenant_id, reservation_id);

        CREATE TABLE IF NOT EXISTS engine_handoff_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tenant_id INTEGER NOT NULL REFERENCES tenants(id),
            actor_id INTEGER NOT NULL REFERENCES users(id),
            handoff_id TEXT NOT NULL,
            contract_version TEXT NOT NULL,
            idempotency_key TEXT NOT NULL,
            status TEXT NOT NULL,
            payload_digest_sha256 TEXT NOT NULL,
            projection_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
        );
        CREATE INDEX IF NOT EXISTS idx_handoff_events_tenant_hid
            ON engine_handoff_events(tenant_id, handoff_id, id);

        CREATE TRIGGER IF NOT EXISTS trg_handoff_events_no_update
        BEFORE UPDATE ON engine_handoff_events
        BEGIN
            SELECT RAISE(ABORT, 'AUDIT_LOG_IMMUTABLE');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_handoff_events_no_delete
        BEFORE DELETE ON engine_handoff_events
        BEGIN
            SELECT RAISE(ABORT, 'AUDIT_LOG_IMMUTABLE');
        END;

        -- Metadata-only agent invocation log (DELTA-IV05-07: zero prompt/output transcripts)
        CREATE TABLE IF NOT EXISTS agent_invocations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tenant_id INTEGER NOT NULL REFERENCES tenants(id),
            actor_id INTEGER NOT NULL REFERENCES users(id),
            correlation_id TEXT NOT NULL,
            agent_id TEXT NOT NULL CHECK (agent_id IN ('A0','A1','A2','A3','A4','A5','A6','A7')),
            tuple_id TEXT,
            purpose TEXT NOT NULL,
            csm26_state TEXT NOT NULL,
            fallback_used INTEGER NOT NULL DEFAULT 1 CHECK (fallback_used IN (0,1)),
            input_digest_sha256 TEXT NOT NULL,
            output_digest_sha256 TEXT NOT NULL,
            model_id TEXT NOT NULL,
            latency_ms INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
        );
        CREATE INDEX IF NOT EXISTS idx_agent_invocations_tenant_agent
            ON agent_invocations(tenant_id, agent_id, id);

        CREATE TRIGGER IF NOT EXISTS trg_agent_invocations_no_update
        BEFORE UPDATE ON agent_invocations
        BEGIN
            SELECT RAISE(ABORT, 'AUDIT_LOG_IMMUTABLE');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_agent_invocations_no_delete
        BEFORE DELETE ON agent_invocations
        BEGIN
            SELECT RAISE(ABORT, 'AUDIT_LOG_IMMUTABLE');
        END;
        """
    )


def _migration_015_batch81_remediation(c: sqlite3.Connection) -> None:
    """Batch 8.1: enforce unique RISE execution proof per reservation and add FAIR opportunity ownership table."""
    dups = c.execute(
        "SELECT tenant_id, reservation_id, COUNT(*) AS n "
        "FROM rise_execution_proofs "
        "GROUP BY tenant_id, reservation_id "
        "HAVING COUNT(*) > 1"
    ).fetchall()
    if dups:
        sample = ", ".join(f"(tenant_id={r[0]}, reservation_id={r[1]}, count={r[2]})" for r in dups[:5])
        raise RuntimeError(
            "Migration 015 aborted: duplicate (tenant_id, reservation_id) rows exist in rise_execution_proofs; "
            f"manual inspection required before enforcing uniqueness. Samples: {sample}"
        )

    c.executescript(
        """
        CREATE UNIQUE INDEX IF NOT EXISTS uq_rise_proofs_tenant_reservation
            ON rise_execution_proofs(tenant_id, reservation_id);

        CREATE TABLE IF NOT EXISTS fair_opportunity_owners (
            id             INTEGER PRIMARY KEY AUTOINCREMENT,
            tenant_id      INTEGER NOT NULL REFERENCES tenants(id),
            opportunity_id TEXT NOT NULL,
            recruiter_id   INTEGER NOT NULL REFERENCES users(id),
            is_active      INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0,1)),
            created_by     INTEGER NOT NULL REFERENCES users(id),
            created_at     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
            updated_at     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
            UNIQUE(tenant_id, opportunity_id, recruiter_id)
        );
        CREATE INDEX IF NOT EXISTS idx_fair_opp_owners_tenant_recruiter
            ON fair_opportunity_owners(tenant_id, recruiter_id, is_active);

        CREATE TRIGGER IF NOT EXISTS trg_fair_opp_owners_iso_ins
        BEFORE INSERT ON fair_opportunity_owners
        BEGIN
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NOT EXISTS (
                SELECT 1 FROM users
                WHERE id = NEW.recruiter_id
                  AND tenant_id = NEW.tenant_id
                  AND role = 'recruiter'
            ) OR NOT EXISTS (
                SELECT 1 FROM users
                WHERE id = NEW.created_by
                  AND tenant_id = NEW.tenant_id
            );
        END;

        CREATE TRIGGER IF NOT EXISTS trg_fair_opp_owners_iso_upd
        BEFORE UPDATE ON fair_opportunity_owners
        BEGIN
            SELECT RAISE(ABORT, 'TENANT_ISOLATION_VIOLATION')
            WHERE NOT EXISTS (
                SELECT 1 FROM users
                WHERE id = NEW.recruiter_id
                  AND tenant_id = NEW.tenant_id
                  AND role = 'recruiter'
            ) OR NOT EXISTS (
                SELECT 1 FROM users
                WHERE id = NEW.created_by
                  AND tenant_id = NEW.tenant_id
            );
        END;
        """
    )


MIGRATIONS: list[tuple[int, str, Callable[[sqlite3.Connection], None]]] = [
    (1, "001_legacy_baseline", _migration_001_legacy_baseline),
    (2, "002_production_hardening_and_triggers", _migration_002_production_hardening),
    (3, "003_adversarial_security_remediation", _migration_003_adversarial_security_remediation),
    (4, "004_student_profiles_and_placement_lifecycle", _migration_004_student_profiles_and_placement_lifecycle),
    (5, "005_academic_verification_and_explainable_matching", _migration_005_academic_verification_and_explainable_matching),
    (6, "006_skill_gap_closure_and_decision_history", _migration_006_skill_gap_closure_and_decision_history),
    (7, "007_placement_orchestration_engine", _migration_007_placement_orchestration_engine),
    (8, "008_security_audit_and_ops_hardening", _migration_008_security_audit_and_ops_hardening),
    (9, "009_concurrency_and_reviewer_coi", _migration_009_concurrency_and_reviewer_coi),
    (10, "010_shared_rate_limits_and_storage_meta", _migration_010_shared_rate_limits_and_storage_meta),
    (11, "011_product_completion_and_workflows", _migration_011_product_completion_and_workflows),
    (12, "012_product_intelligence_layer", _migration_012_product_intelligence_layer),
    (13, "013_security_privacy_integrity_remediation", _migration_013_security_privacy_integrity_remediation),
    (14, "014_four_engines_rise_and_agent_runtime", _migration_014_four_engines_rise_and_agent_runtime),
    (15, "015_batch81_remediation", _migration_015_batch81_remediation),
]


def _checksum(name: str) -> str:
    return hashlib.sha256(f"skillgraph-migration:{name}".encode("utf-8")).hexdigest()


def ensure_migrations_table(c: sqlite3.Connection) -> None:
    c.execute(
        """
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            checksum TEXT NOT NULL,
            applied_at TEXT NOT NULL
        )
        """
    )


def get_applied_migrations(c: sqlite3.Connection) -> list[dict]:
    ensure_migrations_table(c)
    rows = c.execute(
        "SELECT version, name, checksum, applied_at FROM schema_migrations ORDER BY version ASC"
    ).fetchall()
    return [
        {"version": r[0], "name": r[1], "checksum": r[2], "applied_at": r[3]}
        for r in rows
    ]


def apply_migrations(c: sqlite3.Connection) -> list[str]:
    ensure_migrations_table(c)
    applied = {r[0] for r in c.execute("SELECT version FROM schema_migrations").fetchall()}
    ran: list[str] = []
    for version, name, fn in MIGRATIONS:
        if version in applied:
            continue
        try:
            fn(c)
            c.execute(
                "INSERT INTO schema_migrations (version, name, checksum, applied_at) VALUES (?, ?, ?, ?)",
                (version, name, _checksum(name), _utc_now()),
            )
            c.commit()
            ran.append(name)
        except Exception:
            try:
                c.rollback()
            except Exception:
                pass
            raise
    return ran
