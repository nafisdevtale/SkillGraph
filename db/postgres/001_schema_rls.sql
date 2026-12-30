-- SkillGraph Production PostgreSQL Schema & Row-Level Security (RLS)
-- Supported runtime: PostgreSQL 16 (postgres:16-alpine, schema-compatible with PostgreSQL 15+).
-- Validated live against PostgreSQL 16.16 via scripts/verify_postgres_rls.sql.
-- Requires explicit tenant context per transaction:
--   SET LOCAL app.current_tenant_id = '<tenant_id>';

BEGIN;

-- Dedicated least-privilege application role (never superuser / never BYPASSRLS)
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'skillgraph_app') THEN
        CREATE ROLE skillgraph_app NOINHERIT LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
END
$$;

CREATE SCHEMA IF NOT EXISTS skillgraph;
SET search_path TO skillgraph, public;

CREATE TABLE IF NOT EXISTS tenants (
    id          BIGSERIAL PRIMARY KEY,
    name        TEXT NOT NULL,
    slug        TEXT NOT NULL UNIQUE,
    status      TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS users (
    id                    BIGSERIAL PRIMARY KEY,
    tenant_id             BIGINT NOT NULL REFERENCES tenants(id),
    name                  TEXT NOT NULL,
    email                 TEXT NOT NULL UNIQUE,
    password_hash         TEXT NOT NULL,
    role                  TEXT NOT NULL CHECK (role IN ('student','reviewer','officer','college_admin','recruiter','platform_admin')),
    branch                TEXT,
    cgpa                  NUMERIC(4,2) CHECK (cgpa IS NULL OR cgpa BETWEEN 0 AND 10),
    backlogs              INTEGER CHECK (backlogs IS NULL OR backlogs BETWEEN 0 AND 20),
    academic_verified     BOOLEAN NOT NULL DEFAULT FALSE,
    academic_verified_by  BIGINT,
    academic_verified_at  TIMESTAMPTZ,
    github_consent        BOOLEAN NOT NULL DEFAULT FALSE,
    share_with_recruiters BOOLEAN NOT NULL DEFAULT FALSE,
    is_active             BOOLEAN NOT NULL DEFAULT TRUE,
    failed_login_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until          TIMESTAMPTZ,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    password_changed_at   TIMESTAMPTZ,
    erased_at             TIMESTAMPTZ,
    UNIQUE (tenant_id, id),
    CHECK (academic_verified_by IS NULL OR academic_verified_by <> id),
    FOREIGN KEY (tenant_id, academic_verified_by) REFERENCES users(tenant_id, id) DEFERRABLE INITIALLY DEFERRED
);

CREATE TABLE IF NOT EXISTS sessions (
    jti        TEXT PRIMARY KEY,
    tenant_id  BIGINT NOT NULL REFERENCES tenants(id),
    user_id    BIGINT NOT NULL,
    csrf_token TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    ip_addr    TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT '',
    FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id)
);

CREATE TABLE IF NOT EXISTS claims (
    id         BIGSERIAL PRIMARY KEY,
    tenant_id  BIGINT NOT NULL REFERENCES tenants(id),
    user_id    BIGINT NOT NULL,
    skill      TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, user_id, skill),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id)
);

CREATE TABLE IF NOT EXISTS evidence (
    id                  BIGSERIAL PRIMARY KEY,
    tenant_id           BIGINT NOT NULL REFERENCES tenants(id),
    user_id             BIGINT NOT NULL,
    skill               TEXT NOT NULL,
    kind                TEXT NOT NULL CHECK (kind IN ('project','lab','certificate','github','test','mentor_attestation')),
    title               TEXT NOT NULL,
    source_url          TEXT NOT NULL DEFAULT '',
    details             TEXT NOT NULL DEFAULT '',
    status              TEXT NOT NULL DEFAULT 'submitted' CHECK (status IN ('submitted','verified','rejected')),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    verified_at         TIMESTAMPTZ,
    expires_at          TIMESTAMPTZ,
    verified_by         BIGINT,
    review_note         TEXT NOT NULL DEFAULT '',
    verification_method    TEXT NOT NULL DEFAULT '',
    rubric_json            JSONB NOT NULL DEFAULT '{}'::jsonb,
    rubric_code            TEXT NOT NULL DEFAULT 'practical_competency_v1',
    validity_days          INTEGER CHECK (validity_days IS NULL OR validity_days BETWEEN 30 AND 730),
    reverification_note    TEXT NOT NULL DEFAULT '',
    supersedes_evidence_id BIGINT,
    assigned_reviewer_id   BIGINT,
    row_version            INTEGER NOT NULL DEFAULT 1 CHECK (row_version >= 1),
    UNIQUE (tenant_id, id),
    CHECK (verified_by IS NULL OR verified_by <> user_id),
    CHECK (assigned_reviewer_id IS NULL OR assigned_reviewer_id <> user_id),
    CHECK (supersedes_evidence_id IS NULL OR supersedes_evidence_id <> id),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id),
    FOREIGN KEY (tenant_id, verified_by) REFERENCES users(tenant_id, id),
    FOREIGN KEY (tenant_id, assigned_reviewer_id) REFERENCES users(tenant_id, id),
    FOREIGN KEY (tenant_id, supersedes_evidence_id) REFERENCES evidence(tenant_id, id) DEFERRABLE INITIALLY DEFERRED
);

CREATE TABLE IF NOT EXISTS evidence_attachments (
    id                BIGSERIAL PRIMARY KEY,
    tenant_id         BIGINT NOT NULL REFERENCES tenants(id),
    evidence_id       BIGINT NOT NULL,
    uploaded_by       BIGINT NOT NULL,
    original_filename TEXT NOT NULL,
    storage_relpath   TEXT NOT NULL UNIQUE,
    mime_type         TEXT NOT NULL,
    size_bytes        INTEGER NOT NULL CHECK (size_bytes > 0),
    sha256            TEXT NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, evidence_id) REFERENCES evidence(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, uploaded_by) REFERENCES users(tenant_id, id)
);

CREATE TABLE IF NOT EXISTS student_profiles (
    user_id         BIGINT PRIMARY KEY,
    tenant_id       BIGINT NOT NULL REFERENCES tenants(id),
    roll_number     TEXT NOT NULL DEFAULT '',
    graduation_year INTEGER CHECK (graduation_year IS NULL OR graduation_year BETWEEN 2020 AND 2040),
    headline        TEXT NOT NULL DEFAULT '',
    bio             TEXT NOT NULL DEFAULT '',
    portfolio_url   TEXT NOT NULL DEFAULT '',
    target_roles     JSONB NOT NULL DEFAULT '[]'::jsonb,
    degree_programme TEXT NOT NULL DEFAULT '',
    current_semester INTEGER CHECK (current_semester IS NULL OR current_semester BETWEEN 1 AND 12),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id)
);

CREATE TABLE IF NOT EXISTS jobs (
    id               BIGSERIAL PRIMARY KEY,
    tenant_id        BIGINT NOT NULL REFERENCES tenants(id),
    company          TEXT NOT NULL,
    title            TEXT NOT NULL,
    role_type        TEXT NOT NULL,
    opportunity_kind TEXT NOT NULL DEFAULT 'full_time' CHECK (opportunity_kind IN ('full_time','internship')),
    location         TEXT NOT NULL DEFAULT '',
    description      TEXT NOT NULL DEFAULT '',
    min_cgpa                 NUMERIC(4,2) NOT NULL CHECK (min_cgpa BETWEEN 0 AND 10),
    max_backlogs             INTEGER NOT NULL CHECK (max_backlogs BETWEEN 0 AND 20),
    required_skills          JSONB NOT NULL,
    allowed_branches         JSONB NOT NULL DEFAULT '[]'::jsonb,
    allowed_graduation_years JSONB NOT NULL DEFAULT '[]'::jsonb,
    required_skill_levels    JSONB NOT NULL DEFAULT '{}'::jsonb,
    application_open_date    DATE,
    application_close_date   DATE,
    owner_officer_id         BIGINT,
    date_text                DATE NOT NULL,
    rule_version             INTEGER NOT NULL DEFAULT 1,
    row_version              INTEGER NOT NULL DEFAULT 1 CHECK (row_version >= 1),
    state                    TEXT NOT NULL DEFAULT 'upcoming' CHECK (state IN ('upcoming','open','closed','completed')),
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, owner_officer_id) REFERENCES users(tenant_id, id)
);

CREATE TABLE IF NOT EXISTS applications (
    id                          BIGSERIAL PRIMARY KEY,
    tenant_id                   BIGINT NOT NULL REFERENCES tenants(id),
    user_id                     BIGINT NOT NULL,
    job_id                      BIGINT NOT NULL,
    status                      TEXT NOT NULL CHECK (status IN ('pending_officer_review','approved','rejected','withdrawn')),
    pipeline_stage              TEXT NOT NULL DEFAULT 'application_submitted' CHECK (pipeline_stage IN (
                                    'application_submitted','officer_screening','shortlisted','assessment',
                                    'interview','final_selection','offer_issued','offer_accepted',
                                    'offer_declined','rejected','withdrawn'
                                )),
    reason                      TEXT NOT NULL DEFAULT '',
    rule_snapshot               JSONB NOT NULL,
    student_competency_snapshot JSONB NOT NULL DEFAULT '{}'::jsonb,
    snapshot_immutable_at       TIMESTAMPTZ,
    internal_notes              TEXT NOT NULL DEFAULT '',
    applied_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    withdrawn_at                TIMESTAMPTZ,
    reviewed_by                 BIGINT,
    reviewed_at                 TIMESTAMPTZ,
    row_version                 INTEGER NOT NULL DEFAULT 1 CHECK (row_version >= 1),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, user_id, job_id),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id),
    FOREIGN KEY (tenant_id, job_id) REFERENCES jobs(tenant_id, id),
    FOREIGN KEY (tenant_id, reviewed_by) REFERENCES users(tenant_id, id)
);

CREATE TABLE IF NOT EXISTS application_stage_transitions (
    id                   BIGSERIAL PRIMARY KEY,
    tenant_id            BIGINT NOT NULL REFERENCES tenants(id),
    application_id       BIGINT NOT NULL,
    from_stage           TEXT,
    to_stage             TEXT NOT NULL CHECK (to_stage IN (
                             'application_submitted','officer_screening','shortlisted','assessment',
                             'interview','final_selection','offer_issued','offer_accepted',
                             'offer_declined','rejected','withdrawn'
                         )),
    actor_id             BIGINT NOT NULL,
    actor_role           TEXT NOT NULL,
    student_visible_note TEXT NOT NULL DEFAULT '',
    internal_note        TEXT NOT NULL DEFAULT '',
    created_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, application_id) REFERENCES applications(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, actor_id) REFERENCES users(tenant_id, id)
);

CREATE TABLE IF NOT EXISTS placement_schedules (
    id                  BIGSERIAL PRIMARY KEY,
    tenant_id           BIGINT NOT NULL REFERENCES tenants(id),
    application_id      BIGINT NOT NULL,
    job_id              BIGINT NOT NULL,
    user_id             BIGINT NOT NULL,
    stage_type          TEXT NOT NULL CHECK (stage_type IN ('assessment','technical_interview','hr_interview','group_discussion')),
    scheduled_at        TIMESTAMPTZ NOT NULL,
    location_or_link    TEXT NOT NULL,
    officer_id          BIGINT NOT NULL,
    notification_status TEXT NOT NULL DEFAULT 'notified' CHECK (notification_status IN ('notified','acknowledged')),
    completion_status   TEXT NOT NULL DEFAULT 'scheduled' CHECK (completion_status IN ('scheduled','rescheduled','completed','cancelled')),
    cancellation_reason TEXT NOT NULL DEFAULT '',
    reschedule_count    INTEGER NOT NULL DEFAULT 0 CHECK (reschedule_count >= 0),
    notes               TEXT NOT NULL DEFAULT '',
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    row_version         INTEGER NOT NULL DEFAULT 1 CHECK (row_version >= 1),
    interview_outcome   TEXT NOT NULL DEFAULT 'pending' CHECK (interview_outcome IN ('pending','pass','hold','fail','no_show')),
    outcome_note        TEXT NOT NULL DEFAULT '',
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, application_id) REFERENCES applications(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, job_id) REFERENCES jobs(tenant_id, id),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id),
    FOREIGN KEY (tenant_id, officer_id) REFERENCES users(tenant_id, id)
);

CREATE TABLE IF NOT EXISTS schedule_history (
    id                    BIGSERIAL PRIMARY KEY,
    tenant_id             BIGINT NOT NULL REFERENCES tenants(id),
    schedule_id           BIGINT NOT NULL,
    event_type            TEXT NOT NULL CHECK (event_type IN ('scheduled','rescheduled','completed','cancelled','acknowledged')),
    previous_scheduled_at TIMESTAMPTZ,
    new_scheduled_at      TIMESTAMPTZ,
    reason                TEXT NOT NULL DEFAULT '',
    actor_id              BIGINT NOT NULL,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, schedule_id) REFERENCES placement_schedules(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, actor_id) REFERENCES users(tenant_id, id)
);

CREATE TABLE IF NOT EXISTS placement_offers (
    id                    BIGSERIAL PRIMARY KEY,
    tenant_id             BIGINT NOT NULL REFERENCES tenants(id),
    application_id        BIGINT NOT NULL,
    job_id                BIGINT NOT NULL,
    user_id               BIGINT NOT NULL,
    opportunity_kind      TEXT NOT NULL CHECK (opportunity_kind IN ('full_time','internship')),
    offer_status          TEXT NOT NULL DEFAULT 'issued' CHECK (offer_status IN ('issued','accepted','declined','withdrawn_by_officer','superseded')),
    issue_date            DATE NOT NULL,
    response_deadline     DATE NOT NULL,
    compensation_summary  TEXT NOT NULL,
    student_responded_at  TIMESTAMPTZ,
    student_response_note TEXT NOT NULL DEFAULT '',
    officer_verified_by   BIGINT,
    officer_verified_at   TIMESTAMPTZ,
    outcome_status        TEXT NOT NULL DEFAULT 'pending_response' CHECK (outcome_status IN ('pending_response','pending_officer_verification','confirmed_placed','declined','cancelled')),
    correction_reason     TEXT NOT NULL DEFAULT '',
    created_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    row_version           INTEGER NOT NULL DEFAULT 1 CHECK (row_version >= 1),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, application_id),
    FOREIGN KEY (tenant_id, application_id) REFERENCES applications(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, job_id) REFERENCES jobs(tenant_id, id),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id),
    FOREIGN KEY (tenant_id, officer_verified_by) REFERENCES users(tenant_id, id)
);

CREATE TABLE IF NOT EXISTS offer_outcomes_audit (
    id              BIGSERIAL PRIMARY KEY,
    tenant_id       BIGINT NOT NULL REFERENCES tenants(id),
    offer_id        BIGINT NOT NULL,
    event_type      TEXT NOT NULL CHECK (event_type IN ('offer_issued','student_accepted','student_declined','officer_verified_outcome','officer_corrected')),
    previous_status TEXT,
    new_status      TEXT NOT NULL,
    actor_id        BIGINT NOT NULL,
    reason          TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, offer_id) REFERENCES placement_offers(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, actor_id) REFERENCES users(tenant_id, id)
);

CREATE TABLE IF NOT EXISTS appeals (
    id          BIGSERIAL PRIMARY KEY,
    tenant_id   BIGINT NOT NULL REFERENCES tenants(id),
    user_id     BIGINT NOT NULL,
    job_id      BIGINT NOT NULL,
    reason      TEXT NOT NULL,
    state       TEXT NOT NULL DEFAULT 'open' CHECK (state IN ('open','resolved','rejected')),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    reviewed_by BIGINT,
    reviewed_at TIMESTAMPTZ,
    review_note TEXT NOT NULL DEFAULT '',
    row_version INTEGER NOT NULL DEFAULT 1 CHECK (row_version >= 1),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id),
    FOREIGN KEY (tenant_id, job_id) REFERENCES jobs(tenant_id, id),
    FOREIGN KEY (tenant_id, reviewed_by) REFERENCES users(tenant_id, id)
);

CREATE TABLE IF NOT EXISTS learning_progress (
    id          BIGSERIAL PRIMARY KEY,
    tenant_id   BIGINT NOT NULL REFERENCES tenants(id),
    user_id     BIGINT NOT NULL,
    skill       TEXT NOT NULL,
    task_title  TEXT NOT NULL,
    status      TEXT NOT NULL CHECK (status IN ('not_started','in_progress','completed')),
    evidence_id BIGINT,
    notes       TEXT NOT NULL DEFAULT '',
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, user_id, skill, task_title),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id),
    FOREIGN KEY (tenant_id, evidence_id) REFERENCES evidence(tenant_id, id)
);

CREATE TABLE IF NOT EXISTS learning_actions (
    id                  BIGSERIAL PRIMARY KEY,
    tenant_id           BIGINT NOT NULL REFERENCES tenants(id),
    user_id             BIGINT NOT NULL,
    job_id              BIGINT,
    skill               TEXT NOT NULL,
    objective           TEXT NOT NULL,
    description         TEXT NOT NULL DEFAULT '',
    suggested_activity  TEXT NOT NULL DEFAULT '',
    reference_resources JSONB NOT NULL DEFAULT '[]'::jsonb,
    target_date         DATE,
    status              TEXT NOT NULL DEFAULT 'planned'
                        CHECK (status IN ('planned','in_progress','completed','evidence_submitted')),
    completion_notes    TEXT NOT NULL DEFAULT '',
    mentor_feedback     TEXT NOT NULL DEFAULT '',
    mentor_feedback_by  BIGINT,
    mentor_feedback_at  TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, id),
    CHECK (mentor_feedback_by IS NULL OR mentor_feedback_by <> user_id),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id),
    FOREIGN KEY (tenant_id, job_id) REFERENCES jobs(tenant_id, id),
    FOREIGN KEY (tenant_id, mentor_feedback_by) REFERENCES users(tenant_id, id)
);

CREATE TABLE IF NOT EXISTS learning_action_evidence (
    action_id   BIGINT NOT NULL,
    evidence_id BIGINT NOT NULL,
    tenant_id   BIGINT NOT NULL REFERENCES tenants(id),
    linked_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (action_id, evidence_id),
    FOREIGN KEY (tenant_id, action_id) REFERENCES learning_actions(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, evidence_id) REFERENCES evidence(tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS eligibility_decisions (
    id                      BIGSERIAL PRIMARY KEY,
    tenant_id               BIGINT NOT NULL REFERENCES tenants(id),
    user_id                 BIGINT NOT NULL,
    job_id                  BIGINT NOT NULL,
    trigger_event           TEXT NOT NULL CHECK (trigger_event IN (
                                'evidence_verified','evidence_rejected','competency_expired',
                                'academics_verified','manual_recheck','application_submitted'
                            )),
    trigger_ref_id          BIGINT,
    actor_id                BIGINT NOT NULL,
    rule_version            INTEGER NOT NULL,
    previous_status         TEXT,
    new_status              TEXT NOT NULL CHECK (new_status IN ('eligible','ineligible','unknown_pending_verification')),
    eligible                BOOLEAN NOT NULL,
    changed_criteria_json   JSONB NOT NULL DEFAULT '[]'::jsonb,
    evidence_refs_json      JSONB NOT NULL DEFAULT '[]'::jsonb,
    application_status_note TEXT NOT NULL DEFAULT '',
    explanation             TEXT NOT NULL DEFAULT '',
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id),
    FOREIGN KEY (tenant_id, job_id) REFERENCES jobs(tenant_id, id),
    FOREIGN KEY (tenant_id, actor_id) REFERENCES users(tenant_id, id)
);

CREATE TABLE IF NOT EXISTS consent_history (
    id           BIGSERIAL PRIMARY KEY,
    tenant_id    BIGINT NOT NULL REFERENCES tenants(id),
    user_id      BIGINT NOT NULL,
    consent_type TEXT NOT NULL,
    granted      BOOLEAN NOT NULL,
    recorded_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id)
);

CREATE TABLE IF NOT EXISTS mocks (
    id               BIGSERIAL PRIMARY KEY,
    tenant_id        BIGINT NOT NULL REFERENCES tenants(id),
    user_id          BIGINT NOT NULL,
    role             TEXT NOT NULL,
    aptitude_score   INTEGER NOT NULL,
    coding_score     INTEGER NOT NULL,
    interview_status TEXT NOT NULL,
    weak_topics      JSONB NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id)
);

CREATE TABLE IF NOT EXISTS mock_reviews (
    id               BIGSERIAL PRIMARY KEY,
    tenant_id        BIGINT NOT NULL REFERENCES tenants(id),
    mock_id          BIGINT NOT NULL UNIQUE,
    reviewer_id      BIGINT NOT NULL,
    feedback         TEXT NOT NULL,
    readiness_rating INTEGER NOT NULL CHECK (readiness_rating BETWEEN 1 AND 4),
    reviewed_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, mock_id) REFERENCES mocks(tenant_id, id),
    FOREIGN KEY (tenant_id, reviewer_id) REFERENCES users(tenant_id, id)
);

CREATE TABLE IF NOT EXISTS audit_events (
    id          BIGSERIAL PRIMARY KEY,
    tenant_id   BIGINT NOT NULL REFERENCES tenants(id),
    actor_id    BIGINT NOT NULL,
    action      TEXT NOT NULL,
    payload     JSONB NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    prev_digest TEXT NOT NULL,
    digest      TEXT NOT NULL
);

-- Append-only audit log enforcement
CREATE TABLE IF NOT EXISTS platform_audit_events (
    id          BIGSERIAL PRIMARY KEY,
    actor_id    BIGINT NOT NULL REFERENCES users(id),
    action      TEXT NOT NULL,
    payload     JSONB NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    prev_digest TEXT NOT NULL,
    digest      TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_claims_tenant_user_skill_ci
    ON claims(tenant_id, user_id, LOWER(TRIM(skill)));

CREATE UNIQUE INDEX IF NOT EXISTS idx_appeals_one_open_per_job
    ON appeals(tenant_id, user_id, job_id) WHERE state = 'open';

CREATE OR REPLACE FUNCTION skillgraph.reject_audit_mutation()
RETURNS TRIGGER LANGUAGE plpgsql SET search_path = pg_catalog, skillgraph, pg_temp AS $$
BEGIN
    RAISE EXCEPTION 'AUDIT_LOG_IMMUTABLE';
END;
$$;

DROP TRIGGER IF EXISTS trg_platform_audit_no_update ON platform_audit_events;
CREATE TRIGGER trg_platform_audit_no_update BEFORE UPDATE ON platform_audit_events
    FOR EACH ROW EXECUTE FUNCTION skillgraph.reject_audit_mutation();

DROP TRIGGER IF EXISTS trg_platform_audit_no_delete ON platform_audit_events;
CREATE TRIGGER trg_platform_audit_no_delete BEFORE DELETE ON platform_audit_events
    FOR EACH ROW EXECUTE FUNCTION skillgraph.reject_audit_mutation();

-- Milestone 8/Batch 1: Autonomous security-failure ledger & idempotency store
CREATE TABLE IF NOT EXISTS security_failure_audit (
    id           BIGSERIAL PRIMARY KEY,
    tenant_id    BIGINT,
    actor_id     BIGINT,
    operation    TEXT NOT NULL,
    failure_code TEXT NOT NULL,
    http_status  INTEGER NOT NULL,
    detail       TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS idempotency_records (
    id              BIGSERIAL PRIMARY KEY,
    tenant_id       BIGINT NOT NULL REFERENCES tenants(id),
    user_id         BIGINT NOT NULL,
    endpoint_key    TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_hash    TEXT NOT NULL,
    status_code     INTEGER NOT NULL,
    response_json   JSONB NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id)
);

CREATE INDEX IF NOT EXISTS idx_sec_fail_audit_created ON security_failure_audit(id DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_idemp_tenant_user_op_key
    ON idempotency_records(tenant_id, user_id, endpoint_key, idempotency_key);

-- Batch 3: Reviewer Conflict-of-Interest (COI) declarations & enforcement
CREATE TABLE IF NOT EXISTS reviewer_coi_declarations (
    id                        BIGSERIAL PRIMARY KEY,
    tenant_id                 BIGINT NOT NULL REFERENCES tenants(id),
    target_type               TEXT NOT NULL CHECK (target_type IN ('evidence','mock')),
    target_id                 BIGINT NOT NULL,
    student_id                BIGINT NOT NULL,
    reviewer_id               BIGINT NOT NULL,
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
    reassigned_to_reviewer_id BIGINT,
    decided_by                BIGINT,
    decided_at                TIMESTAMPTZ,
    row_version               INTEGER NOT NULL DEFAULT 1 CHECK (row_version >= 1),
    created_at                TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at                TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (reviewer_id <> student_id),
    CHECK (reassigned_to_reviewer_id IS NULL OR (reassigned_to_reviewer_id <> student_id AND reassigned_to_reviewer_id <> reviewer_id)),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, target_type, target_id, reviewer_id),
    FOREIGN KEY (tenant_id, student_id) REFERENCES users(tenant_id, id),
    FOREIGN KEY (tenant_id, reviewer_id) REFERENCES users(tenant_id, id),
    FOREIGN KEY (tenant_id, reassigned_to_reviewer_id) REFERENCES users(tenant_id, id),
    FOREIGN KEY (tenant_id, decided_by) REFERENCES users(tenant_id, id)
);

CREATE INDEX IF NOT EXISTS idx_coi_decl_tenant_target
    ON reviewer_coi_declarations(tenant_id, target_type, target_id, declaration_status);
CREATE INDEX IF NOT EXISTS idx_coi_decl_tenant_reviewer
    ON reviewer_coi_declarations(tenant_id, reviewer_id, declaration_status);

DROP TRIGGER IF EXISTS trg_sec_fail_audit_no_update ON security_failure_audit;
CREATE TRIGGER trg_sec_fail_audit_no_update BEFORE UPDATE ON security_failure_audit
    FOR EACH ROW EXECUTE FUNCTION skillgraph.reject_audit_mutation();

DROP TRIGGER IF EXISTS trg_sec_fail_audit_no_delete ON security_failure_audit;
CREATE TRIGGER trg_sec_fail_audit_no_delete BEFORE DELETE ON security_failure_audit
    FOR EACH ROW EXECUTE FUNCTION skillgraph.reject_audit_mutation();

DROP TRIGGER IF EXISTS trg_audit_no_update ON audit_events;
CREATE TRIGGER trg_audit_no_update BEFORE UPDATE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION skillgraph.reject_audit_mutation();

CREATE INDEX IF NOT EXISTS idx_learning_actions_tenant_user
    ON learning_actions(tenant_id, user_id, status);
CREATE INDEX IF NOT EXISTS idx_elig_decisions_tenant_user_job
    ON eligibility_decisions(tenant_id, user_id, job_id, id DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_offers_one_confirmed_per_kind
    ON placement_offers(tenant_id, user_id, opportunity_kind)
    WHERE outcome_status = 'confirmed_placed';

-- Tenant-scoped operational indexes mirroring SQLite migrations 002-007
CREATE UNIQUE INDEX IF NOT EXISTS idx_tenants_slug ON tenants(slug);
CREATE INDEX IF NOT EXISTS idx_users_tenant_role ON users(tenant_id, role);
CREATE INDEX IF NOT EXISTS idx_users_tenant_acad_ver ON users(tenant_id, role, academic_verified);
CREATE INDEX IF NOT EXISTS idx_sessions_user_active ON sessions(user_id, revoked_at);
CREATE INDEX IF NOT EXISTS idx_student_profiles_tenant ON student_profiles(tenant_id);
CREATE INDEX IF NOT EXISTS idx_claims_tenant_user ON claims(tenant_id, user_id);
CREATE INDEX IF NOT EXISTS idx_evidence_tenant_user_status ON evidence(tenant_id, user_id, status);
CREATE INDEX IF NOT EXISTS idx_evidence_tenant_status_id ON evidence(tenant_id, status, id DESC);
CREATE INDEX IF NOT EXISTS idx_evidence_supersedes ON evidence(tenant_id, supersedes_evidence_id);
CREATE INDEX IF NOT EXISTS idx_attachments_tenant_evidence ON evidence_attachments(tenant_id, evidence_id);
CREATE INDEX IF NOT EXISTS idx_jobs_tenant_date ON jobs(tenant_id, date_text);
CREATE INDEX IF NOT EXISTS idx_applications_tenant_status ON applications(tenant_id, status);
CREATE INDEX IF NOT EXISTS idx_app_stage_trans_tenant_app ON application_stage_transitions(tenant_id, application_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_schedules_tenant_app ON placement_schedules(tenant_id, application_id);
CREATE INDEX IF NOT EXISTS idx_schedules_tenant_user ON placement_schedules(tenant_id, user_id, completion_status);
CREATE INDEX IF NOT EXISTS idx_schedule_history_tenant_sched ON schedule_history(tenant_id, schedule_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_offers_tenant_user ON placement_offers(tenant_id, user_id, outcome_status);
CREATE INDEX IF NOT EXISTS idx_offer_audit_tenant_offer ON offer_outcomes_audit(tenant_id, offer_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_appeals_tenant_state ON appeals(tenant_id, state);
CREATE INDEX IF NOT EXISTS idx_learning_tenant_user ON learning_progress(tenant_id, user_id);
CREATE INDEX IF NOT EXISTS idx_learning_actions_tenant_skill ON learning_actions(tenant_id, user_id, skill);
CREATE INDEX IF NOT EXISTS idx_action_evidence_tenant ON learning_action_evidence(tenant_id, evidence_id);
CREATE INDEX IF NOT EXISTS idx_consent_history_tenant_user ON consent_history(tenant_id, user_id);
CREATE INDEX IF NOT EXISTS idx_mocks_tenant_user ON mocks(tenant_id, user_id);
CREATE INDEX IF NOT EXISTS idx_mock_reviews_tenant ON mock_reviews(tenant_id, mock_id);
CREATE INDEX IF NOT EXISTS idx_audit_tenant_id ON audit_events(tenant_id, id);

DROP TRIGGER IF EXISTS trg_audit_no_delete ON audit_events;
CREATE TRIGGER trg_audit_no_delete BEFORE DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION skillgraph.reject_audit_mutation();

DROP TRIGGER IF EXISTS trg_elig_decisions_no_update ON eligibility_decisions;
CREATE TRIGGER trg_elig_decisions_no_update BEFORE UPDATE ON eligibility_decisions
    FOR EACH ROW EXECUTE FUNCTION skillgraph.reject_audit_mutation();

DROP TRIGGER IF EXISTS trg_elig_decisions_no_delete ON eligibility_decisions;
CREATE TRIGGER trg_elig_decisions_no_delete BEFORE DELETE ON eligibility_decisions
    FOR EACH ROW EXECUTE FUNCTION skillgraph.reject_audit_mutation();

DROP TRIGGER IF EXISTS trg_app_stage_trans_no_update ON application_stage_transitions;
CREATE TRIGGER trg_app_stage_trans_no_update BEFORE UPDATE ON application_stage_transitions
    FOR EACH ROW EXECUTE FUNCTION skillgraph.reject_audit_mutation();

DROP TRIGGER IF EXISTS trg_app_stage_trans_no_delete ON application_stage_transitions;
CREATE TRIGGER trg_app_stage_trans_no_delete BEFORE DELETE ON application_stage_transitions
    FOR EACH ROW EXECUTE FUNCTION skillgraph.reject_audit_mutation();

DROP TRIGGER IF EXISTS trg_schedule_history_no_update ON schedule_history;
CREATE TRIGGER trg_schedule_history_no_update BEFORE UPDATE ON schedule_history
    FOR EACH ROW EXECUTE FUNCTION skillgraph.reject_audit_mutation();

DROP TRIGGER IF EXISTS trg_schedule_history_no_delete ON schedule_history;
CREATE TRIGGER trg_schedule_history_no_delete BEFORE DELETE ON schedule_history
    FOR EACH ROW EXECUTE FUNCTION skillgraph.reject_audit_mutation();

DROP TRIGGER IF EXISTS trg_offer_audit_no_update ON offer_outcomes_audit;
CREATE TRIGGER trg_offer_audit_no_update BEFORE UPDATE ON offer_outcomes_audit
    FOR EACH ROW EXECUTE FUNCTION skillgraph.reject_audit_mutation();

DROP TRIGGER IF EXISTS trg_offer_audit_no_delete ON offer_outcomes_audit;
CREATE TRIGGER trg_offer_audit_no_delete BEFORE DELETE ON offer_outcomes_audit
    FOR EACH ROW EXECUTE FUNCTION skillgraph.reject_audit_mutation();

-- Batch 4: Shared multi-worker rate limit counters (bounded, non-tenant pre-auth & API)
CREATE TABLE IF NOT EXISTS shared_rate_limit_counters (
    bucket_key   TEXT PRIMARY KEY,
    bucket       TEXT NOT NULL,
    window_start BIGINT NOT NULL,
    hit_count    INTEGER NOT NULL DEFAULT 1 CHECK (hit_count >= 1),
    expires_at   BIGINT NOT NULL,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_rate_limit_expires
    ON shared_rate_limit_counters(expires_at);

-- Batch 6: Student experiences, mentor assignments, and workflow escalations
CREATE TABLE IF NOT EXISTS student_experiences (
    id               BIGSERIAL PRIMARY KEY,
    tenant_id        BIGINT NOT NULL REFERENCES tenants(id),
    user_id          BIGINT NOT NULL,
    kind             TEXT NOT NULL CHECK (kind IN ('project','internship','research','work','leadership')),
    title            TEXT NOT NULL,
    organization     TEXT NOT NULL DEFAULT '',
    role_title       TEXT NOT NULL DEFAULT '',
    start_date       DATE,
    end_date         DATE,
    summary          TEXT NOT NULL DEFAULT '',
    skills_used_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    project_url      TEXT NOT NULL DEFAULT '',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (end_date IS NULL OR start_date IS NULL OR end_date >= start_date),
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id)
);

CREATE INDEX IF NOT EXISTS idx_student_experiences_tenant_user
    ON student_experiences(tenant_id, user_id);

CREATE TABLE IF NOT EXISTS mentor_assignments (
    id          BIGSERIAL PRIMARY KEY,
    tenant_id   BIGINT NOT NULL REFERENCES tenants(id),
    mentor_id   BIGINT NOT NULL,
    student_id  BIGINT NOT NULL,
    assigned_by BIGINT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','ended')),
    note        TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (mentor_id <> student_id),
    UNIQUE (tenant_id, mentor_id, student_id),
    FOREIGN KEY (tenant_id, mentor_id) REFERENCES users(tenant_id, id),
    FOREIGN KEY (tenant_id, student_id) REFERENCES users(tenant_id, id),
    FOREIGN KEY (tenant_id, assigned_by) REFERENCES users(tenant_id, id)
);

CREATE INDEX IF NOT EXISTS idx_mentor_assignments_tenant_mentor
    ON mentor_assignments(tenant_id, mentor_id, status);

CREATE TABLE IF NOT EXISTS workflow_escalations (
    id              BIGSERIAL PRIMARY KEY,
    tenant_id       BIGINT NOT NULL REFERENCES tenants(id),
    raised_by       BIGINT NOT NULL,
    target_type     TEXT NOT NULL CHECK (target_type IN ('evidence','application','student','drive','coi')),
    target_id       BIGINT NOT NULL,
    category        TEXT NOT NULL CHECK (category IN ('stalled_review','coi_conflict','academic_discrepancy','eligibility_policy','other')),
    summary         TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','in_review','resolved','dismissed')),
    resolution_note TEXT NOT NULL DEFAULT '',
    resolved_by     BIGINT,
    resolved_at     TIMESTAMPTZ,
    row_version     INTEGER NOT NULL DEFAULT 1 CHECK (row_version >= 1),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, raised_by) REFERENCES users(tenant_id, id),
    FOREIGN KEY (tenant_id, resolved_by) REFERENCES users(tenant_id, id)
);

CREATE INDEX IF NOT EXISTS idx_workflow_escalations_tenant_status
    ON workflow_escalations(tenant_id, status);

-- Batch 7: Learning recommendation decisions & append-only intelligence calculation snapshots
CREATE TABLE IF NOT EXISTS learning_recommendation_decisions (
    id                 BIGSERIAL PRIMARY KEY,
    tenant_id          BIGINT NOT NULL REFERENCES tenants(id),
    user_id            BIGINT NOT NULL,
    recommendation_key TEXT NOT NULL,
    skill              TEXT NOT NULL,
    job_id             BIGINT,
    decision           TEXT NOT NULL CHECK (decision IN ('accepted','dismissed')),
    learning_action_id BIGINT,
    reason             TEXT NOT NULL DEFAULT '',
    engine_version     TEXT NOT NULL DEFAULT 'det-intel-v1.0',
    decided_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, user_id, recommendation_key),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id),
    FOREIGN KEY (tenant_id, job_id) REFERENCES jobs(tenant_id, id),
    FOREIGN KEY (tenant_id, learning_action_id) REFERENCES learning_actions(tenant_id, id)
);

CREATE INDEX IF NOT EXISTS idx_learning_rec_decisions_tenant_user
    ON learning_recommendation_decisions(tenant_id, user_id);

CREATE TABLE IF NOT EXISTS intelligence_snapshots (
    id                   BIGSERIAL PRIMARY KEY,
    tenant_id            BIGINT NOT NULL REFERENCES tenants(id),
    user_id              BIGINT,
    actor_id             BIGINT NOT NULL,
    calc_kind            TEXT NOT NULL CHECK (calc_kind IN (
                             'skill_graph','skill_profile','skill_gap',
                             'placement_match','readiness','institutional_report',
                             'fairness_audit','recommendation_decision'
                         )),
    engine_version       TEXT NOT NULL,
    input_digest_sha256  TEXT NOT NULL,
    output_digest_sha256 TEXT NOT NULL,
    rule_versions_json   JSONB NOT NULL DEFAULT '{}'::jsonb,
    summary_json         JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id),
    FOREIGN KEY (tenant_id, actor_id) REFERENCES users(tenant_id, id)
);

CREATE INDEX IF NOT EXISTS idx_intel_snapshots_tenant_kind
    ON intelligence_snapshots(tenant_id, calc_kind, id);

DROP TRIGGER IF EXISTS trg_intel_snap_no_update ON intelligence_snapshots;
CREATE TRIGGER trg_intel_snap_no_update BEFORE UPDATE ON intelligence_snapshots
    FOR EACH ROW EXECUTE FUNCTION skillgraph.reject_audit_mutation();

DROP TRIGGER IF EXISTS trg_intel_snap_no_delete ON intelligence_snapshots;
CREATE TRIGGER trg_intel_snap_no_delete BEFORE DELETE ON intelligence_snapshots
    FOR EACH ROW EXECUTE FUNCTION skillgraph.reject_audit_mutation();

-- Migration 014 parity: Four mathematical engines (UCEV, CARE, FAIR, RISE), cross-engine handoffs & agent metadata log
CREATE TABLE IF NOT EXISTS ucev_cacg_nodes (
    id                  BIGSERIAL PRIMARY KEY,
    tenant_id           BIGINT NOT NULL REFERENCES tenants(id),
    user_id             BIGINT,
    node_key            TEXT NOT NULL,
    node_type           TEXT NOT NULL CHECK (node_type IN (
                            'EVIDENCE','ACTIVITY','IDENTITY','REVISION','ARTIFACT',
                            'TEST','ASSESSMENT','COMPETENCY','ASSERTION'
                        )),
    record_kind         TEXT NOT NULL DEFAULT 'GENERAL' CHECK (record_kind IN (
                            'HISTORICAL_CONTRIBUTION','CURRENT_PROFICIENCY','GENERAL'
                        )),
    status              TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN (
                            'ACTIVE','VALID','SUBMITTED','OBSERVED','ASSESSED',
                            'VERIFIED','DISPUTED','REVOKED','INVALIDATED','EXPIRED','TOMBSTONED'
                        )),
    role_label          TEXT NOT NULL DEFAULT 'EVIDENCE',
    property_name       TEXT NOT NULL DEFAULT 'competency',
    version             INTEGER NOT NULL DEFAULT 1,
    proficiency_level   TEXT CHECK (proficiency_level IS NULL OR proficiency_level IN ('L1','L2','L3','L4','L5')),
    currency_state      TEXT NOT NULL DEFAULT 'CURRENCY_UNKNOWN' CHECK (currency_state IN (
                            'CURRENT','CURRENCY_UNKNOWN','DELTA_UPDATE_REQUIRED',
                            'REFRESH_RECOMMENDED','REVERIFICATION_REQUIRED'
                        )),
    trust_json          JSONB NOT NULL DEFAULT '{}'::jsonb,
    uncertainty_6d_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    metadata_json       JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_by          BIGINT NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, node_key),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id),
    FOREIGN KEY (tenant_id, created_by) REFERENCES users(tenant_id, id)
);
CREATE INDEX IF NOT EXISTS idx_ucev_nodes_tenant_type
    ON ucev_cacg_nodes(tenant_id, node_type, id);

CREATE TABLE IF NOT EXISTS ucev_cacg_edges (
    id                BIGSERIAL PRIMARY KEY,
    tenant_id         BIGINT NOT NULL REFERENCES tenants(id),
    target_node_key   TEXT NOT NULL,
    dnf_clauses_json  JSONB NOT NULL DEFAULT '[]'::jsonb,
    role_label        TEXT NOT NULL DEFAULT 'SUPPORTS',
    property_name     TEXT NOT NULL DEFAULT 'competency',
    version           INTEGER NOT NULL DEFAULT 1,
    created_by        BIGINT NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, created_by) REFERENCES users(tenant_id, id)
);
CREATE INDEX IF NOT EXISTS idx_ucev_edges_tenant_target
    ON ucev_cacg_edges(tenant_id, target_node_key);

CREATE TABLE IF NOT EXISTS ucev_contradictions (
    id                  BIGSERIAL PRIMARY KEY,
    tenant_id           BIGINT NOT NULL REFERENCES tenants(id),
    user_id             BIGINT NOT NULL,
    competency_id       TEXT NOT NULL,
    assertion_ids_json  JSONB NOT NULL DEFAULT '[]'::jsonb,
    summary             TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN','RESOLVED','DISMISSED')),
    resolution_note     TEXT,
    resolved_by         BIGINT,
    resolved_at         TIMESTAMPTZ,
    version             INTEGER NOT NULL DEFAULT 1,
    created_by          BIGINT NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id),
    FOREIGN KEY (tenant_id, resolved_by) REFERENCES users(tenant_id, id),
    FOREIGN KEY (tenant_id, created_by) REFERENCES users(tenant_id, id)
);
CREATE INDEX IF NOT EXISTS idx_ucev_contradictions_tenant_status
    ON ucev_contradictions(tenant_id, status, id);

CREATE TABLE IF NOT EXISTS care_plans (
    id                   BIGSERIAL PRIMARY KEY,
    tenant_id            BIGINT NOT NULL REFERENCES tenants(id),
    user_id              BIGINT NOT NULL,
    planning_status      TEXT NOT NULL CHECK (planning_status IN (
                             'FEASIBLE','INFEASIBLE','MISSING_INPUTS','TIMEOUT','UNCONFIRMED_RESOURCE'
                         )),
    decision_status      TEXT NOT NULL DEFAULT 'PENDING' CHECK (decision_status IN (
                             'PENDING','ACCEPT','REJECT','DISMISS'
                         )),
    engine_version       TEXT NOT NULL,
    input_digest_sha256  TEXT NOT NULL,
    output_digest_sha256 TEXT NOT NULL,
    frontier_7d_json     JSONB NOT NULL DEFAULT '[]'::jsonb,
    frontier_5d_json     JSONB NOT NULL DEFAULT '[]'::jsonb,
    payload_json         JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    decided_at           TIMESTAMPTZ,
    FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id)
);
CREATE INDEX IF NOT EXISTS idx_care_plans_tenant_user
    ON care_plans(tenant_id, user_id, id);

CREATE TABLE IF NOT EXISTS fair_evaluations (
    id                   BIGSERIAL PRIMARY KEY,
    tenant_id            BIGINT NOT NULL REFERENCES tenants(id),
    user_id              BIGINT NOT NULL,
    actor_id             BIGINT NOT NULL,
    opportunity_id       TEXT NOT NULL,
    disposition_status   TEXT NOT NULL CHECK (disposition_status IN (
                             'ELIGIBLE_SHORTLIST','ROUTE_ALT_ASSESSMENT','PENDING_STATUTORY_VERIFY',
                             'HOLD_DISPUTE_ADJUDICATION','HOLD_TEMP_OUTAGE','REJECT_UNMET_HARD'
                         )),
    blind_mode           BOOLEAN NOT NULL DEFAULT TRUE,
    engine_version       TEXT NOT NULL,
    input_digest_sha256  TEXT NOT NULL,
    output_digest_sha256 TEXT NOT NULL,
    matrix_json          JSONB NOT NULL DEFAULT '[]'::jsonb,
    payload_json         JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id),
    FOREIGN KEY (tenant_id, actor_id) REFERENCES users(tenant_id, id)
);
CREATE INDEX IF NOT EXISTS idx_fair_evals_tenant_user
    ON fair_evaluations(tenant_id, user_id, id);

DROP TRIGGER IF EXISTS trg_fair_evals_no_update ON fair_evaluations;
CREATE TRIGGER trg_fair_evals_no_update BEFORE UPDATE ON fair_evaluations
    FOR EACH ROW EXECUTE FUNCTION skillgraph.reject_audit_mutation();
DROP TRIGGER IF EXISTS trg_fair_evals_no_delete ON fair_evaluations;
CREATE TRIGGER trg_fair_evals_no_delete BEFORE DELETE ON fair_evaluations
    FOR EACH ROW EXECUTE FUNCTION skillgraph.reject_audit_mutation();

CREATE TABLE IF NOT EXISTS rise_facilities (
    id                      BIGSERIAL PRIMARY KEY,
    tenant_id               BIGINT NOT NULL REFERENCES tenants(id),
    facility_code           TEXT NOT NULL,
    name                    TEXT NOT NULL,
    cluster_region          TEXT NOT NULL DEFAULT 'IN-DEFAULT',
    partner_name            TEXT NOT NULL DEFAULT 'Institutional Partner',
    partner_vetting_status  TEXT NOT NULL DEFAULT 'ACTIVE_VETTED' CHECK (partner_vetting_status IN (
                                'APPLIED_PENDING_VETTING','ACTIVE_VETTED','RESTRICTED_BY_SANCTION',
                                'SUSPENDED_IMMEDIATE','EXIT_SUCCESSION_IN_PROGRESS','TERMINATED_EXITED'
                            )),
    capacity                INTEGER NOT NULL CHECK (capacity >= 0),
    availability_state      TEXT NOT NULL DEFAULT 'AVAILABLE' CHECK (availability_state IN ('AVAILABLE','UNAVAILABLE')),
    safety_hold_active      BOOLEAN NOT NULL DEFAULT FALSE,
    safety_hold_reporter_id BIGINT,
    unavailable_reason      TEXT,
    version                 INTEGER NOT NULL DEFAULT 1,
    created_by              BIGINT NOT NULL,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, facility_code),
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, safety_hold_reporter_id) REFERENCES users(tenant_id, id),
    FOREIGN KEY (tenant_id, created_by) REFERENCES users(tenant_id, id)
);
CREATE INDEX IF NOT EXISTS idx_rise_facilities_tenant_state
    ON rise_facilities(tenant_id, availability_state, id);

CREATE TABLE IF NOT EXISTS rise_reservations (
    id                  BIGSERIAL PRIMARY KEY,
    tenant_id           BIGINT NOT NULL REFERENCES tenants(id),
    facility_id         BIGINT NOT NULL,
    learner_id          BIGINT NOT NULL,
    start_utc           TIMESTAMPTZ NOT NULL,
    end_utc             TIMESTAMPTZ NOT NULL,
    seats               INTEGER NOT NULL DEFAULT 1 CHECK (seats >= 1),
    status              TEXT NOT NULL DEFAULT 'HELD' CHECK (status IN (
                            'HELD','CONFIRMED_RESERVED','CONSUMED','EXPIRED','CANCELLED'
                        )),
    reason_code         TEXT,
    ttl_seconds         INTEGER NOT NULL DEFAULT 900 CHECK (ttl_seconds > 0),
    expires_at_utc      TIMESTAMPTZ NOT NULL,
    idempotency_digest  TEXT NOT NULL,
    version             INTEGER NOT NULL DEFAULT 1,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (end_utc > start_utc),
    UNIQUE (tenant_id, idempotency_digest),
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, facility_id) REFERENCES rise_facilities(tenant_id, id),
    FOREIGN KEY (tenant_id, learner_id) REFERENCES users(tenant_id, id)
);
CREATE INDEX IF NOT EXISTS idx_rise_reservations_facility_window
    ON rise_reservations(tenant_id, facility_id, status, start_utc, end_utc);

CREATE TABLE IF NOT EXISTS rise_execution_proofs (
    id                  BIGSERIAL PRIMARY KEY,
    tenant_id           BIGINT NOT NULL REFERENCES tenants(id),
    reservation_id      BIGINT NOT NULL,
    learner_id          BIGINT NOT NULL,
    supervisor_id       BIGINT NOT NULL,
    token_digest_sha256 TEXT NOT NULL,
    actual_start_utc    TIMESTAMPTZ NOT NULL,
    actual_end_utc      TIMESTAMPTZ NOT NULL,
    nda_safe_feedback   TEXT NOT NULL DEFAULT '',
    csm13_state         TEXT NOT NULL DEFAULT 'TOKEN_BURNED_VERIFIED',
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (supervisor_id <> learner_id),
    CHECK (actual_end_utc > actual_start_utc),
    UNIQUE (tenant_id, token_digest_sha256),
    UNIQUE (tenant_id, reservation_id),
    FOREIGN KEY (tenant_id, reservation_id) REFERENCES rise_reservations(tenant_id, id),
    FOREIGN KEY (tenant_id, learner_id) REFERENCES users(tenant_id, id),
    FOREIGN KEY (tenant_id, supervisor_id) REFERENCES users(tenant_id, id)
);
CREATE INDEX IF NOT EXISTS idx_rise_proofs_tenant_res
    ON rise_execution_proofs(tenant_id, reservation_id);
CREATE UNIQUE INDEX IF NOT EXISTS uq_rise_proofs_tenant_reservation
    ON rise_execution_proofs(tenant_id, reservation_id);

-- Batch 8.1 parity: FAIR recruiter opportunity ownership scoping (NEW-07)
CREATE TABLE IF NOT EXISTS fair_opportunity_owners (
    id             BIGSERIAL PRIMARY KEY,
    tenant_id      BIGINT NOT NULL REFERENCES tenants(id),
    opportunity_id TEXT NOT NULL,
    recruiter_id   BIGINT NOT NULL,
    is_active      BOOLEAN NOT NULL DEFAULT TRUE,
    created_by     BIGINT NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, opportunity_id, recruiter_id),
    FOREIGN KEY (tenant_id, recruiter_id) REFERENCES users(tenant_id, id),
    FOREIGN KEY (tenant_id, created_by) REFERENCES users(tenant_id, id)
);
CREATE INDEX IF NOT EXISTS idx_fair_opp_owners_tenant_recruiter
    ON fair_opportunity_owners(tenant_id, recruiter_id, is_active);

CREATE TABLE IF NOT EXISTS engine_handoff_events (
    id                    BIGSERIAL PRIMARY KEY,
    tenant_id             BIGINT NOT NULL REFERENCES tenants(id),
    actor_id              BIGINT NOT NULL,
    handoff_id            TEXT NOT NULL,
    contract_version      TEXT NOT NULL,
    idempotency_key       TEXT NOT NULL,
    status                TEXT NOT NULL,
    payload_digest_sha256 TEXT NOT NULL,
    projection_json       JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, actor_id) REFERENCES users(tenant_id, id)
);
CREATE INDEX IF NOT EXISTS idx_handoff_events_tenant_hid
    ON engine_handoff_events(tenant_id, handoff_id, id);

DROP TRIGGER IF EXISTS trg_handoff_events_no_update ON engine_handoff_events;
CREATE TRIGGER trg_handoff_events_no_update BEFORE UPDATE ON engine_handoff_events
    FOR EACH ROW EXECUTE FUNCTION skillgraph.reject_audit_mutation();
DROP TRIGGER IF EXISTS trg_handoff_events_no_delete ON engine_handoff_events;
CREATE TRIGGER trg_handoff_events_no_delete BEFORE DELETE ON engine_handoff_events
    FOR EACH ROW EXECUTE FUNCTION skillgraph.reject_audit_mutation();

CREATE TABLE IF NOT EXISTS agent_invocations (
    id                   BIGSERIAL PRIMARY KEY,
    tenant_id            BIGINT NOT NULL REFERENCES tenants(id),
    actor_id             BIGINT NOT NULL,
    correlation_id       TEXT NOT NULL,
    agent_id             TEXT NOT NULL CHECK (agent_id IN ('A0','A1','A2','A3','A4','A5','A6','A7')),
    tuple_id             TEXT,
    purpose              TEXT NOT NULL,
    csm26_state          TEXT NOT NULL,
    fallback_used        BOOLEAN NOT NULL DEFAULT TRUE,
    input_digest_sha256  TEXT NOT NULL,
    output_digest_sha256 TEXT NOT NULL,
    model_id             TEXT NOT NULL,
    latency_ms           INTEGER NOT NULL DEFAULT 0,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, actor_id) REFERENCES users(tenant_id, id)
);
CREATE INDEX IF NOT EXISTS idx_agent_invocations_tenant_agent
    ON agent_invocations(tenant_id, agent_id, id);

DROP TRIGGER IF EXISTS trg_agent_invocations_no_update ON agent_invocations;
CREATE TRIGGER trg_agent_invocations_no_update BEFORE UPDATE ON agent_invocations
    FOR EACH ROW EXECUTE FUNCTION skillgraph.reject_audit_mutation();
DROP TRIGGER IF EXISTS trg_agent_invocations_no_delete ON agent_invocations;
CREATE TRIGGER trg_agent_invocations_no_delete BEFORE DELETE ON agent_invocations
    FOR EACH ROW EXECUTE FUNCTION skillgraph.reject_audit_mutation();

-- PostgreSQL self-review DB enforcement on mock_reviews matching SQLite trigger parity
CREATE OR REPLACE FUNCTION skillgraph.reject_mock_self_review()
RETURNS TRIGGER LANGUAGE plpgsql SET search_path = pg_catalog, skillgraph, pg_temp AS $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM skillgraph.mocks m
        WHERE m.id = NEW.mock_id AND m.tenant_id = NEW.tenant_id AND m.user_id = NEW.reviewer_id
    ) THEN
        RAISE EXCEPTION 'SELF_REVIEW_PROHIBITED';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_mock_reviews_no_self ON mock_reviews;
CREATE TRIGGER trg_mock_reviews_no_self BEFORE INSERT OR UPDATE ON mock_reviews
    FOR EACH ROW EXECUTE FUNCTION skillgraph.reject_mock_self_review();

-- Tenant helper function (fails closed on empty/malformed/non-positive app.current_tenant_id)
CREATE OR REPLACE FUNCTION skillgraph.current_tenant_id()
RETURNS BIGINT LANGUAGE sql STABLE SET search_path = pg_catalog, skillgraph, pg_temp AS $$
    SELECT CASE
        WHEN COALESCE(current_setting('app.current_tenant_id', true), '') ~ '^[1-9][0-9]*$'
        THEN current_setting('app.current_tenant_id', true)::BIGINT
        ELSE NULL
    END;
$$;

-- Least-privilege SECURITY DEFINER helpers for pre-auth lookup & global email uniqueness
CREATE OR REPLACE FUNCTION skillgraph.lookup_user_for_login(p_email TEXT)
RETURNS TABLE (
    id                    BIGINT,
    tenant_id             BIGINT,
    name                  TEXT,
    email                 TEXT,
    password_hash         TEXT,
    role                  TEXT,
    branch                TEXT,
    cgpa                  NUMERIC,
    backlogs              INTEGER,
    academic_verified     BOOLEAN,
    academic_verified_at  TIMESTAMPTZ,
    github_consent        BOOLEAN,
    share_with_recruiters BOOLEAN,
    is_active             BOOLEAN,
    failed_login_attempts INTEGER,
    locked_until          TIMESTAMPTZ,
    erased_at             TIMESTAMPTZ,
    tenant_status         TEXT
) LANGUAGE sql STABLE SECURITY DEFINER SET search_path = skillgraph, pg_temp AS $$
    SELECT u.id, u.tenant_id, u.name, u.email, u.password_hash, u.role, u.branch, u.cgpa, u.backlogs,
           u.academic_verified, u.academic_verified_at, u.github_consent, u.share_with_recruiters,
           u.is_active, u.failed_login_attempts, u.locked_until, u.erased_at, t.status AS tenant_status
    FROM skillgraph.users u
    JOIN skillgraph.tenants t ON t.id = u.tenant_id
    WHERE u.email = LOWER(TRIM(p_email))
    LIMIT 1;
$$;

CREATE OR REPLACE FUNCTION skillgraph.lookup_session_and_user(p_jti TEXT, p_user_id BIGINT)
RETURNS TABLE (
    jti                   TEXT,
    user_id               BIGINT,
    tenant_id             BIGINT,
    csrf_token            TEXT,
    expires_at            TIMESTAMPTZ,
    revoked_at            TIMESTAMPTZ,
    name                  TEXT,
    email                 TEXT,
    role                  TEXT,
    branch                TEXT,
    cgpa                  NUMERIC,
    backlogs              INTEGER,
    academic_verified     BOOLEAN,
    academic_verified_at  TIMESTAMPTZ,
    github_consent        BOOLEAN,
    share_with_recruiters BOOLEAN,
    is_active             BOOLEAN,
    erased_at             TIMESTAMPTZ,
    tenant_status         TEXT
) LANGUAGE sql STABLE SECURITY DEFINER SET search_path = skillgraph, pg_temp AS $$
    SELECT s.jti, s.user_id, s.tenant_id, s.csrf_token, s.expires_at, s.revoked_at,
           u.name, u.email, u.role, u.branch, u.cgpa, u.backlogs,
           u.academic_verified, u.academic_verified_at, u.github_consent, u.share_with_recruiters,
           u.is_active, u.erased_at, t.status AS tenant_status
    FROM skillgraph.sessions s
    JOIN skillgraph.users u ON u.id = s.user_id AND u.tenant_id = s.tenant_id
    JOIN skillgraph.tenants t ON t.id = u.tenant_id
    WHERE s.jti = p_jti AND s.user_id = p_user_id
    LIMIT 1;
$$;

CREATE OR REPLACE FUNCTION skillgraph.check_email_exists(p_email TEXT)
RETURNS BOOLEAN LANGUAGE sql STABLE SECURITY DEFINER SET search_path = skillgraph, pg_temp AS $$
    SELECT EXISTS (
        SELECT 1 FROM skillgraph.users WHERE email = LOWER(TRIM(p_email))
    );
$$;

-- Enable and FORCE Row-Level Security on every tenant-scoped table
DO $$
DECLARE
    tbl TEXT;
BEGIN
    FOREACH tbl IN ARRAY ARRAY[
        'users','student_profiles','sessions','claims','evidence','evidence_attachments',
        'jobs','applications','application_stage_transitions','placement_schedules','schedule_history',
        'placement_offers','offer_outcomes_audit','appeals','learning_progress',
        'learning_actions','learning_action_evidence','eligibility_decisions',
        'consent_history','mocks','mock_reviews','audit_events','idempotency_records',
        'reviewer_coi_declarations','student_experiences','mentor_assignments','workflow_escalations',
        'learning_recommendation_decisions','intelligence_snapshots',
        'ucev_cacg_nodes','ucev_cacg_edges','ucev_contradictions','care_plans','fair_evaluations',
        'fair_opportunity_owners',
        'rise_facilities','rise_reservations','rise_execution_proofs',
        'engine_handoff_events','agent_invocations'
    ]
    LOOP
        EXECUTE format('ALTER TABLE skillgraph.%I ENABLE ROW LEVEL SECURITY', tbl);
        EXECUTE format('ALTER TABLE skillgraph.%I FORCE ROW LEVEL SECURITY', tbl);
        EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON skillgraph.%I', tbl);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON skillgraph.%I '
            'USING (tenant_id = skillgraph.current_tenant_id()) '
            'WITH CHECK (tenant_id = skillgraph.current_tenant_id())',
            tbl
        );
    END LOOP;
END
$$;

-- Least-privilege grants to skillgraph_app
GRANT USAGE ON SCHEMA skillgraph TO skillgraph_app;
REVOKE ALL ON FUNCTION
    skillgraph.current_tenant_id(),
    skillgraph.lookup_user_for_login(TEXT),
    skillgraph.lookup_session_and_user(TEXT, BIGINT),
    skillgraph.check_email_exists(TEXT)
FROM PUBLIC;
GRANT EXECUTE ON FUNCTION
    skillgraph.current_tenant_id(),
    skillgraph.lookup_user_for_login(TEXT),
    skillgraph.lookup_session_and_user(TEXT, BIGINT),
    skillgraph.check_email_exists(TEXT)
TO skillgraph_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON
    tenants, users, student_profiles, sessions, claims, evidence, evidence_attachments,
    jobs, applications, placement_schedules, placement_offers, appeals,
    learning_progress, learning_actions, learning_action_evidence,
    consent_history, mocks, mock_reviews, idempotency_records, reviewer_coi_declarations,
    student_experiences, mentor_assignments, workflow_escalations,
    learning_recommendation_decisions,
    ucev_cacg_nodes, ucev_cacg_edges, ucev_contradictions, care_plans,
    fair_opportunity_owners,
    rise_facilities, rise_reservations, rise_execution_proofs,
    shared_rate_limit_counters
TO skillgraph_app;
GRANT SELECT, INSERT ON
    audit_events, platform_audit_events, security_failure_audit, eligibility_decisions,
    application_stage_transitions, schedule_history, offer_outcomes_audit,
    intelligence_snapshots, fair_evaluations, engine_handoff_events, agent_invocations
TO skillgraph_app;
REVOKE UPDATE, DELETE, TRUNCATE ON
    audit_events, platform_audit_events, security_failure_audit, eligibility_decisions,
    application_stage_transitions, schedule_history, offer_outcomes_audit,
    intelligence_snapshots, fair_evaluations, engine_handoff_events, agent_invocations
FROM skillgraph_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA skillgraph TO skillgraph_app;

COMMIT;
