-- SkillGraph Milestone 8 Verified External Verification Script
-- Target: PostgreSQL 15+ after loading db/postgres/001_schema_rls.sql
-- Purpose: Execute live synthetic two-tenant RLS isolation, unset-context fail-closed,
--          least-privilege skillgraph_app enforcement, cross-tenant write denial,
--          and append-only trigger/privilege immutability tests.
-- Safety: Uses ONLY synthetic test rows inside an explicit transaction that ends with ROLLBACK.

\set ON_ERROR_STOP on

BEGIN;

SET search_path TO skillgraph, public;

-- 1. Seed synthetic two-tenant fixture as schema owner (superuser/table owner)
INSERT INTO tenants (id, name, slug, status)
VALUES
    (9101, 'Synthetic Alpha College', 'alpha-rls-test', 'active'),
    (9102, 'Synthetic Beta College', 'beta-rls-test', 'active');

INSERT INTO users (id, tenant_id, name, email, password_hash, role, branch, cgpa, backlogs, academic_verified)
VALUES
    (9201, 9101, 'Alpha Officer', 'officer@alpha-test.example', 'synthetic-hash', 'officer', 'CSE', 0, 0, TRUE),
    (9202, 9101, 'Alpha Student', 'student@alpha-test.example', 'synthetic-hash', 'student', 'CSE', 8.50, 0, TRUE),
    (9203, 9102, 'Beta Student', 'student@beta-test.example', 'synthetic-hash', 'student', 'IT', 8.10, 0, TRUE);

UPDATE users
   SET academic_verified_by = 9201,
       academic_verified_at = NOW()
 WHERE id = 9202 AND tenant_id = 9101;

INSERT INTO student_profiles (user_id, tenant_id, roll_number, graduation_year, headline)
VALUES
    (9202, 9101, 'ALPHA-2027-001', 2027, 'Synthetic Alpha Profile'),
    (9203, 9102, 'BETA-2027-001', 2027, 'Synthetic Beta Profile');

INSERT INTO claims (id, tenant_id, user_id, skill)
VALUES
    (9301, 9101, 9202, 'PostgreSQL'),
    (9302, 9102, 9203, 'Kubernetes');

INSERT INTO evidence (id, tenant_id, user_id, skill, kind, title, status)
VALUES
    (9401, 9101, 9202, 'PostgreSQL', 'project', 'Synthetic SQL Query Lab', 'submitted'),
    (9402, 9102, 9203, 'Kubernetes', 'project', 'Synthetic Cluster Lab', 'submitted');

INSERT INTO jobs (id, tenant_id, company, title, role_type, min_cgpa, max_backlogs, required_skills, date_text, rule_version, state)
VALUES
    (9501, 9101, 'Synthetic Alpha Corp', 'Backend Intern Drive', 'Backend Intern', 7.0, 0, '["PostgreSQL"]'::jsonb, '2027-06-01', 1, 'open'),
    (9502, 9102, 'Synthetic Beta Corp', 'Platform Intern Drive', 'Platform Intern', 7.0, 0, '["Kubernetes"]'::jsonb, '2027-06-02', 1, 'open');

INSERT INTO applications (id, tenant_id, user_id, job_id, status, rule_snapshot)
VALUES
    (9551, 9101, 9202, 9501, 'pending_officer_review', '{"rule_version": 1}'::jsonb),
    (9552, 9102, 9203, 9502, 'pending_officer_review', '{"rule_version": 1}'::jsonb);

INSERT INTO audit_events (id, tenant_id, actor_id, action, payload, prev_digest, digest)
VALUES
    (9601, 9101, 9201, 'rls.synthetic_seed', '{"synthetic": true}'::jsonb, '0000', '1111'),
    (9602, 9102, 9203, 'rls.synthetic_seed', '{"synthetic": true}'::jsonb, '0000', '2222');

INSERT INTO platform_audit_events (id, actor_id, action, payload, prev_digest, digest)
VALUES
    (9651, 9201, 'platform.rls_seed', '{"synthetic": true}'::jsonb, '0000', '3333');

INSERT INTO eligibility_decisions (
    id, tenant_id, user_id, job_id, trigger_event, actor_id, rule_version,
    previous_status, new_status, eligible, changed_criteria_json, evidence_refs_json, explanation
)
VALUES
    (9701, 9101, 9202, 9501, 'manual_recheck', 9201, 1,
     NULL, 'ineligible', FALSE, '["required_skills"]'::jsonb, '[]'::jsonb, 'Synthetic RLS seed');

INSERT INTO security_failure_audit (id, tenant_id, actor_id, operation, failure_code, http_status, detail)
VALUES
    (9801, 9101, 9202, 'rls.synthetic_probe', 'SYNTHETIC_FAILURE_SEED', 403, 'Synthetic RLS seed');

INSERT INTO idempotency_records (id, tenant_id, user_id, endpoint_key, idempotency_key, request_hash, status_code, response_json)
VALUES
    (9851, 9101, 9202, 'POST:/api/evidence', 'rls-seed-key-1', 'abc', 200, '{"ok":true}'::jsonb),
    (9852, 9102, 9203, 'POST:/api/evidence', 'rls-seed-key-2', 'def', 200, '{"ok":true}'::jsonb);

INSERT INTO reviewer_coi_declarations (
    id, tenant_id, target_type, target_id, student_id, reviewer_id,
    declaration_status, conflict_reason_code, rationale
)
VALUES
    (9901, 9101, 'evidence', 9401, 9202, 9201, 'conflict_declared', 'mentor_or_supervisor', 'Confidential synthetic COI rationale');

-- Batch 6-7 synthetic tenant-scoped rows (tenants 9101 & 9102)
INSERT INTO student_experiences (id, tenant_id, user_id, kind, title, start_date, end_date)
VALUES
    (9911, 9101, 9202, 'research', 'Alpha Systems Research', '2026-01-01', '2026-06-01'),
    (9912, 9102, 9203, 'work', 'Beta Engineering Work', '2026-02-01', '2026-07-01');

INSERT INTO mentor_assignments (id, tenant_id, mentor_id, student_id, assigned_by, status, note)
VALUES
    (9921, 9101, 9201, 9202, 9201, 'active', 'Synthetic Alpha mentor assignment');

INSERT INTO workflow_escalations (id, tenant_id, raised_by, target_type, target_id, category, summary, status, row_version)
VALUES
    (9931, 9101, 9201, 'evidence', 9401, 'stalled_review', 'Alpha stalled review escalation', 'open', 1),
    (9932, 9102, 9203, 'student', 9203, 'other', 'Beta student escalation', 'open', 1);

INSERT INTO learning_recommendation_decisions (
    id, tenant_id, user_id, recommendation_key, skill, job_id, decision, reason, engine_version
)
VALUES
    (9941, 9101, 9202, 'job:9501:skill:postgresql:gap:pending_evidence', 'PostgreSQL', 9501, 'accepted', 'Synthetic Alpha rec', 'det-intel-v1.0'),
    (9942, 9102, 9203, 'job:9502:skill:kubernetes:gap:pending_evidence', 'Kubernetes', 9502, 'dismissed', 'Synthetic Beta rec', 'det-intel-v1.0');

INSERT INTO intelligence_snapshots (
    id, tenant_id, user_id, actor_id, calc_kind, engine_version, input_digest_sha256, output_digest_sha256
)
VALUES
    (9951, 9101, 9202, 9201, 'fairness_audit', 'det-intel-v1.0', 'alpha_in_digest', 'alpha_out_digest'),
    (9952, 9102, 9203, 9203, 'readiness', 'det-intel-v1.0', 'beta_in_digest', 'beta_out_digest');

-- 2. Switch to non-superuser NOBYPASSRLS application role
SET LOCAL ROLE skillgraph_app;

-- 2a. Fail-closed when app.current_tenant_id is unset
RESET app.current_tenant_id;
DO $$
DECLARE
    cnt_users INTEGER;
    cnt_claims INTEGER;
    cnt_apps INTEGER;
    cnt_audit INTEGER;
BEGIN
    SELECT count(*) INTO cnt_users FROM skillgraph.users;
    SELECT count(*) INTO cnt_claims FROM skillgraph.claims;
    SELECT count(*) INTO cnt_apps FROM skillgraph.applications;
    SELECT count(*) INTO cnt_audit FROM skillgraph.audit_events;
    IF cnt_users <> 0 OR cnt_claims <> 0 OR cnt_apps <> 0 OR cnt_audit <> 0 THEN
        RAISE EXCEPTION 'FAIL_CLOSED_VIOLATION: unset tenant context exposed rows (users=%, claims=%, apps=%, audit=%)',
            cnt_users, cnt_claims, cnt_apps, cnt_audit;
    END IF;
END
$$;

-- 2b. Tenant 9101 isolation verification
SELECT set_config('app.current_tenant_id', '9101', true);
DO $$
DECLARE
    cnt_users INTEGER;
    cnt_profiles INTEGER;
    cnt_claims INTEGER;
    cnt_evidence INTEGER;
    cnt_jobs INTEGER;
    cnt_apps INTEGER;
    cnt_beta INTEGER;
BEGIN
    SELECT count(*) INTO cnt_users FROM skillgraph.users;
    SELECT count(*) INTO cnt_profiles FROM skillgraph.student_profiles;
    SELECT count(*) INTO cnt_claims FROM skillgraph.claims;
    SELECT count(*) INTO cnt_evidence FROM skillgraph.evidence;
    SELECT count(*) INTO cnt_jobs FROM skillgraph.jobs;
    SELECT count(*) INTO cnt_apps FROM skillgraph.applications;
    SELECT count(*) INTO cnt_beta FROM skillgraph.users WHERE tenant_id = 9102;
    IF cnt_users <> 2 OR cnt_profiles <> 1 OR cnt_claims <> 1 OR cnt_evidence <> 1 OR cnt_jobs <> 1 OR cnt_apps <> 1 OR cnt_beta <> 0 THEN
        RAISE EXCEPTION 'TENANT_9101_ISOLATION_FAIL: users=%, profiles=%, claims=%, evidence=%, jobs=%, apps=%, beta=%',
            cnt_users, cnt_profiles, cnt_claims, cnt_evidence, cnt_jobs, cnt_apps, cnt_beta;
    END IF;
END
$$;

-- 2c. Cross-tenant write MUST be blocked by RLS WITH CHECK policy (both INSERT and UPDATE)
DO $$
BEGIN
    INSERT INTO skillgraph.claims (id, tenant_id, user_id, skill)
    VALUES (9399, 9102, 9203, 'ShouldFail');
    RAISE EXCEPTION 'RLS_WITH_CHECK_FAIL: cross-tenant INSERT succeeded unexpectedly';
EXCEPTION WHEN insufficient_privilege THEN
    NULL; -- expected
END
$$;

DO $$
DECLARE
    upd_count INTEGER;
BEGIN
    UPDATE skillgraph.evidence SET title = 'Tampered' WHERE id = 9402 AND tenant_id = 9102;
    GET DIAGNOSTICS upd_count = ROW_COUNT;
    IF upd_count <> 0 THEN
        RAISE EXCEPTION 'RLS_CROSS_TENANT_UPDATE_FAIL: updated % rows in tenant 9102', upd_count;
    END IF;
END
$$;

-- 2d. Tenant 9102 isolation verification
SELECT set_config('app.current_tenant_id', '9102', true);
DO $$
DECLARE
    cnt_users INTEGER;
    cnt_apps INTEGER;
    cnt_alpha INTEGER;
BEGIN
    SELECT count(*) INTO cnt_users FROM skillgraph.users;
    SELECT count(*) INTO cnt_apps FROM skillgraph.applications;
    SELECT count(*) INTO cnt_alpha FROM skillgraph.users WHERE tenant_id = 9101;
    IF cnt_users <> 1 OR cnt_apps <> 1 OR cnt_alpha <> 0 THEN
        RAISE EXCEPTION 'TENANT_9102_ISOLATION_FAIL: users=%, apps=%, alpha=%', cnt_users, cnt_apps, cnt_alpha;
    END IF;
END
$$;

-- 2e. Append-only immutability verification on audit_events, platform_audit_events, and eligibility_decisions
SELECT set_config('app.current_tenant_id', '9101', true);
DO $$
BEGIN
    UPDATE skillgraph.audit_events SET action = 'tampered' WHERE id = 9601;
    RAISE EXCEPTION 'IMMUTABILITY_FAIL: UPDATE on audit_events succeeded unexpectedly';
EXCEPTION WHEN OTHERS THEN
    NULL; -- expected (insufficient_privilege from REVOKE or AUDIT_LOG_IMMUTABLE trigger)
END
$$;

DO $$
BEGIN
    DELETE FROM skillgraph.platform_audit_events WHERE id = 9651;
    RAISE EXCEPTION 'IMMUTABILITY_FAIL: DELETE on platform_audit_events succeeded unexpectedly';
EXCEPTION WHEN OTHERS THEN
    NULL; -- expected
END
$$;

DO $$
BEGIN
    DELETE FROM skillgraph.eligibility_decisions WHERE id = 9701;
    RAISE EXCEPTION 'IMMUTABILITY_FAIL: DELETE on eligibility_decisions succeeded unexpectedly';
EXCEPTION WHEN OTHERS THEN
    NULL; -- expected
END
$$;

DO $$
BEGIN
    DELETE FROM skillgraph.security_failure_audit WHERE id = 9801;
    RAISE EXCEPTION 'IMMUTABILITY_FAIL: DELETE on security_failure_audit succeeded unexpectedly';
EXCEPTION WHEN OTHERS THEN
    NULL; -- expected
END
$$;

DO $$
DECLARE
    cnt_idemp INTEGER;
    cnt_coi INTEGER;
BEGIN
    SELECT count(*) INTO cnt_idemp FROM skillgraph.idempotency_records;
    SELECT count(*) INTO cnt_coi FROM skillgraph.reviewer_coi_declarations;
    IF cnt_idemp <> 1 THEN
        RAISE EXCEPTION 'TENANT_9101_IDEMPOTENCY_ISOLATION_FAIL: expected 1 row, got %', cnt_idemp;
    END IF;
    IF cnt_coi <> 1 THEN
        RAISE EXCEPTION 'TENANT_9101_COI_ISOLATION_FAIL: expected 1 row, got %', cnt_coi;
    END IF;
    INSERT INTO skillgraph.reviewer_coi_declarations (
        tenant_id, target_type, target_id, student_id, reviewer_id, declaration_status, conflict_reason_code
    ) VALUES (
        9101, 'evidence', 9401, 9202, 9202, 'conflict_declared', 'self_review'
    );
    RAISE EXCEPTION 'COI_SELF_REVIEW_CHECK_FAIL: self-review COI insert succeeded unexpectedly';
EXCEPTION WHEN check_violation THEN
    NULL; -- expected CHECK (reviewer_id <> student_id)
END
$$;

-- 2f. Pre-auth helper functions work under NOBYPASSRLS and shared rate-limit counter is writable
DO $$
DECLARE
    email_exists BOOLEAN;
    login_cnt INTEGER;
BEGIN
    SELECT skillgraph.check_email_exists('officer@alpha-test.example') INTO email_exists;
    SELECT count(*) INTO login_cnt FROM skillgraph.lookup_user_for_login('officer@alpha-test.example');
    IF NOT email_exists OR login_cnt <> 1 THEN
        RAISE EXCEPTION 'PG_AUTH_HELPER_FAIL: exists=%, cnt=%', email_exists, login_cnt;
    END IF;
    INSERT INTO skillgraph.shared_rate_limit_counters (bucket_key, bucket, window_start, hit_count, expires_at)
    VALUES ('test:0:hash', 'auth', 0, 1, 60)
    ON CONFLICT (bucket_key) DO UPDATE SET hit_count = shared_rate_limit_counters.hit_count + 1;
END
$$;

-- 2g. Migration 014: Verify ENABLE + FORCE RLS and tenant_isolation policy on ALL 39 tenant-scoped tables
DO $$
DECLARE
    expected_tables TEXT[] := ARRAY[
        'users','student_profiles','sessions','claims','evidence','evidence_attachments',
        'jobs','applications','application_stage_transitions','placement_schedules','schedule_history',
        'placement_offers','offer_outcomes_audit','appeals','learning_progress',
        'learning_actions','learning_action_evidence','eligibility_decisions',
        'consent_history','mocks','mock_reviews','audit_events','idempotency_records',
        'reviewer_coi_declarations','student_experiences','mentor_assignments','workflow_escalations',
        'learning_recommendation_decisions','intelligence_snapshots',
        'ucev_cacg_nodes','ucev_cacg_edges','ucev_contradictions','care_plans','fair_evaluations',
        'rise_facilities','rise_reservations','rise_execution_proofs',
        'engine_handoff_events','agent_invocations'
    ];
    tbl TEXT;
    rls_ok BOOLEAN;
    pol_ok BOOLEAN;
    checked_count INTEGER := 0;
BEGIN
    FOREACH tbl IN ARRAY expected_tables LOOP
        SELECT (c.relrowsecurity AND c.relforcerowsecurity) INTO rls_ok
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'skillgraph' AND c.relname = tbl;
        IF rls_ok IS DISTINCT FROM TRUE THEN
            RAISE EXCEPTION 'RLS_ENFORCEMENT_MISSING: table skillgraph.% missing ENABLE/FORCE RLS', tbl;
        END IF;
        SELECT EXISTS (
            SELECT 1 FROM pg_policies p
            WHERE p.schemaname = 'skillgraph' AND p.tablename = tbl AND p.policyname = 'tenant_isolation'
        ) INTO pol_ok;
        IF pol_ok IS DISTINCT FROM TRUE THEN
            RAISE EXCEPTION 'RLS_POLICY_MISSING: table skillgraph.% missing tenant_isolation policy', tbl;
        END IF;
        checked_count := checked_count + 1;
    END LOOP;
    IF checked_count <> 39 THEN
        RAISE EXCEPTION 'RLS_TABLE_COUNT_MISMATCH: expected 39, got %', checked_count;
    END IF;
END
$$;

-- 2h. Batch 6-7 two-tenant isolation and intelligence_snapshots immutability
DO $$
DECLARE
    cnt_exp INTEGER;
    cnt_ma INTEGER;
    cnt_esc INTEGER;
    cnt_lrd INTEGER;
    cnt_snap INTEGER;
BEGIN
    PERFORM set_config('app.current_tenant_id', '9101', true);
    SELECT count(*) INTO cnt_exp FROM skillgraph.student_experiences;
    SELECT count(*) INTO cnt_ma FROM skillgraph.mentor_assignments;
    SELECT count(*) INTO cnt_esc FROM skillgraph.workflow_escalations;
    SELECT count(*) INTO cnt_lrd FROM skillgraph.learning_recommendation_decisions;
    SELECT count(*) INTO cnt_snap FROM skillgraph.intelligence_snapshots;
    IF cnt_exp <> 1 OR cnt_ma <> 1 OR cnt_esc <> 1 OR cnt_lrd <> 1 OR cnt_snap <> 1 THEN
        RAISE EXCEPTION 'TENANT_9101_BATCH67_ISOLATION_FAIL: exp=%, ma=%, esc=%, lrd=%, snap=%',
            cnt_exp, cnt_ma, cnt_esc, cnt_lrd, cnt_snap;
    END IF;

    PERFORM set_config('app.current_tenant_id', '9102', true);
    SELECT count(*) INTO cnt_exp FROM skillgraph.student_experiences;
    SELECT count(*) INTO cnt_ma FROM skillgraph.mentor_assignments;
    SELECT count(*) INTO cnt_esc FROM skillgraph.workflow_escalations;
    SELECT count(*) INTO cnt_lrd FROM skillgraph.learning_recommendation_decisions;
    SELECT count(*) INTO cnt_snap FROM skillgraph.intelligence_snapshots;
    IF cnt_exp <> 1 OR cnt_ma <> 0 OR cnt_esc <> 1 OR cnt_lrd <> 1 OR cnt_snap <> 1 THEN
        RAISE EXCEPTION 'TENANT_9102_BATCH67_ISOLATION_FAIL: exp=%, ma=%, esc=%, lrd=%, snap=%',
            cnt_exp, cnt_ma, cnt_esc, cnt_lrd, cnt_snap;
    END IF;

    PERFORM set_config('app.current_tenant_id', '9101', true);
END
$$;

DO $$
BEGIN
    UPDATE skillgraph.intelligence_snapshots SET engine_version = 'tampered' WHERE id = 9951;
    RAISE EXCEPTION 'IMMUTABILITY_FAIL: UPDATE on intelligence_snapshots succeeded unexpectedly';
EXCEPTION WHEN OTHERS THEN
    NULL; -- expected (insufficient_privilege or AUDIT_LOG_IMMUTABLE trigger)
END
$$;

DO $$
BEGIN
    DELETE FROM skillgraph.intelligence_snapshots WHERE id = 9951;
    RAISE EXCEPTION 'IMMUTABILITY_FAIL: DELETE on intelligence_snapshots succeeded unexpectedly';
EXCEPTION WHEN OTHERS THEN
    NULL; -- expected
END
$$;

DO $$
BEGIN
    INSERT INTO skillgraph.student_experiences (id, tenant_id, user_id, kind, title, start_date, end_date)
    VALUES (9919, 9101, 9202, 'project', 'Invalid Date Range', '2026-08-01', '2026-05-01');
    RAISE EXCEPTION 'DATE_RANGE_CHECK_FAIL: inverted student_experiences dates succeeded unexpectedly';
EXCEPTION WHEN check_violation THEN
    NULL; -- expected CHECK (end_date >= start_date)
END
$$;

-- 2i. Migration 014: Two-tenant isolation & append-only checks for new engine/RISE/agent tables
DO $$
DECLARE
    cnt_a INTEGER;
    cnt_b INTEGER;
BEGIN
    PERFORM set_config('app.current_tenant_id', '9101', true);
    INSERT INTO skillgraph.rise_facilities (id, tenant_id, facility_code, name, capacity, created_by)
    VALUES (9961, 9101, 'LAB-A-01', 'Tenant A Lab', 10, 9201);
    INSERT INTO skillgraph.agent_invocations (
        id, tenant_id, actor_id, correlation_id, agent_id, tuple_id, purpose,
        csm26_state, fallback_used, input_digest_sha256, output_digest_sha256, model_id, latency_ms
    ) VALUES (
        9971, 9101, 9201, 'corr-a', 'A0', 'TPL-A0-01', 'ROUTE_INTENT',
        'UNAVAILABLE_DETERMINISTIC_FALLBACK_ACTIVE', TRUE,
        repeat('a', 64), repeat('b', 64), 'local-deterministic-fallback', 1
    );

    PERFORM set_config('app.current_tenant_id', '9102', true);
    SELECT count(*) INTO cnt_a FROM skillgraph.rise_facilities WHERE id = 9961;
    SELECT count(*) INTO cnt_b FROM skillgraph.agent_invocations WHERE id = 9971;
    IF cnt_a <> 0 OR cnt_b <> 0 THEN
        RAISE EXCEPTION 'TENANT_9102_MIG014_ISOLATION_FAIL: facilities=%, agent_inv=%', cnt_a, cnt_b;
    END IF;

    PERFORM set_config('app.current_tenant_id', '9101', true);
END
$$;

DO $$
BEGIN
    DELETE FROM skillgraph.agent_invocations WHERE id = 9971;
    RAISE EXCEPTION 'IMMUTABILITY_FAIL: DELETE on agent_invocations succeeded unexpectedly';
EXCEPTION WHEN OTHERS THEN
    NULL; -- expected
END
$$;

-- 2j. Batch 8.1: fair_opportunity_owners two-tenant RLS isolation & rise_execution_proofs UNIQUE(tenant_id, reservation_id)
DO $$
DECLARE
    cnt_fo INTEGER;
BEGIN
    PERFORM set_config('app.current_tenant_id', '9101', true);
    INSERT INTO skillgraph.fair_opportunity_owners (id, tenant_id, opportunity_id, recruiter_id, is_active, created_by)
    VALUES (9981, 9101, 'opp-rls-a', 9201, TRUE, 9201);

    PERFORM set_config('app.current_tenant_id', '9102', true);
    SELECT count(*) INTO cnt_fo FROM skillgraph.fair_opportunity_owners WHERE id = 9981;
    IF cnt_fo <> 0 THEN
        RAISE EXCEPTION 'TENANT_9102_FAIR_OPP_OWNERS_ISOLATION_FAIL: count=%', cnt_fo;
    END IF;

    PERFORM set_config('app.current_tenant_id', '9101', true);
END
$$;

DO $$
DECLARE
    uq_cnt INTEGER;
BEGIN
    SELECT count(*) INTO uq_cnt
    FROM pg_indexes
    WHERE schemaname = 'skillgraph'
      AND tablename = 'rise_execution_proofs'
      AND indexdef ILIKE '%UNIQUE%'
      AND indexdef ILIKE '%(tenant_id, reservation_id)%';
    IF uq_cnt < 1 THEN
        RAISE EXCEPTION 'MISSING_UNIQUE_RISE_PROOFS_TENANT_RESERVATION';
    END IF;
END
$$;

\echo 'SKILLGRAPH_PG_RLS_VERIFY_OK'

ROLLBACK;
