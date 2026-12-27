# SkillGraph — External Verification Execution Results

**Executed On:** `2026-12-27` UTC (`2026-12-28` IST) on macOS Apple Silicon host with Docker Desktop `29.9.3` & Google Chrome `159.0.8154.113`  
**Fixtures Used:** 100% synthetic test records only (`₹0` spend, zero external paid AI APIs)  
**Machine-Readable Evidence:** [`RELEASE_GATE_EVIDENCE.json`](./RELEASE_GATE_EVIDENCE.json)

---

## 1. Dependency Security Scan (`pip-audit`) — `PASS`
- **Command:** `docker run --rm -v "$PWD/requirements.lock:/tmp/requirements.lock:ro" python:3.14-slim sh -c "python -m venv /tmp/pv && /tmp/pv/bin/pip install --no-cache-dir -q pip-audit && /tmp/pv/bin/pip-audit -r /tmp/requirements.lock --format json"`
- **Timestamp:** `2026-12-27T20:41:42Z`
- **Outcome:** Exit code `0` — `No known vulnerabilities found`. `21` dependencies reported cleanly in `--format json` with `"vulns": []` (plus `packaging==26.4` in `requirements.lock` verified offline via `generate_sbom.py --check`, `22/22` parity).
- **Direct & Transitive Upgrades Needed:** None (`fixes: []`). Lockfile preserved unchanged.

## 2. Live PostgreSQL 16.16 DDL Migration & Two-Tenant RLS Verification — `PASS`
- **Server:** `postgres:16-alpine` (`PostgreSQL 16.16 on aarch64-unknown-linux-musl`), ephemeral loopback container `--rm` (no public port published).
- **Timestamp:** `2026-12-27T20:39:00Z`
- **Execution Sequence:**
  1. Applied [`db/postgres/001_schema_rls.sql`](../db/postgres/001_schema_rls.sql) (`ON_ERROR_STOP=1`): `24` tables created (`tenants`, `users`, `student_profiles`, `sessions`, `claims`, `evidence`, `evidence_attachments`, `jobs`, `applications`, `application_stage_transitions`, `placement_schedules`, `schedule_history`, `placement_offers`, `offer_outcomes_audit`, `appeals`, `learning_progress`, `learning_actions`, `learning_action_evidence`, `eligibility_decisions`, `consent_history`, `mocks`, `mock_reviews`, `audit_events`, `platform_audit_events`).
  2. Verified `pg_tables`: all `22` tenant-scoped tables report `rowsecurity = t` (`ENABLE` + `FORCE ROW LEVEL SECURITY`).
  3. Applied [`scripts/verify_postgres_rls.sql`](../scripts/verify_postgres_rls.sql) inside `BEGIN; ... ROLLBACK;` after fixing defect `M8-DEF-01`:
     - Seeded synthetic Tenants `9101` (`alpha-rls-test`) & `9102` (`beta-rls-test`) as table owner.
     - Switched to `SET LOCAL ROLE skillgraph_app` (`NOINHERIT LOGIN NOSUPERUSER NOBYPASSRLS`).
     - Verified unset `app.current_tenant_id` (`RESET`) exposes `0` rows (`FAIL_CLOSED_VIOLATION` absent).
     - Verified Tenant `9101` sees only its own `2` users, `1` profile, `1` claim, `1` evidence, `1` job, `1` application (`0` Tenant `9102` rows); cross-tenant `INSERT` raised `insufficient_privilege` under `WITH CHECK`; cross-tenant `UPDATE` modified `0` rows.
     - Verified Tenant `9102` sees only its own rows (`0` Tenant `9101` rows).
     - Verified `UPDATE` on `audit_events` and `DELETE` on `platform_audit_events` & `eligibility_decisions` failed cleanly.
     - Output `SKILLGRAPH_PG_RLS_VERIFY_OK` and rolled back synthetic data cleanly.

## 3. Hardened Docker Build & Runtime Verification — `PASS`
- **Image Build:** `docker build -t skillgraph:m8-verify .` succeeded (`12/12` steps, `sha256:69e9aadcde527a173fac395f2c3a3db4bea4099854cf93b33718c1b37e93c561`, `254,843,508` bytes), then removed cleanly after test cleanup (`docker rmi skillgraph:m8-verify`).
- **Timestamp:** `2026-12-27T20:43:00Z`
- **Checks Executed & Observed:**
  - Non-root runtime identity: `uid=10001(skillgraph) gid=10001(skillgraph)`.
  - Production fail-closed check (no `SKILLGRAPH_SIGNING_KEY`): exited non-zero with `RuntimeError: Production startup blocked: SKILLGRAPH_SIGNING_KEY must be set, at least 32 characters long, and not a placeholder.`
  - Immutable FS failure behavior confirmed: running `--read-only` without mounting writable `/data` exited rather than silently writing outside `/data`.
  - Hardened runtime (`--read-only --tmpfs /tmp --cap-drop=ALL --security-opt no-new-privileges:true -v <vol>:/data -p 127.0.0.1:18080:8000`):
    - `/api/health`: `200`, `{"status":"ok","prototype":false,"environment":"production","ai_model_in_use":false,"agents_implemented":false,"ai_status":"disabled_not_implemented"}`.
    - `/api/health/ready`: `200`, `{"ready":true,"checks":{"database":"ok","schema_version":7,"migrations_current":true,"upload_storage":"ok","ai_agents":"disabled_not_implemented"}}`.
    - `POST /api/auth/register` with valid payload: `403` (self-registration disabled by default in production); `{}` returned `422` validation error.
    - Host binding: `8000/tcp -> 127.0.0.1:18080` (zero `postgres:5432` port published).
    - Graceful stop (`docker stop -t 15`): completed in `0.351s`.
    - Volume restart persistence: second read-only container mounted same volume -> `/api/health/ready` returned `200`, `schema_migrations = [1, 2, 3, 4, 5, 6, 7]`.

## 4. Real-Browser E2E & Automated WCAG 2.2 AA Verification — `PASS` (Automated Only)
- **Browser:** `/Applications/Google Chrome.app/Contents/MacOS/Google Chrome` (`Google Chrome 159.0.8154.113`, headless via CDP) driven by [`scripts/verify_browser_e2e.mjs`](../scripts/verify_browser_e2e.mjs) against isolated localhost Uvicorn (`SKILLGRAPH_ENV=development`, synthetic demo DB).
- **Timestamp:** `2026-12-27T20:45:07.168Z`
- **Functional E2E Journeys Verified:**
  - Student login (`rahul@northstar.demo`), navigation across Overview, Skill Passport (SQL evidence submission), Opportunities, Skill-gap closure, Placement hub, and Logout -> return to sign-in.
  - Officer login (`officer@northstar.demo`), Overview, Evidence reviews queue, Drives & rules, Applications & appeals, and Logout.
  - Recruiter login (`recruiter@northstar.demo`), Verified candidates page -> `0` occurrences of `internal_notes`, `compensation_summary`, `verified_by`, or officer email in DOM.
  - Security & error states: `localStorage.length === 0`, `sessionStorage.length === 0`, `0` console errors, `0` uncaught JS exceptions, `0` 5xx responses, invalid login announces `"Invalid login"` in `#toast[role="status"][aria-live="polite"]`.
  - Keyboard skip link verified: focus moves from `.skip-link` to `<MAIN>` (`tabindex="-1"`).
- **Automated WCAG 2.2 AA Metrics (`12` views checked: 11 desktop `1440x900` + 1 mobile `390x844`):**
  - Unlabeled visible controls (`input`/`select`/`textarea`/`button`): `0` across all `12` views (`288` control inspections total).
  - Target size < `24x24` px: `0`.
  - Horizontal overflow (`scrollWidth - innerWidth > 2px`): `0` (`overflowPx = 0` at both `1440x900` and `390x844`).
  - Computed-style WCAG contrast violations (< `4.5:1` normal / < `3.0:1` large text): `0`.
- **Important Honesty Limitation:** Automated Chrome DOM/computed-contrast checks pass, **not** manual assistive-technology testing. VoiceOver/NVDA/Orca screen-reader & full manual WCAG 2.2 AA review remains `PENDING_EXTERNAL_REVIEW`.
