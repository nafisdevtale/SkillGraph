# SkillGraph — Final Production Readiness & Closure Report

**Date:** `2026-12-28`  
**Author (repo commit `be117ca`):** Nafis Devtale  
**Incremental Cost:** INR 0  
**Mandatory External AI APIs:** 0 (autonomous AI agents remain disabled / not implemented)

## Formal Gate Decisions (Post-Milestone 6 Release Candidate)
*(Superseded / extended by Milestone 7–9 Final Assurance & Handover Governance in [`MILESTONE9_FINAL_ASSURANCE_REPORT.md`](./MILESTONE9_FINAL_ASSURANCE_REPORT.md), [`FINAL_RELEASE_GATE_MATRIX.json`](./FINAL_RELEASE_GATE_MATRIX.json), [`REQUIREMENT_IMPLEMENTATION_TRACEABILITY.md`](./REQUIREMENT_IMPLEMENTATION_TRACEABILITY.md), and [`FINAL_HANDOVER_CHECKLIST.md`](./FINAL_HANDOVER_CHECKLIST.md), where all 4 release scopes — Local Dev `GO`, Local RC `GO`, Institutional Pilot `NO-GO`, Public Production `NO-GO` — are enforced across `83` tests.)*
- **A. RESEARCH CLOSURE:** **`COMPLETE WITH EXTERNAL VALIDATION REQUIRED`**
- **B. LOCAL RELEASE CANDIDATE (SYNTHETIC ONLY):** **`CONDITIONAL GO`** (72/72 automated tests, full 17-step synthetic institutional rehearsal, failure/recovery rehearsal, hardened container configs)
- **C. LIVE PRODUCTION / INSTITUTIONAL PILOT AUTHORIZATION:** **`NO-GO`** (prohibited while mandatory institutional authorization, DPDP minor/guardian legal review, live CVE scan, real-browser WCAG 2.2 audit, and hosting/TLS/backup/CERT-In controls remain unverified)

## Evidence-Based Production-Gate Matrix (Post-Milestone 6)

Statuses used strictly: `VERIFIED` · `FAILED` · `NOT RUN` · `BLOCKED` · `DECISION REQUIRED`

### 1. Local Implementation & Deployment Config Verification
| Check | Status | Evidence |
|---|---|---|
| Milestones 1–4 core workflows implemented (`app/main.py`, `app/migrations.py`, `web/app.js`) | `VERIFIED` | `93` FastAPI routes; `35` forms & `28` actions matched with `0` unhandled |
| Milestone 5 defects `M5-DEF-01`..`M5-DEF-09` remediated | `VERIFIED` | Fail-closed skill levels, auto-cancel schedules, clearable drive rules, offer deadline & withdrawal sync, active-stage drift, `0o600`/`0o700` backup perms, PG DDL parity, skip link/focus/confirmations, log redaction |
| Milestone 6 deployment hardening (`app/config.py`, `app/main.py`, `Dockerfile`, `docker-compose.yml`, `.env.example`, `docs/DEPLOYMENT_AND_OPERATIONS.md`) | `VERIFIED` | `SKILLGRAPH_COOKIE_SECURE=true` enforced in prod, `SKILLGRAPH_ALLOW_SELF_REGISTRATION=false` default in prod (`403` on `/api/auth/register`, `[]` on `/api/public/tenants`), `cap_drop: ALL`, `no-new-privileges`, `read_only: true`, `chmod 700 /data /data/uploads`, `--timeout-graceful-shutdown 15`, `--forwarded-allow-ips 127.0.0.1`, safe `.env.example` defaults, no host port `5432` exposed |
| Zero AI agents / zero mandatory paid external AI APIs | `VERIFIED` | `ai_model_in_use: false`, `agents_implemented: false`, INR 0 expenditure |
| Competency rubric-to-level equivalence contract (`proficient` / `advanced`) | `DECISION REQUIRED` | Currently fails closed (`unknown_pending_verification`); requires approved human rubric-to-level mapping before enabling level-based matching |

### 2. Automated Test & Rehearsal Verification
| Check | Status | Evidence |
|---|---|---|
| Full pytest suite across Milestones 1–6 | `VERIFIED` | `72 passed, 0 failed, 1 warning in 13.83s` (`14` workflows + `24` readiness/regression + `7` M1 + `7` M2 + `6` M3 + `4` M4 + `7` M5 + `3` M6) |
| 17-step synthetic institutional pilot rehearsal (`SKILLGRAPH_ENV=production`, zero demo seed) | `VERIFIED` | `test_complete_17_step_synthetic_institutional_pilot_rehearsal`: empty DB -> tenant -> users -> profile -> academic verify -> drive -> reject -> gap -> learning action -> resubmit/verify -> eligibility -> apply/snapshot -> stage/internal note -> schedule/ack -> offer/accept -> outcome verify -> audit verify -> recruiter privacy -> export/erasure |
| Failure & recovery rehearsal (isolated temp copies) | `VERIFIED` | `test_failure_and_recovery_rehearsal`: prod config fail-closed, corrupt DB startup fail-closed + runtime `/api/health/ready` `503`, restart persistence, interrupted migration safety, rejected disguised executable upload cleanup |
| Adversarial auth, revoked session, CSRF, wrong-role & cross-tenant matrix | `VERIFIED` | Covered in `tests/test_milestone5_hardening_and_adversarial.py` & `tests/test_production_readiness.py` |
| Erasure & data export integrity (including M3/M4 redaction) | `VERIFIED` | Verified locally across M2–M6 tests |

### 3. Database and PostgreSQL / RLS Verification
| Check | Status | Evidence |
|---|---|---|
| SQLite migrations `001`–`007` fresh install, legacy v1 upgrade & idempotency | `VERIFIED` | `schema_migrations=7`, `pending=[]`, `PRAGMA integrity_check=['ok']`, `foreign_key_errors=0`, `53` active triggers |
| Persistent SQLite backups & restore round-trip drill | `VERIFIED` | 5 backups preserved in `./backups/`; latest `backups/skillgraph-20261227T201924Z.db` (`327,680` B, mode `0o600`, SHA-256 `2bd8d5b25a69415769ceece6aa91481de1573ae60c10f9336a6375bd3f004d5b`, `meta_sha256_match: true`); restore drill passed (`integrity_check=['ok']`, `fk_errors=0`) |
| SQLite v7 vs PostgreSQL DDL static parity (`tables`, `columns`, `indexes`, `to_stage CHECK`) | `VERIFIED` | Tested in `test_sqlite_vs_postgres_ddl_parity` |
| Live PostgreSQL 15+ migration execution & RLS isolation test | `BLOCKED` | `psql`, `initdb`, `postgres`, `docker`, `podman`, `colima` are not installed locally |

### 4. Browser, Container & Accessibility Verification
| Check | Status | Evidence |
|---|---|---|
| JS syntax (`node --check web/app.js`), route parity & unsafe-storage scan | `VERIFIED` | Exit `0`; every `api(...)` call matches a FastAPI route; `localStorage`/`sessionStorage`/`Authorization` absent |
| Source-level a11y hooks (`lang`, `viewport`, `aria-live`, `nav`, `.skip-link`, `:focus-visible`, `.alert.error`, `confirm()`) | `VERIFIED` | Static source inspection only (NOT WCAG conformance proof) |
| Live browser E2E & assistive-technology WCAG 2.2 audit | `BLOCKED` | `playwright`, `google-chrome`, `chromium`, `firefox` are not installed locally |
| Docker image build & container startup test | `BLOCKED` | `docker`, `podman`, and `colima` are not installed locally |

### 5. Dependency and Security Verification
| Check | Status | Evidence |
|---|---|---|
| `requirements.lock` vs `sbom/cyclonedx-sbom.json` offline parity | `VERIFIED` | `22` pinned packages match `22` SBOM components (`0` drift) |
| Structured log secret/compensation/internal-note redaction | `VERIFIED` | `_REDACTED_KEY_RE` updated & unit-tested (`M5-DEF-09`) |
| Online CVE vulnerability scan (`pip-audit -r requirements.lock`) | `BLOCKED` | `pip-audit` not installed and sandbox has no network access |

### 6. Governance & External Dependency Action Register
| Requirement | Status | Required Owner |
|---|---|---|
| Written institutional pilot authorization | `DECISION REQUIRED` | Partner college principal / TPO |
| Adult guardian & qualified Indian legal review (DPDP, `<18` consent, Form XIV, license, trademark) | `DECISION REQUIRED` | Parent/guardian + qualified legal counsel |
| Competency-level rubric equivalence contract (`proficient`/`advanced`) | `DECISION REQUIRED` | Academic review board / product owner |
| `CONF-14` canonical decision | `DECISION REQUIRED` | Authorized programme owner (`OPEN_DECISION`) |
| Hosting VM, institutional subdomain & TLS approval | `BLOCKED` | College IT / infrastructure owner |
| Off-host encrypted backup destination & restore SLA | `BLOCKED` | College IT / operations owner |
| NIC/NPL NTP sync & CERT-In 6-hour incident-response ownership | `BLOCKED` | Named institutional security owner |
| Required log retention (180-day India / DPDP 1-year) & grievance procedure | `DECISION REQUIRED` | Legal counsel + institutional DPO/admin |
| Independent external security review / penetration test | `NOT RUN` | Qualified independent security reviewer |
| External cryptographic audit-log anchoring decision | `DECISION REQUIRED` | Product owner / institutional governance |
| Patent & IP filing readiness (`SG-PATENT-06`, `SG-IP-41/42`) | `DECISION REQUIRED` | `NO-GO / DEFERRED` · `0` filings cleared |

## Verified Technical Status (Post-Milestone 6)
- **Automated test suite:** `72 passed, 0 failed, 1 warning in 13.83s`
  - `tests/test_workflows.py`: `14` tests (original baseline from commit `be117ca`)
  - `tests/test_production_readiness.py`: `24` tests (`15` production-readiness + `9` adversarial-defect regressions)
  - `tests/test_milestone1_placement_workflow.py`: `7` tests (Milestone 1)
  - `tests/test_milestone2_eligibility_and_oversight.py`: `7` tests (Stage B regressions + Milestone 2)
  - `tests/test_milestone3_skill_gap_closure.py`: `6` tests (Milestone 3 Verified Skill-Gap Closure Engine)
  - `tests/test_milestone4_placement_orchestration.py`: `4` tests (Milestone 4 Placement Orchestration Engine)
  - `tests/test_milestone5_hardening_and_adversarial.py`: `7` tests (Milestone 5 hardening, DB parity, adversarial matrix & regressions)
  - `tests/test_milestone6_release_rehearsal.py`: `3` tests (Milestone 6 17-step synthetic pilot rehearsal, failure/recovery rehearsal & deployment config audit)
  - *Count reconciliation:* Earlier commit note `"31 new tests"` = `24 + 7` added over the original `14`. Current total = `14 + 24 + 7 + 7 + 6 + 4 + 7 + 3 = 72`.
- **Latest persistent backup:** `backups/skillgraph-20261227T201924Z.db` (`327,680` bytes, mode `0o600`, dir `0o700`, SHA-256 `2bd8d5b25a69415769ceece6aa91481de1573ae60c10f9336a6375bd3f004d5b`, `meta_sha256_match: true`). All 4 prior backups preserved untouched.
- **Milestone 5 Remediated Defects (`M5-DEF-01`..`M5-DEF-09`):**
  1. `M5-DEF-01` Fail-closed `required_skill_levels`: non-`"verified"` levels (`proficient`/`advanced`) return `unknown_pending_verification`, `eligible=false`, and populate `unresolved_level_requirements` until an approved rubric-to-level equivalence contract exists.
  2. `M5-DEF-02` `_cancel_open_schedules_for_application()` auto-cancels open/rescheduled schedules and appends immutable `schedule_history` rows on application withdrawal or rejection.
  3. `M5-DEF-03` `RuleInput` uses optional `None` defaults so `PUT /api/jobs/{id}/rules` preserves omitted fields while allowing explicit empty lists/dicts/strings to clear drive restrictions.
  4. `M5-DEF-04` `POST /api/offers/{id}/respond` rejects acceptance past `response_deadline` (`409`); `POST /api/offers/{id}/correct` (`withdrawn_by_officer`) synchronizes the application stage to `rejected` with transition history.
  5. `M5-DEF-05` Live eligibility drift is now evaluated across all active pre-outcome stages in `/api/officer/applications/overview` and `/api/officer/operations`.
  6. `M5-DEF-06` `scripts/backup_restore.py` sets `0o700` on backup output directory and `0o600` on newly created backups, metadata files, and restored databases.
  7. `M5-DEF-07` Aligned `db/postgres/001_schema_rls.sql` with SQLite v7 (`application_stage_transitions.to_stage CHECK` constraint + all 26 missing tenant-scoped/unique indexes).
  8. `M5-DEF-08` Added `.skip-link`, `:focus-visible`, `.alert.error`, `tabindex="-1"` on `<main>`, and `confirm(...)` dialogs on `erasure`, `respond-offer`, `correct-offer`, `withdraw-evidence`, and `withdraw-app`.
  9. `M5-DEF-09` Extended `_REDACTED_KEY_RE` in `app/security.py` to redact `compensation`, `salary`, and `internal_note` keys in structured logs.
- **Persistent backups (5 verified snapshots in `./backups/`):**
  - `backups/skillgraph-20261227T194734Z.db` (pre-Migration-005, `200,704` bytes, SHA-256 `87cff675142f8623aec3a4b9a8c3fcc9a18978ba7613964e952fb5a782049e4e`)
  - `backups/skillgraph-20261227T195452Z.db` (pre-Migration-006, `208,896` bytes, SHA-256 `75d1a47d75d115ae8f833d0621b83064861f05e7d4ea135394ebfad8a45405be`)
  - `backups/skillgraph-20261227T200400Z.db` (pre-Migration-007, `258,048` bytes, SHA-256 `eb9b858b24e4d86939a95519f0807486dde690e03943332fac75b94a7f27e509`)
  - `backups/skillgraph-20261227T201501Z.db` (pre-Milestone-5, `327,680` bytes, SHA-256 `2bd8d5b25a69415769ceece6aa91481de1573ae60c10f9336a6375bd3f004d5b`)
  - `backups/skillgraph-20261227T201924Z.db` (pre-Milestone-6, `327,680` bytes, mode `0o600`, SHA-256 `2bd8d5b25a69415769ceece6aa91481de1573ae60c10f9336a6375bd3f004d5b`, verified with metadata checksum match & restore drill)
- **Frontend syntax & static a11y checks:** `node --check web/app.js` exited `0`; `35` forms and `28` actions with zero unhandled forms/actions/unused action handlers; `lang="en"`, `viewport`, `aria-live`, `role="status"`, `<nav aria-label>`, `<main>`, `<header>`, and `aria-current="page"` verified; zero `localStorage`, zero `sessionStorage`, and zero browser `Authorization` Bearer headers.
- **Database migration (`skillgraph.db`):** Non-destructively upgraded through `001`–`007` (`007_placement_orchestration_engine`); `PRAGMA integrity_check == ["ok"]`, `foreign_key_errors == 0`, `53` triggers active (including immutable `eligibility_decisions`, `application_stage_transitions`, `schedule_history`, and `offer_outcomes_audit`, plus tenant/ownership triggers on drives, schedules, and offers and unique partial index `idx_offers_one_confirmed_per_kind`), all original rows preserved.
- **Milestone 4 — Placement Orchestration Engine:**
  - Drive planning with validated `application_open_date`/`application_close_date`, `allowed_branches`, `allowed_graduation_years` (missing graduation year fails closed as `unknown`), `required_skill_levels`, and `owner_officer_id`.
  - Immutable application-time `rule_snapshot` + `student_competency_snapshot` + `snapshot_immutable_at` compared separately from live eligibility drift.
  - Configurable officer-controlled 11-stage pipeline (`application_submitted` through `offer_accepted`/`offer_declined`/`rejected`/`withdrawn`) with confidential officer `internal_notes` stripped from students/recruiters/audit logs.
  - Local interview/assessment coordination (`placement_schedules` + append-only `schedule_history`) with student acknowledgement, rescheduling history, and cancellation reasons (zero paid external services).
  - Offer & outcome management (`placement_offers` + append-only `offer_outcomes_audit`) with `full_time` vs `internship` separation, duplicate confirmed-outcome prevention, auditable corrections, salary confidentiality, and officer operations + student placement dashboards.
  - Mirrored PostgreSQL DDL in `db/postgres/001_schema_rls.sql` (**specification only — not yet executed against live PostgreSQL**).
- **Milestone 3 — Verified Skill-Gap Closure Engine:**
  - Structured `learning_actions` & `learning_action_evidence` with local deterministic guidance (`LOCAL_SKILL_RESOURCES`), target dates, progress states, completion notes, and explicit non-self-verification guarantee.
  - Evidence resubmission (`supersedes_evidence_id`) for rejected or expired verified evidence, withdrawal rollback of linked action status (`evidence_submitted -> in_progress`), and reviewer rubric catalog (`RUBRIC_CATALOG`, 4 rubrics) with configurable validity window (`30–730` days) and re-verification notes.
  - Immutable append-only `eligibility_decisions` recording deterministic recalculations, criterion-by-criterion diffs (`changed_criteria`), evidence references, and explicit explanation that pending applications are never auto-approved.
  - Privacy-safe audit payloads (`note_sha256` + `note_len` on reviews, no raw private reviewer notes in `audit_events` or recruiter responses), updated data export/erasure, and mirrored PostgreSQL DDL in `db/postgres/001_schema_rls.sql` (**not yet live-executed**).
- **Milestone 1 Verification Fixes (Stage B — 4/4 Resolved):**
  1. `M1-DEF-01` Enforced drive state-transition allowlist (`upcoming -> {open, closed}`, `open -> {closed, completed}`, `closed -> {open, completed}`, `completed -> terminal`) and blocked `PUT /api/jobs/{id}/rules` on `closed`/`completed` drives (`409`).
  2. `M1-DEF-02` Allowed clean re-application after withdrawal (`status='withdrawn'` resets to `pending_officer_review` with fresh `rule_snapshot`, logs `application.reapplied`, returns `reapplied: true`); frontend toast differentiates `not_eligible`, `reapplied`, `existing`, and new submissions.
  3. `M1-DEF-03` Prevented silent pass on missing/unverified academic records: self-registered students start with `academic_verified=0, cgpa=NULL, backlogs=NULL`, causing `eligibility()` to return `status="unknown_pending_verification"`, `eligible=false`, and explicit `unknown` criteria until college-verified.
  4. `M1-DEF-04` Stripped internal `verified_by` and `evidence_ids` from `GET /api/recruiter/candidates` `verified_skills` entries (matching `/api/recruiter/candidates/{id}`).
- **Milestone 2 Capabilities (Stage C):**
  - Explainable eligibility & 5-state skill-gap classification (`verified_matched`, `evidence_linked_pending`, `claimed_unverified`, `expired_needs_reverification`, `missing_unclaimed`) + single-request `GET /api/me/opportunity-matches` (replacing client N+1 calls).
  - Chronological student placement timeline (`GET /api/me/placement-timeline`).
  - College academic verification workflow (`POST /api/college/students/{id}/verify-academics`, `officer`/`college_admin`, tenant-scoped, audit-logged, DB trigger enforcing same-tenant officer/admin and blocking self-verification).
  - Officer oversight workspace (`GET /api/officer/applications/overview`) with drive/status filters, live eligibility drift indicator, named appeals, and unverified-academic student queue.
- **Remediated Adversarial Defects (9/9):**
  1. `DEF-01` Case-insensitive skill normalization + unique CI index (`idx_claims_tenant_user_skill_ci`) + deduplicated cohort coverage in `/api/analytics` and `/api/market/skill-demand`.
  2. `DEF-02` Dedicated `platform_audit_events` table with append-only triggers + `GET /api/admin/audit` & `/verify`; zero `platform.*` events leak into tenant audit logs.
  3. `DEF-03` Live eligibility re-check on application approval (`POST /api/applications/{id}/decision`) returns `409` if snapshotted skill expired/revoked.
  4. `DEF-04` Browser `web/app.js` migrated to `HttpOnly` cookie + in-memory `X-CSRF-Token` (no `sessionStorage` token, no browser Bearer header).
  5. `DEF-05` Added missing SQLite tenant-isolation triggers on `sessions`, `consent_history`, `audit_events` (`INSERT`), plus `UPDATE` triggers on `mocks`, `evidence_attachments`, `learning_progress`, `mock_reviews`, and immutable triggers on `platform_audit_events` (`25` total).
  6. `DEF-06` Unique partial index (`idx_appeals_one_open_per_job`) + API check rejects duplicate open appeals with `409`.
  7. `DEF-07` Bounded streaming body read (`_read_bounded_body`) rejects oversized raw and JSON attachment uploads with `413` before buffering full payload.
  8. `DEF-08` Constant-time dummy PBKDF2 check and uniform `401 "Invalid login"` across nonexistent, inactive, and erased accounts.
  9. `DEF-09` Erasure redacts free-text `evidence.review_note`, `applications.reason`, `appeals.review_note`, and `mock_reviews.feedback`; `app_decision`/`appeal_decision` audit payloads store `note_sha256` + `note_len` instead of free text.
  - Also hardened `github_public_repo()` with `_NoRedirectHandler` to reject redirects off `api.github.com`.
- **PostgreSQL DDL:** Updated `db/postgres/001_schema_rls.sql` with `platform_audit_events`, CI unique claims index, unique open-appeal partial index, and nullable `cgpa`/`backlogs` with `academic_verified`, `academic_verified_by`, `academic_verified_at` (**not yet executed against live PostgreSQL**).
- **Supply chain:** `requirements.lock` and CycloneDX 1.5 SBOM (`sbom/cyclonedx-sbom.json`, `22` non-pip packages) present. No GPL/AGPL/SSPL packages observed; `certifi` is `MPL-2.0`.

## Remaining Technical Blockers (Before Pilot / Production)
1. **Offline CVE scan blind spot:** `pip-audit` is not installed locally and sandbox has no network access; run `pip-audit -r requirements.lock` via `.github/workflows/ci.yml` or a networked host.
2. **Real browser E2E & assistive-technology testing:** `playwright`, `google-chrome`, and `chromium` are not installed locally; run live browser keyboard/screen-reader WCAG 2.2 testing.
3. **DPDP minor/guardian workflow (for `<18` students):** Rule 10 verifiable parental consent and 1-year log retention policy must be implemented before processing real data from minors (Phase 3 deadline: `13 May 2027`).
4. **Multi-college scaling (only if expanding beyond single-college SQLite pilot):** Requires PostgreSQL driver/adapter + live RLS test of `db/postgres/001_schema_rls.sql`, shared rate-limit store, and external object storage.
5. **External audit anchoring:** Append-only triggers detect tampering in normal operation but cannot stop a privileged host DBA from rewriting the DB file.

## Remaining External, Legal, IP & Institutional Dependencies
1. **Parent/guardian & qualified Indian legal counsel:** Contractual capacity, Copyright Form XIV minor-applicant execution, DPDP privacy notice & consent/grievance terms, `MPL-2.0` (`certifi`) legal check, repository `LICENSE` selection, human-vs-AI provenance ledger (`Nafis Devtale`), and official IP India trademark search (`SKILLGRAPH`, Classes 9, 41, 42).
2. **Partner college / institutional authority:** Written pilot authorization, college-owned host/VM, institutional subdomain + TLS, off-host encrypted backup destination, NIC/NPL NTP sync, faculty reviewer allocation, and named incident-response owner for CERT-In's mandatory 6-hour reporting window and 180-day India log retention.

## Locked Decisions Preserved
`IV-09..IV-12: LOCKED` · `Phase V: LOCKED` · `A7: MANDATORILY_DISABLED` · `UI-10: FAIL_CLOSED` · `CONF-14: OPEN_DECISION` · `SG-PATENT-06: NO-GO / DEFERRED` · `SG-IP-41/42: NOT READY (0 filings cleared)` · Immutable historical research archives untouched.
