# SkillGraph — Final Production Readiness Register

- **Historical Snapshot Date (Milestone 7):** `2026-12-28` (`be117ca` + Milestone 1–7 pack, `77` automated tests, pre-M8/M9)
- **Maintainer / Author:** Nafis Devtale

> **Milestone 9 Reconciliation Note (Authoritative Gate Source = [`FINAL_RELEASE_GATE_MATRIX.json`](./FINAL_RELEASE_GATE_MATRIX.json)):**
> The register below preserves the **Historical Milestone 7 Snapshot (`77` tests)** unchanged as historical evidence from before Milestone 8–9 verification ran.
> In Milestone 8–9, maintainer-executed checks completed live `PostgreSQL 16.16` RLS (`PRG-10`), `pip-audit` (`0` CVEs, `PRG-09`), hardened Docker runtime (`PRG-11`), and Chrome `159` E2E + automated WCAG 2.2 AA (`PRG-12`, **not** manual assistive-technology testing), expanding the test suite to **`83` automated tests across `11` modules**.
> After historical published CI failures on intermediate commits (`run 52172697907` on `254ed49`, `run 52173666879` on `64e27d0`, and `run 52175059351` on `2d1dedb`), **GitHub Actions Run #6 (`52176695660`) on current published `HEAD` `cb52efbb8919e22dbb5906d0a16d694f52fd3ce8` completed with `6/6` jobs `success`**: `83 passed, 1 warning` in `pytest`, SBOM parity (`environment_mode="active_python_env"`, `22` components), `verify_local_rc.py --skip-backups --skip-live-db` (`PASS`, with local gitignored backups documented in [`VERIFICATION_EVIDENCE_INDEX.md`](./VERIFICATION_EVIDENCE_INDEX.md)#3), `pip-audit` (`0` vulnerabilities), PostgreSQL 16 RLS (`SKILLGRAPH_PG_RLS_VERIFY_OK`), hardened Docker runtime, Chromium E2E & WCAG 2.2 AA (`12` views `PASS`), and fail-closed `release-gate`. Non-blocking Node 20 action deprecation warnings (actions forced onto Node 24) were logged across all 6 jobs; GitHub `main` branch protection remains disabled (`protected: false`) and no root `LICENSE` is configured. Note also that `db/postgres/001_schema_rls.sql` is CI-verified PostgreSQL 16 DDL not yet connected as the Python runtime database adapter (which uses SQLite).
> Current authoritative gate state in [`FINAL_RELEASE_GATE_MATRIX.json`](./FINAL_RELEASE_GATE_MATRIX.json) and [`MILESTONE9_FINAL_ASSURANCE_REPORT.md`](./MILESTONE9_FINAL_ASSURANCE_REPORT.md): Local Synthetic Dev **`GO` (`7/7`)** · Local Synthetic RC **`GO` (`11/11`)** · Institutional Pilot **`NO-GO` (`12/18`)** · Public Production **`NO-GO` (`12/22`)**. Independent external pentesting (`PRG-14`), manual assistive-technology WCAG review, legal/DPDP `<18` consent, `CONF-14`, rubric equivalence, and institutional authorization remain unclosed.

---

## Historical Milestone 7 Snapshot (Preserved Baseline: `77` Tests, `2026-12-28` pre-M8/M9)

Status key (strictly enforced): `PASS` · `FAIL` · `BLOCKED` · `PENDING_EXTERNAL_REVIEW` · `PENDING_DECISION` · `NOT_APPLICABLE`

---

## 1. Comprehensive Readiness & Verification Register

| Gate ID | Category | Control / Requirement | Status | Applies To (Scopes) | Verifiable Evidence / Artifact | Blocking Condition / Next Owner |
|---|---|---|---|---|---|---|
| `PRG-01` | Application & API | Deterministic FastAPI workflows, `93` routes, `0` AI/agent execution (`ai_model_in_use=false`) | `PASS` | A, B, C, D | `app/main.py`, `tests/test_workflows.py`..`M6`, `/api/health` | — |
| `PRG-02` | Auth & Session | PBKDF2-SHA256 600k, HttpOnly+SameSite+CSRF, lockout, session revocation on password change, fail-closed `COOKIE_SECURE=true` | `PASS` | A, B, C, D | `app/security.py`, `app/config.py`, `tests/test_production_readiness.py`, `M5` | — |
| `PRG-03` | Tenant & Role Security | 5-role separation, constant-time 401/404 isolation, recruiter opt-in filtering, SSRF/upload MIME+size bounds | `PASS` | A, B, C, D | `tests/test_milestone5_hardening_and_adversarial.py`, `app/security.py` | — |
| `PRG-04` | Frontend & Static A11y | JS syntax clean, `0` unlabeled controls/buttons, `0` inline JS handlers, `0` browser token storage, skip link/focus/confirmations | `PASS` | A, B | `web/app.js`, `web/styles.css`, `scripts/verify_local_rc.py`, `M7` tests | Live browser AT validation tracked in `PRG-12` |
| `PRG-05` | Local Database (SQLite) | Migrations `001`–`007` non-destructive, `PRAGMA integrity_check=ok`, `0` FK errors, `53` triggers (`25` tables, `31` indexes) | `PASS` | A, B | `app/migrations.py`, `scripts/migrate.py`, `scripts/verify_local_rc.py` | SQLite single-writer limit tracked in `PRG-10`/`PRG-15` |
| `PRG-06` | Local Backups & Recovery | `5` WAL-safe backups (`0o600`/`0o700`), SHA-256 verified, corrupt DB startup fail-closed + runtime `503` + restore drill | `PASS` | A, B | `scripts/backup_restore.py`, `./backups/`, `tests/test_milestone6_release_rehearsal.py` | Off-host encrypted storage tracked in `PRG-13` |
| `PRG-07` | Production Config & Container Defs | Hardened `Dockerfile`, `docker-compose.yml`, `.env.example`, zero secret leaks, structured log redaction | `PASS` | A, B | `Dockerfile`, `docker-compose.yml`, `.env.example`, `scripts/verify_local_rc.py` | Live container startup tracked in `PRG-11` |
| `PRG-08` | Supply Chain (Offline) | Exact `22/22` parity across `.venv`, `requirements.lock`, `sbom/cyclonedx-sbom.json`; `0` GPL/AGPL/SSPL; `0` AI SDKs | `PASS` | A, B, C, D | `scripts/generate_sbom.py --check`, `requirements.lock`, `sbom/cyclonedx-sbom.json` | Live CVE check tracked in `PRG-09` |
| `PRG-09` | Supply Chain (Online CVE) | Run `pip-audit -r requirements.lock` against live PyPI / OSV advisory feed | `BLOCKED` | B*, C, D | `.github/workflows/ci.yml`, `EXTERNAL_VERIFICATION_RUNBOOK.md` §2 | Networked host / CI runner (`pip-audit` missing offline); *required to close B unconditionally & before C/D |
| `PRG-10` | Database (Live PostgreSQL + RLS) | Execute `db/postgres/001_schema_rls.sql` + two-tenant `skillgraph_app` `NOBYPASSRLS` & immutability test | `BLOCKED` | D (C if PG selected) | `db/postgres/001_schema_rls.sql`, `scripts/verify_postgres_rls.sql` | Host with PostgreSQL 15+ (`psql` missing locally) |
| `PRG-11` | Container Build & Startup | `docker build`, read-only container boot, `/api/health/ready` probe, volume & PG profile smoke test | `BLOCKED` | B*, C, D | `Dockerfile`, `docker-compose.yml`, `EXTERNAL_VERIFICATION_RUNBOOK.md` §3 | Host with Docker/Colima (`docker` missing locally); *recommended for B, mandatory for C/D |
| `PRG-12` | Live Browser E2E & WCAG 2.2 AA | Real Chromium Playwright flows across Student/Officer/Recruiter + axe-core + keyboard/screen-reader audit | `BLOCKED` | C, D | `EXTERNAL_VERIFICATION_RUNBOOK.md` §4–5 | Host with Chromium + Playwright + human accessibility reviewer |
| `PRG-13` | Hosting, TLS, Off-Host Backups, NTP & CERT-In | VM provisioning, HTTPS TLS 1.2+, off-host encrypted backup & restore SLA, NIC/NPL NTP sync, 180-day log retention, CERT-In 6h IR | `BLOCKED` | C, D | `EXTERNAL_VERIFICATION_RUNBOOK.md` §8–9, `DEPLOYMENT_AND_OPERATIONS.md` | Partner college IT / named institutional security owner |
| `PRG-14` | Independent Security Assessment | External penetration test & adversarial review of auth, RBAC, uploads, CSP, SSRF, backup/audit guarantees | `PENDING_EXTERNAL_REVIEW` | C, D | `EXTERNAL_VERIFICATION_RUNBOOK.md` §6 | Qualified independent security reviewer |
| `PRG-15` | Multi-Instance Scaling Controls | Shared Redis/DB rate limiter + external S3-compatible private object storage (only if multi-worker/multi-college scaling used) | `NOT_APPLICABLE` (A/B) / `BLOCKED` (D) | D | `app/security.py` (in-memory rate limiter), `app/main.py` (local disk uploads) | Engineering + hosting infra if scaling beyond 1 uvicorn worker |
| `PRG-16` | External Audit Anchoring | Periodic external cryptographic digest anchoring / write-once remote log shipping (beyond SQLite/PG triggers) | `PENDING_DECISION` | C (recommended), D (mandatory) | `EXTERNAL_VERIFICATION_RUNBOOK.md` §7 | Product owner + institutional governance |
| `PRG-17` | Governance, Legal, DPDP & Institutional Auth | Written pilot auth, DPDP `<18` verifiable guardian consent (Rule 10) & 1-yr log retention, privacy notice, `MPL-2.0` (`certifi`) & `LICENSE` review, Form XIV/provenance | `PENDING_DECISION` | C, D | `PRODUCTION_BLOCKER_OWNERSHIP_REGISTER.md` | College principal/TPO, parent/guardian, qualified Indian legal counsel |
| `PRG-18` | Canonical Open Specs & Rubric Contracts | `CONF-14: OPEN_DECISION`; competency rubric-to-level equivalence (`proficient`/`advanced`, fail-closed) | `PENDING_DECISION` | C, D | `app/main.py` (`unresolved_level_requirements`), `PRODUCTION_BLOCKER_OWNERSHIP_REGISTER.md` | Authorized programme owner + academic review board |
| `PRG-19` | Programme Phase Locks & AI Restriction | Preserve `A7: MANDATORILY_DISABLED`, `IV-09..IV-12: LOCKED`, `Phase V: LOCKED`, `UI-10: FAIL_CLOSED` | `PASS` (preserved locked) | A, B, C, D | `app/main.py`, `PRODUCTION_READINESS_REPORT.md` | Do not unlock without formal programme authorization |
| `PRG-20` | Patent & IP Filing Readiness | `SG-PATENT-06: NO-GO / DEFERRED`; `SG-IP-41/42: NOT READY` (`0` filings cleared); IP India Classes 9/41/42 trademark search unrun | `PENDING_DECISION` | D (commercial/public launch) | `PRODUCTION_BLOCKER_OWNERSHIP_REGISTER.md` | Nafis Devtale + guardian + qualified IP counsel |

---

## 2. Formal Release Decisions by Environment Scope

| Scope | Environment / Scenario | Decision | Justification & Conditions |
|---|---|---|---|
| **Decision A** | Local synthetic development & testing | **`GO`** | All 77 automated tests, SQLite v7 schema integrity/triggers, 5 verified backups, frontend static a11y/syntax, and offline SBOM checks pass with zero paid APIs (`INR 0`) and synthetic data only. |
| **Decision B** | Local synthetic Release Candidate (`SKILLGRAPH_ENV=production`, empty/synthetic DB) | **`CONDITIONAL GO`** | Proven fail-closed production startup, 17-step synthetic pilot rehearsal, corrupt-DB & upload-failure recovery drills, hardened Docker/Compose configs, and `scripts/verify_local_rc.py` `PASS`. Conditional on running live `pip-audit -r requirements.lock` (`PRG-09`) and containerized boot check (`PRG-11`) in a networked Docker/CI environment before signing off a deployable container digest. |
| **Decision C** | Controlled institutional pilot with real student data | **`NO-GO`** | Blocked by unresolved legal/governance/institutional requirements (`PRG-17`, `PRG-18`) and mandatory external technical validations (`PRG-09`, `PRG-11`, `PRG-12`, `PRG-13`, `PRG-14`). |
| **Decision D** | Public production deployment | **`NO-GO`** | Blocked by all Decision C prerequisites plus live PostgreSQL 15+ multi-tenant RLS proof (`PRG-10`), multi-instance rate-limit/object-storage readiness if clustered (`PRG-15`), external audit-log anchoring (`PRG-16`), and Patent/IP/trademark clearance (`PRG-20`). |
