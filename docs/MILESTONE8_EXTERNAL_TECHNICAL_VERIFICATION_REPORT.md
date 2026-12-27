# SkillGraph — Milestone 8 External Technical Verification, CI Enforcement & Release Gate Certification

**Date:** `2026-12-27` UTC (`2026-12-28` IST)  
**Repository:** `https://github.com/nafisdevtale/SkillGraph.git` (`main...origin/main`, HEAD `be117ca`, uncommitted Milestones 1–8 working tree)  
**Author:** Nafis Devtale  
**Incremental Expenditure:** INR 0  
**Mandatory External AI APIs:** 0 (`ai_model_in_use: false`, `agents_implemented: false`)

---

## 1. Independent Baseline Reproduction

Before running external verifications, the Milestone 7 local baseline was independently reproduced:
- `git status -sb` / `git log -1`: `main...origin/main`, base commit `be117ca` (no Git write commands run).
- `scripts/migrate.py status`: versions `1`–`7` applied, `pending: []`, `checksum_mismatches: []`.
- SQLite integrity: `PRAGMA integrity_check = ["ok"]`, `foreign_key_errors = 0`, `25` tables, `53` triggers, `31` explicit indexes.
- Backups (`./backups/`, dir `0o700`): `5/5` snapshots intact (`ok: true`, `meta_sha256_match: true`, latest `0o600`, `327,680` B).
- `scripts/generate_sbom.py --check`: `22/22` parity across `.venv`, `requirements.lock`, `sbom/cyclonedx-sbom.json`.
- `scripts/verify_local_rc.py`: `local_overall_status: "PASS"`.
- Full Milestone 1–7 pytest suite at kickoff: `77 passed, 0 failed` (`80 passed` after adding Milestone 8 regression tests).

---

## 2. External Technical Checks Executed in Milestone 8

All technical verifications previously blocked in Milestone 7 **for which free local tooling was present** (`Docker Desktop 29.9.3` with cached `postgres:16-alpine` and official `python:3.14-slim`, plus `Google Chrome 159.0.8154.113` and `Node v26.5.0`) were executed cleanly in Milestone 8 using **synthetic data only**:

| Check | Status | Scope Summary | Evidence |
|---|---|---|---|
| Online `pip-audit -r requirements.lock` CVE scan (`CHK-PIP-AUDIT-CVE`) | `PASS` | `No known vulnerabilities found` (`0` CVEs across `21` dependencies enumerated in JSON + `packaging==26.4` lock parity) | [`EXTERNAL_VERIFICATION_EXECUTION_RESULTS.md`](./EXTERNAL_VERIFICATION_EXECUTION_RESULTS.md) §1 |
| Live PostgreSQL `16.16` DDL + two-tenant `skillgraph_app` RLS + immutability (`CHK-PG-RLS-LIVE`) | `PASS` | `24` tables, `22` `FORCE ROW LEVEL SECURITY` tables, unset-context fail-closed (`0` rows), Tenant A/B isolation, `WITH CHECK` denial, trigger immutability (`ROLLBACK` clean) | [`scripts/verify_postgres_rls.sql`](../scripts/verify_postgres_rls.sql) & §2 |
| Docker build & hardened non-root read-only container runtime (`CHK-DOCKER-BUILD-RUNTIME`) | `PASS` | `uid=10001`, `--read-only --cap-drop=ALL --security-opt no-new-privileges:true`, fail-closed missing signing key, `/api/health` & `/api/health/ready` `200`, `/api/auth/register` `403`, stop `0.351s`, volume restart `200` | [`EXTERNAL_VERIFICATION_EXECUTION_RESULTS.md`](./EXTERNAL_VERIFICATION_EXECUTION_RESULTS.md) §3 |
| Real Chrome `159` E2E workflows (`CHK-BROWSER-E2E`) | `PASS` | Student, Officer & Recruiter privacy journeys, `0` console/page/5xx errors, `localStorage=0`/`sessionStorage=0`, live-region error toast verified | [`scripts/verify_browser_e2e.mjs`](../scripts/verify_browser_e2e.mjs) & §4 |
| Automated Chrome WCAG 2.2 AA check (`CHK-BROWSER-A11Y-AUTO`) | `PASS` | `12` desktop (`1440x900`) & mobile (`390x844`) views, `0` overflow px, `0` unlabeled controls, `0` targets `<24px`, `0` computed contrast issues, skip-link transition verified | §4 |

---

## 3. Defects Fixed & CI / Release Gate Enforcement

- **Verified Defect Fixed (`M8-DEF-01`):** Repaired column names, CHECK values, and types in `scripts/verify_postgres_rls.sql` against `db/postgres/001_schema_rls.sql` and added schema-parsing regression guard (`test_postgres_rls_verify_sql_columns_match_ddl_schema`). Details in [`MILESTONE8_DEFECT_AND_REMEDIATION_REGISTER.md`](./MILESTONE8_DEFECT_AND_REMEDIATION_REGISTER.md).
- **Enforceable Release Gate (`scripts/evaluate_release_gate.py`):** Evaluates [`RELEASE_GATE_EVIDENCE.json`](./RELEASE_GATE_EVIDENCE.json) per [`RELEASE_GATE_SPECIFICATION.md`](./RELEASE_GATE_SPECIFICATION.md) with zero override/bypass flags, rejecting non-`PASS` statuses, missing timestamps, or altered programme locks.
- **CI Integration ([`.github/workflows/ci.yml`](../.github/workflows/ci.yml)):** SHA-pinned 6-job verification workflow (`permissions: contents: read`, zero releases/deployments) covering Python tests, JS syntax, SQLite integrity, SBOM parity, `pip-audit`, PostgreSQL 16 service container RLS execution, Docker hardened runtime smoke, Chrome E2E + WCAG 2.2 AA automation, and fail-closed `release-gate` checks.

---

## 4. Checks Still Blocked or Pending External / Human Action

1. **`CHK-MANUAL-AT-WCAG` (`PENDING_EXTERNAL_REVIEW`):** Manual assistive-technology testing (VoiceOver/NVDA/Orca) required beyond automated Chrome DOM/contrast scan.
2. **`CHK-INDEPENDENT-PENTEST` (`PENDING_EXTERNAL_REVIEW`):** Third-party independent penetration test on staging environment.
3. **`CHK-HOSTING-TLS-BACKUP-IR` (`BLOCKED`):** Partner college VM/domain/TLS, off-host encrypted backup & restore SLA, NIC/NPL NTP sync, and CERT-In 6-hour IR owner.
4. **`CHK-OPS-MONITORING-DR` (`BLOCKED`):** Multi-instance rate-limiter/external object-storage cutover & full production monitoring/DR verification (blocks `public_production`).
5. **Human Governance Decisions (`PENDING_DECISION`):** Institutional authorization (`CHK-INSTITUTIONAL-AUTH`), DPDP `<18` guardian consent & legal/license/Form XIV review (`CHK-DPDP-LEGAL-GUARDIAN`), `CONF-14` & competency-level rubric equivalence (`CHK-CONF14-RUBRIC-DECISION`), external audit anchoring (`CHK-AUDIT-ANCHORING`), Patent/IP & IP India Classes 9/41/42 trademark clearance (`CHK-IP-TRADEMARK-CLEARANCE`), and formal public launch authorization (`CHK-PUBLIC-PROD-AUTH`).

---

## 5. Preserved Programme Locks & Final Release Decisions

All mandatory locks remain unchanged: `A7 = MANDATORILY_DISABLED`, `IV-09..IV-12 = LOCKED`, `Phase V = LOCKED`, `UI-10 = FAIL_CLOSED`, `CONF-14 = OPEN_DECISION`, competency-level rubric equivalence unresolved (`unknown_pending_verification`), `Patent/IP = NO-GO / DEFERRED`.

| Release Scope | Decision | Passing Evidence | Remaining Blockers |
|---|---|---|---|
| **Local synthetic development** | **`GO`** | `80/80` pytest, SQLite v7 integrity (`53` triggers), `5/5` verified backups, `node --check`, local security & SBOM checks (`22/22`) | None for local synthetic development |
| **Local synthetic release candidate** | **`GO`** | All local checks PLUS live `pip-audit` (`0` CVEs), hardened Docker build/runtime, real Chrome `159` E2E & automated WCAG 2.2 AA (`12` views, `0` issues), fail-closed gate pass | Must never be labelled pilot or production (note: `postgres:16-alpine` RLS tested vs `postgres:17-alpine` compose tag) |
| **Institutional pilot (real student data)** | **`NO-GO`** | Technical baseline & live PG `16.16` RLS (`PASS`) | Manual AT WCAG review, independent pentest, hosting/TLS/off-host backup/CERT-In ops, institutional pilot auth, DPDP/`<18`/legal review, `CONF-14`/rubric decision |
| **Public production deployment** | **`NO-GO`** | Local & container synthetic verification (`PASS`) | All institutional pilot blockers + external audit anchoring, multi-instance storage/rate-limiter/DR, IP & trademark clearance, formal production launch auth |
