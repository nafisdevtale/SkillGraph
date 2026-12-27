# SkillGraph — Milestone 7 External Verification & Closure Report

**Date:** `2026-12-28`  
**Repository:** `https://github.com/nafisdevtale/SkillGraph.git` (base commit `be117ca`, local uncommitted working tree for Milestones 1–7)  
**Author:** Nafis Devtale  
**Incremental Expenditure:** INR 0  
**Mandatory External Paid AI APIs:** 0 (`ai_model_in_use: false`, `agents_implemented: false`)

> Strictly enforced status vocabulary: `PASS` · `FAIL` · `BLOCKED` · `PENDING_EXTERNAL_REVIEW` · `PENDING_DECISION` · `NOT_APPLICABLE`.  
> Any check requiring unavailable local infrastructure (`psql`/`postgres`, `docker`/`podman`/`colima`, `pip-audit` + network, Chromium/Playwright) or human legal/institutional authority is reported honestly as `BLOCKED`, `PENDING_EXTERNAL_REVIEW`, or `PENDING_DECISION`.

---

## 1. Executive Verification Summary

| Scope | Outcome | Summary Evidence |
|---|---|---|
| Local application, SQLite v7 schema, deterministic security, config & static a11y checks | `PASS` | `77` pytest cases passing across Milestones 1–7; `93` FastAPI routes; `25` SQLite tables, `53` triggers, `31` explicit indexes; `5/5` verified persistent backups; `3` unlabeled frontend controls fixed (`web/app.js`) |
| Automated offline release-candidate & supply-chain verification | `PASS` | `scripts/verify_local_rc.py` (`PASS`), `scripts/generate_sbom.py --check` (`22/22` packages parity, `0` banned copyleft/AI SDKs), `node --check web/app.js` exit `0`, zero secret hits |
| External infrastructure verification packages (PG 15+ RLS, `pip-audit`, Docker, browser E2E / WCAG 2.2) | `BLOCKED` | Reproducible scripts, compose manifests, SQL tests, and `.github/workflows/ci.yml` prepared and validated offline; live execution blocked on absent local runtimes/network |
| Governance, legal, institutional & IP decisions | `PENDING_DECISION` / `PENDING_EXTERNAL_REVIEW` | `CONF-14: OPEN_DECISION`, competency-level equivalence (`proficient`/`advanced`), DPDP minor/guardian consent, institutional authorization, pentest, and `SG-PATENT-06` / `SG-IP-41/42` remain open |

### Preserved Non-Negotiable Programme Locks
- `A7: MANDATORILY_DISABLED` (`ai_model_in_use: false`, `agents_implemented: false`)
- `IV-09..IV-12: LOCKED`
- `Phase V: LOCKED`
- `UI-10: FAIL_CLOSED`
- `CONF-14: OPEN_DECISION`
- Competency-level rubric equivalence (`proficient` / `advanced`): unresolved (`unknown_pending_verification`, fail-closed)
- `Patent / IP readiness`: `NO-GO / DEFERRED` (`SG-PATENT-06`, `SG-IP-41/42: NOT READY`, `0` filings cleared)

---

## 2. Baseline Reconciliation & Milestone 7 Defect Remediation

### 2.1 Baseline Verified Against Working Tree
- SQLite `skillgraph.db`: schema migration version `7` (`001`–`007` applied, `pending: []`, `checksum_mismatches: []`), `PRAGMA integrity_check = ["ok"]`, `foreign_key_errors = 0`, `25` tables, `53` active triggers, `31` explicit indexes.
- Persistent backups in `./backups/` (dir mode `0o700`): `5` `.db` snapshots preserved intact (`skillgraph-20261227T194734Z.db`, `195452Z`, `200400Z`, `201501Z`, `201924Z`), each passing `verify` (`ok: true`, `meta_sha256_match: true`, latest file mode `0o600`).
- Legacy docs check: [`docs/ARCHITECTURE.md`](./ARCHITECTURE.md), [`docs/REQUIREMENTS.md`](./REQUIREMENTS.md), and [`docs/SUBMISSION.md`](./SUBMISSION.md) (`2026-12-03`) are preserved as historical hackathon Milestone 0 baseline artifacts and explicitly superseded by Milestones 1–7 engineering & readiness docs for production-gate decisions.

### 2.2 Genuine Local Defects Identified & Remediated in Milestone 7
1. **`M7-DEF-01` — Three frontend form inputs lacked accessible names (`web/app.js`):**
   - `upload-attachment` `<input type="file" name="file">`, `filter-jobs` `<input name="skill">`, and `filter-candidates` `<input name="graduation_year">` relied solely on placeholder text or raw visual layout without `<label>` or `aria-label` (WCAG 2.2 SC 1.3.1 / 4.1.2 defect).
   - **Fix:** Added explicit descriptive `aria-label` attributes in `web/app.js` and regression test `test_frontend_accessibility_all_controls_and_buttons_labeled` checking every `<input>`, `<select>`, `<textarea>`, and `<button>` template across `web/app.js`.
2. **`M7-DEF-02` — CI SBOM check mutated files without drift detection (`.github/workflows/ci.yml`, `scripts/generate_sbom.py`):**
   - Running `python scripts/generate_sbom.py` unconditionally rewrote `sbom/cyclonedx-sbom.json` with a new random UUID and timestamp, masking lockfile/SBOM drift.
   - **Fix:** Added non-mutating `--check` mode (`check_parity`) to `scripts/generate_sbom.py`, added read-only verifier [`scripts/verify_local_rc.py`](../scripts/verify_local_rc.py), wired both into [`.github/workflows/ci.yml`](../.github/workflows/ci.yml), and added `test_sbom_check_mode_and_mismatch_detection` + `test_verify_local_rc_script_runs_honestly_and_deterministically`.
3. **`M7-DEF-03` — PostgreSQL RLS external package lacked an executable two-tenant test harness:**
   - `db/postgres/001_schema_rls.sql` defined RLS and `skillgraph_app`, but no turnkey SQL test transaction existed to prove unset-context fail-closed behavior, Tenant A/B isolation, `WITH CHECK` rejection, and append-only immutability on execution.
   - **Fix:** Created transactional, rollback-clean [`scripts/verify_postgres_rls.sql`](../scripts/verify_postgres_rls.sql) plus `test_postgres_verification_package_structure`, and documented exact execution in [`docs/EXTERNAL_VERIFICATION_RUNBOOK.md`](./EXTERNAL_VERIFICATION_RUNBOOK.md).
4. **`M7-DEF-04` — Documentation count reconciliation (`docs/PRODUCTION_READINESS_REPORT.md`, `docs/DEPLOYMENT_AND_OPERATIONS.md`):**
   - Updated `docs/PRODUCTION_READINESS_REPORT.md` to record all 5 preserved backups consistently and cross-link Milestone 7 verification scripts and deliverables; updated `docs/DEPLOYMENT_AND_OPERATIONS.md` §8 with exact verification commands.

---

## 3. Complete Verification Matrix (Post-Milestone 7 Edits)

| ID | Verification Check | Status | Method / Command | Exact Observed Result |
|---|---|---|---|---|
| `V-01` | Full pytest suite across Milestones 1–7 | `PASS` | `pytest tests -v` | Observed in Milestone 7 final run (`tests/test_workflows.py` 14 + `test_production_readiness.py` 24 + `M1` 7 + `M2` 7 + `M3` 6 + `M4` 4 + `M5` 7 + `M6` 3 + `M7` 5 = `77` tests) |
| `V-02` | SQLite migrations `001`–`007` & checksum parity | `PASS` | `scripts/migrate.py status` & `scripts/verify_local_rc.py` | Applied `[1..7]`, `pending: []`, `checksum_mismatches: []`, `integrity_check: ["ok"]`, `foreign_key_errors: 0`, `25` tables, `53` triggers, `31` explicit indexes |
| `V-03` | Persistent WAL-safe SQLite backups (`5` files) | `PASS` | `scripts/backup_restore.py verify` & `verify_local_rc.py` | `5/5` backups verified (`ok: true`, `meta_sha256_match: true`); dir `0o700`, latest `backups/skillgraph-20261227T201924Z.db` (`327,680` B, `0o600`, SHA-256 `2bd8d5b25a69415769ceece6aa91481de1573ae60c10f9336a6375bd3f004d5b`) |
| `V-04` | Frontend JS syntax & route/CSRF/storage scan | `PASS` | `node --check web/app.js` & `verify_local_rc.py` | Exit `0`; `93` FastAPI routes; `0` unlabeled controls, `0` empty buttons, `0` inline `on*=`, `0` `localStorage`/`sessionStorage`/browser Bearer tokens |
| `V-05` | HTTP security headers & uniform `500` error handling | `PASS` | `test_security_headers_and_error_responses` | `CSP`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, `COOP`, API `Cache-Control: no-store` verified |
| `V-06` | Production fail-closed config & deployment manifests | `PASS` | `verify_local_rc.py` & M6 rehearsal tests | Verified prod fail-closed defaults, `COOKIE_SECURE=true`, `ALLOW_SELF_REGISTRATION=false`, `read_only: true`, `cap_drop: ALL`, `no-new-privileges`, `0` secret hits |
| `V-07` | SBOM & lockfile offline parity & license screen | `PASS` | `scripts/generate_sbom.py --check` | `22/22` packages match `requirements.lock` & `.venv`; `0` GPL/AGPL/SSPL; `0` AI SDKs (`certifi` is `MPL-2.0`, legal clearance still pending) |
| `V-08` | SQLite vs PostgreSQL DDL static parity | `PASS` | `test_sqlite_vs_postgres_ddl_parity` & `verify_postgres_rls.sql` structure | Schema/index/constraint parity verified statically |
| `V-09` | Live PostgreSQL 15+ DDL & two-tenant `skillgraph_app` RLS test | `BLOCKED` | `psql -f db/postgres/001_schema_rls.sql && psql -f scripts/verify_postgres_rls.sql` | `psql`, `postgres`, `initdb`, `docker`, `podman`, `colima` absent locally |
| `V-10` | Online CVE vulnerability scan (`pip-audit`) | `BLOCKED` | `pip-audit -r requirements.lock` | `pip-audit` absent and local sandbox has no network access |
| `V-11` | Docker container build & isolated startup smoke test | `BLOCKED` | `docker build` / `docker compose up` | `docker`, `podman`, `colima` absent locally |
| `V-12` | Real-browser E2E & assistive-tech WCAG 2.2 AA audit | `BLOCKED` | Playwright / Chrome / NVDA / VoiceOver runbook | `playwright`, `google-chrome`, `chromium`, `firefox` absent locally |
| `V-13` | Off-host encrypted backup & live VM/TLS/NTP/CERT-In ops | `BLOCKED` | Hosting & IT infrastructure verification | Requires target college VM, TLS endpoint, off-host encrypted storage, NIC/NPL NTP |
| `V-14` | Independent external security assessment / pentest | `PENDING_EXTERNAL_REVIEW` | External reviewer package | Requires qualified independent security tester |
| `V-15` | External audit-log cryptographic anchoring decision | `PENDING_DECISION` | Architecture / governance decision | Trigger hash-chain stops normal SQL mutation, not host DBA file rewrite |
| `V-16` | DPDP minor/guardian consent, legal counsel, institutional pilot auth, `CONF-14`, rubric equivalence, Patent/IP | `PENDING_DECISION` | See `PRODUCTION_BLOCKER_OWNERSHIP_REGISTER.md` | Outside autonomous engineering authority |

---

## 4. Formal Gate Decisions (Four Separate Scopes)

1. **Decision A — Local Synthetic Development / Testing:** **`GO`**  
   Local deterministic FastAPI + SQLite execution using synthetic data, explicit dev flags, and zero paid external AI APIs is verified across `77` tests and all local safety controls.
2. **Decision B — Local Synthetic Release Candidate (`SKILLGRAPH_ENV=production` with synthetic DB):** **`CONDITIONAL GO`**  
   All offline RC gates (`scripts/verify_local_rc.py`, fail-closed config, 17-step synthetic pilot rehearsal, failure/recovery rehearsal, hardened container configs, backup/restore drill) pass locally; full RC promotion requires executing online `pip-audit -r requirements.lock` and the containerized startup smoke check on a networked Docker host.
3. **Decision C — Controlled Institutional Pilot (Real Student Data):** **`NO-GO`**  
   Prohibited until every pilot blocker in [`FINAL_PRODUCTION_READINESS_REGISTER.md`](./FINAL_PRODUCTION_READINESS_REGISTER.md) and [`PRODUCTION_BLOCKER_OWNERSHIP_REGISTER.md`](./PRODUCTION_BLOCKER_OWNERSHIP_REGISTER.md) is closed with signed evidence (written institutional authorization, DPDP `<18`/guardian & Form XIV/legal clearance, approved `CONF-14` & competency-level equivalence decision, live `pip-audit`, container smoke check, browser E2E + WCAG 2.2 audit, hosting/TLS/off-host backup SLA, NIC/NPL NTP & CERT-In 6-hour IR ownership, and independent security review).
4. **Decision D — Public Production Deployment:** **`NO-GO`**  
   Prohibited until Decision C gates pass PLUS live PostgreSQL 15+ two-tenant RLS execution (`scripts/verify_postgres_rls.sql`), multi-worker shared rate-limiting / external object storage cutover (if multi-instance/multi-college), external cryptographic audit-log anchoring resolution, and legal Patent/IP/trademark clearance (`SG-PATENT-06` & `SG-IP-41/42` currently `NO-GO / DEFERRED`).
