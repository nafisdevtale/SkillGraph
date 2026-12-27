# SkillGraph — Milestone 9 Final Assurance & Handover Readiness Report

- **Date:** `2026-12-27` UTC (`2026-12-28` IST)
- **Repository:** `https://github.com/nafisdevtale/SkillGraph.git` (`main...origin/main`)
- **Snapshot & Evidence Separation:**
  - Public remote commit history on `main`: `be117ca` -> `30a3d47` -> `9349da4` -> `254ed49fde1e4183e0fc118a9274f3c7ae89ad9e` -> `64e27d0255972164a14062d7aec8a030e998b636` -> `2d1dedb82cde1923b9fddb1e04f3e0dfeecaca35` -> `cb52efbb8919e22dbb5906d0a16d694f52fd3ce8` (current `main` and `origin/main` `HEAD`).
  - Historical resolved CI failures: Run #1 (`52170128723` on `30a3d47`), Run #2 (`52172352909` on `9349da4`), Run #3 (`52172697907` on `254ed49` — invalid `actions/setup-node@39370e39...` SHA), Run #4 (`52173666879` on `64e27d0` — `CHK-SQLITE-BACKUPS` path `backups/` excluded in clean checkout), and Run #5 (`52175059351` on `2d1dedb` — `generate_sbom.py --check` `.venv` path assumption).
  - Current published CI verification: **GitHub Actions Run #6 (`52176695660`) on `cb52efbb8919e22dbb5906d0a16d694f52fd3ce8` passed all `6/6` jobs (`success`)**, including `83 passed, 1 warning` in `pytest`, `generate_sbom.py --check` (`environment_mode="active_python_env"`, `22` components, `lock_sbom_match=true`, `installed_match=true`), `verify_local_rc.py --skip-backups --skip-live-db` (`PASS`), `pip-audit` (`0` vulnerabilities), PostgreSQL 16 RLS (`SKILLGRAPH_PG_RLS_VERIFY_OK`), hardened Docker smoke, Chromium E2E & WCAG 2.2 AA (`PASS` across `12` views), and fail-closed `release-gate`.
  - Current local working-tree state: uncommitted documentation-only handover reconciliation on top of `cb52efbb8919e22dbb5906d0a16d694f52fd3ce8` (no code, test, CI YAML, lockfile, SBOM, schema, or release-gate matrix edits).
- **Author:** Nafis Devtale
- **Incremental Spend:** INR 0 · **Mandatory External AI APIs:** 0 (`ai_model_in_use=false`, `agents_implemented=false`)

---

## 1. Assurance Classification & Scope Definitions

To prevent ambiguity between internal verification and external sign-off, every check in this report uses four strictly separated categories:

1. **Automated verification:** Deterministic checks executed by scripts, `pytest`, static linters, headless Chrome CDP DOM/contrast checks, and fail-closed `evaluate_release_gate.py`. **Automated verification never constitutes independent certification or human accessibility conformance.**
2. **Maintainer-executed verification:** Reproducible verification commands executed locally on synthetic fixtures by the development session (SQLite migration/restore drills, live `PostgreSQL 16.16` ephemeral container RLS verification, Docker runtime smoke checks, and `pip-audit`).
3. **Independent external review (`PENDING_EXTERNAL_REVIEW`):** Third-party assessments performed by reviewers independent of the codebase author (penetration testing `HO-10`, manual VoiceOver/NVDA/Orca assistive-technology accessibility testing `HO-09`). **Zero checks currently hold `independently_reviewed: true`.**
4. **Institutional authorization (`PENDING_DECISION` / `BLOCKED`):** Formal sign-off by partner college, guardian/legal counsel, programme/academic owners, and operational infrastructure leads (`HO-01`–`HO-08`, `HO-11`, `HO-12`).

---

## 2. Executive Assurance Summary

This assurance pass re-executed Milestone 8 verification commands on synthetic fixtures, aligned PostgreSQL versioning, hardened CI workflow pinning and fail-closed gate wiring, verified cross-layer traceability, and consolidated all non-automatable human handover obligations into [`FINAL_HANDOVER_CHECKLIST.md`](./FINAL_HANDOVER_CHECKLIST.md).

All **automated and maintainer-executed verification** on synthetic data passes for its recorded snapshot: prior Milestone 9 maintainer-executed runs (`2026-12-27T20:48..20:50Z` on the pre-commit working tree: `5` backups + restore drill, `pip-audit` `0` CVEs, live `PostgreSQL 16.16` `FORCE ROW LEVEL SECURITY` verification, hardened non-root read-only Docker runtime, and Chrome E2E + `12`-view automated WCAG 2.2 AA check) alongside post-correction local automated checks on the current local working tree (`83` pytest cases, SQLite `001`–`007` integrity, `git diff --check`, CI YAML parse, and fail-closed evaluation of [`FINAL_RELEASE_GATE_MATRIX.json`](./FINAL_RELEASE_GATE_MATRIX.json)).

All Milestone 9 technical findings (`M9-FND-01`..`M9-FND-04`), authoritative matrix binding (`M9-FND-06`), `setup-node` SHA and register reconciliation (`M9-FND-07`), CI clean-checkout backup reference repair (`M9-FND-08`), and SBOM active-environment detection repair (`M9-FND-09`) recorded in [`MILESTONE9_FINDINGS_REGISTER.md`](./MILESTONE9_FINDINGS_REGISTER.md) were published through commit `cb52efbb8919e22dbb5906d0a16d694f52fd3ce8` and verified across all `6/6` jobs of GitHub Actions Run #6 (`52176695660`). The current local working-tree changes are limited to uncommitted handover documentation reconciliation on top of `cb52efb`.

### Published CI Run #6 (`52176695660`) Observations, GitHub Governance & Preserved Technical Boundaries

- **CI Action Maintenance Warning (Non-Blocking):** Run #6 (`52176695660`) emitted GitHub Actions Node 20 deprecation warnings on all 6 jobs (`actions/checkout@11bd7190...`, `actions/setup-python@42375524...`, and `actions/setup-node@49933ea5...` targeting Node 20 and forced onto Node 24) alongside Node 24 `DEP0040` `punycode` warnings. Upgrading action majors remains a scheduled CI maintenance item (`.github/workflows/ci.yml` unchanged in this documentation reconciliation pass).
- **CI Scope & Maintainer-Local Distinction:** In CI (`python-test-and-static`), `verify_local_rc.py --skip-backups --skip-live-db` skips live DB/local gitignored `backups/` checks by flag, while PostgreSQL 16 RLS executes in its dedicated CI job (`postgres-rls-verify` -> `SKILLGRAPH_PG_RLS_VERIFY_OK`) and verified local SQLite backup evidence is tracked via [`VERIFICATION_EVIDENCE_INDEX.md`](./VERIFICATION_EVIDENCE_INDEX.md)#3.
- **GitHub Repository Governance State (`nafisdevtale/SkillGraph`):** Public repository (`private: false`, `default_branch: "main"`) currently has branch protection disabled on `main` (`protected: false`, `required_status_checks.enforcement_level: "off"`), `license: null` (no root `LICENSE` file), `description: null`, and `0` GitHub Releases. Enabling `main` branch protection with the 6 CI checks and resolving `LICENSE` remain governance actions prior to any pilot or production release.
- **Preserved Architectural & Governance Boundaries:** Application runtime uses FastAPI + SQLite (`db/postgres/001_schema_rls.sql` is PostgreSQL 16 CI-verified DDL not yet wired into app runtime), rate limiting and uploads are single-instance local (`CHK-OPS-MONITORING-DR` `BLOCKED`), external audit-log anchoring (`CHK-AUDIT-ANCHORING`) is unimplemented, and manual assistive-technology WCAG 2.2 AA review (`CHK-MANUAL-AT-WCAG`), independent pentesting (`CHK-INDEPENDENT-PENTEST`), DPDP/`<18`/legal review (`CHK-DPDP-LEGAL-GUARDIAN`), `CONF-14`/rubric equivalence (`CHK-CONF14-RUBRIC-DECISION`), institutional authorization (`CHK-INSTITUTIONAL-AUTH`), and IP/trademark clearance (`CHK-IP-TRADEMARK-CLEARANCE`) remain open. All programme locks (`A7: MANDATORILY_DISABLED`, `IV-09..IV-12: LOCKED`, `Phase V: LOCKED`, `UI-10: FAIL_CLOSED`, `CONF-14: OPEN_DECISION`, `Competency equivalence: UNRESOLVED_FAIL_CLOSED`, `Patent/IP: NO-GO / DEFERRED`, `ai_model_in_use=false`, `agents_implemented=false`, `INR 0`) remain strictly unchanged.

**Controlled institutional pilot (`NO-GO`) and public production (`NO-GO`) remain strictly blocked** pending independent external review, institutional infrastructure readiness, and legal/governance authorization.

---

## 3. Reconciled Technical, Security & Licensing Areas

1. **PostgreSQL Version Consistency:** Standardized [`docker-compose.yml`](../docker-compose.yml) and [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) on **`postgres:16-alpine`** (`PostgreSQL 16.16` verified via maintainer-executed container run with `db/postgres/001_schema_rls.sql` + `scripts/verify_postgres_rls.sql`, schema-compatible with `PostgreSQL 15+`). The live Python FastAPI application runtime remains on **SQLite**.
2. **CI Workflow Pinning & Integrity:** Verified immutable commit SHAs (`actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683` `v4.2.2`, `actions/setup-python@42375524e23c412d93fb67b49958b491fce71c38` `v5.4.0`, and `actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020` `v4.4.0`), enforced `permissions: contents: read`, required explicit `needs.*.result == 'success'` across all 5 upstream verification jobs before `release-gate`, and bound `release-gate` explicitly to `--evidence docs/FINAL_RELEASE_GATE_MATRIX.json`. After historical failed runs (`52172697907` on `254ed49`, `52173666879` on `64e27d0`, and `52175059351` on `2d1dedb`), **GitHub Actions Run #6 (`52176695660`) on published `HEAD` `cb52efbb8919e22dbb5906d0a16d694f52fd3ce8` completed with `6/6` jobs `success`** (`python-test-and-static`, `dependency-cve-scan`, `postgres-rls-verify`, `docker-runtime-smoke`, `browser-e2e-and-a11y`, and `release-gate`). All 6 jobs emitted non-blocking Node 20 deprecation warnings as the pinned actions were forced onto Node 24.
3. **Fail-Closed Release Gate Integrity:** [`scripts/evaluate_release_gate.py`](../scripts/evaluate_release_gate.py) defaults strictly to [`FINAL_RELEASE_GATE_MATRIX.json`](./FINAL_RELEASE_GATE_MATRIX.json), rejects superseded Milestone 8 evidence (`docs/RELEASE_GATE_EVIDENCE.json` or `milestone != 'M9'`), enforces UTC ISO-8601 timestamp parsing & `<=30`-day freshness, verifies `evidence_location` existence, requires `independently_reviewed=true` for external-review `PASS` claims, and omits any manual bypass option.
4. **Licensing & IP Boundaries:** Verified that **no root `LICENSE` file exists** in the repository. Third-party dependency notices (`22` pinned packages in `requirements.lock` / `sbom/cyclonedx-sbom.json`) are documented in [`DEPENDENCY_AND_LICENSE_AUDIT.md`](./DEPENDENCY_AND_LICENSE_AUDIT.md) (`certifi` is `MPL-2.0`). License selection, trademark (`SKILLGRAPH` Classes 9/41/42), copyright/Form XIV, and patent decisions (`SG-PATENT-06`, `SG-IP-41/42`) remain unresolved legal matters with zero clearance claims.

---

## 4. Preserved Mandatory Locks

- `A7 = MANDATORILY_DISABLED` (`ai_model_in_use = false`, `agents_implemented = false`)
- `IV-09..IV-12 = LOCKED`
- `Phase V = LOCKED`
- `UI-10 = FAIL_CLOSED`
- `CONF-14 = OPEN_DECISION`
- Competency-level rubric equivalence (`proficient`/`advanced`): `UNRESOLVED_FAIL_CLOSED`
- `Patent/IP = NO-GO / DEFERRED` (`SG-PATENT-06`, `SG-IP-41/42: NOT READY`)

---

## 5. Final Four Release Decisions

| Release Scope | Decision | Exact Passing Evidence (Automated & Maintainer-Executed) | Remaining Blockers / Conditions |
|---|---|---|---|
| **Local synthetic development** | **`GO`** | `7/7` required checks: pytest suite, SQLite `001`–`007` integrity (`53` triggers), `5/5` backups + restore drill, JS syntax & static a11y, production config/secret scan, SBOM `22/22`, preserved locks. | Synthetic data only; zero paid AI APIs; no real student data. |
| **Local synthetic release candidate** | **`GO`** | `11/11` required checks: dev checks + maintainer-executed & GitHub Actions Run #6 (`52176695660` on `cb52efb`) `pip-audit` (`0` CVEs), hardened Docker build/runtime (`uid=10001`, `--read-only`, `--cap-drop=ALL`, `/api/health/ready` `200`, `/api/auth/register` `403`), Chrome E2E & automated WCAG 2.2 AA (`12` views, `0` issues), PostgreSQL 16 RLS (`SKILLGRAPH_PG_RLS_VERIFY_OK`), SBOM parity (`active_python_env`, `22` components), and `release-gate` (`6/6` CI jobs `success`). | Neither pilot nor production authorized; `main` branch protection disabled and `LICENSE` absent on GitHub; CI Node 20 action deprecation warning logged. |
| **Controlled institutional pilot (real student data)** | **`NO-GO`** | `12/18` checks (includes maintainer-executed `PostgreSQL 16.16` RLS isolation test). | Blocked by `6` open checks (`HO-01`–`HO-10`): institutional pilot authorization, DPDP `<18` consent/legal/license/retention/grievance review, `CONF-14` & rubric decisions, target VM/TLS/off-host backup/NTP/CERT-In ops, independent manual AT WCAG review, and independent penetration test. |
| **Public production deployment** | **`NO-GO`** | `12/22` checks. | Blocked by all `6` pilot blockers + external audit anchoring (`HO-11`), multi-instance PG adapter/rate-limiter/object storage/DR (`CHK-OPS-MONITORING-DR`), IP/trademark/licensing clearance (`HO-03`, `HO-12`), and formal launch authorization (`CHK-PUBLIC-PROD-AUTH`). |

---

## 6. Authoritative Handover Artifacts

- [`FINAL_RELEASE_GATE_MATRIX.json`](./FINAL_RELEASE_GATE_MATRIX.json)
- [`REQUIREMENT_IMPLEMENTATION_TRACEABILITY.md`](./REQUIREMENT_IMPLEMENTATION_TRACEABILITY.md)
- [`FINAL_HANDOVER_CHECKLIST.md`](./FINAL_HANDOVER_CHECKLIST.md)
- [`MILESTONE9_FINDINGS_REGISTER.md`](./MILESTONE9_FINDINGS_REGISTER.md)
