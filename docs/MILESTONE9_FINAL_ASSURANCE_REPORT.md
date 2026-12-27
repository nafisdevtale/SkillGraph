# SkillGraph — Milestone 9 Final Assurance & Handover Readiness Report

**Date:** `2026-12-27` UTC (`2026-12-28` IST)  
**Repository:** `https://github.com/nafisdevtale/SkillGraph.git` (`main...origin/main`, base commit `be117ca`, uncommitted Milestones 1–9 working tree)  
**Maintainer / Author:** Nafis Devtale  
**Incremental Spend:** INR 0 · **Mandatory External AI APIs:** 0 (`ai_model_in_use=false`, `agents_implemented=false`)

---

## 1. Executive Summary & Independent Assurance Verdict

This final assurance audit independently re-executed Milestone 8 evidence, audited PostgreSQL version alignment, CI job integrity, fail-closed release-gate logic, security/privacy controls, cross-layer traceability, and human handover obligations without adding product features or altering Git history.

All **technical verifications executable on synthetic fixtures** (`83` pytest cases, SQLite `001`–`007` integrity, `5` verified backups + live restore drill, `pip-audit` `0` CVEs, live `PostgreSQL 16.16` two-tenant `FORCE ROW LEVEL SECURITY` verification, hardened non-root read-only Docker container runtime, real Google Chrome `159` E2E + `12`-view automated WCAG 2.2 AA audit, and fail-closed release gate evaluation) **PASS cleanly**.

Four discrepancies/defects surfaced during Milestone 9 (`M9-FND-01`..`M9-FND-04` in [`MILESTONE9_FINDINGS_REGISTER.md`](./MILESTONE9_FINDINGS_REGISTER.md)) were remediated and covered by automated regression tests in [`tests/test_milestone9_final_assurance.py`](../tests/test_milestone9_final_assurance.py).

**Real-student institutional pilot (`NO-GO`) and public production (`NO-GO`) remain strictly blocked** by unresolved external reviews and human/legal/institutional decisions recorded in [`FINAL_HANDOVER_CHECKLIST.md`](./FINAL_HANDOVER_CHECKLIST.md).

---

## 2. Reconciled Technical Areas

1. **PostgreSQL Version Consistency:** Resolved mismatch between `docker-compose.yml` (`postgres:17-alpine`), `.github/workflows/ci.yml` (`postgres:16-alpine`), and docs (`PostgreSQL 15+`). Standardized Compose and CI on **`postgres:16-alpine`** (`PostgreSQL 16.16` live-verified with `db/postgres/001_schema_rls.sql` + `scripts/verify_postgres_rls.sql`, compatible with PostgreSQL 15+), verified `docker compose config --quiet`, and added a regression test.
2. **CI Workflow Integrity:** Confirmed top-level `permissions: contents: read`, commit-SHA pinning on third-party actions, loopback-only PostgreSQL service (`127.0.0.1:5432`), zero secret printing or deployment steps, fixed `docker-runtime-smoke`'s `POST /api/auth/register` payload so it exercises fail-closed `403` rather than `422` (`M9-FND-01`), added Compose config validation, and enforced explicit `needs.*.result == 'success'` across all 5 upstream jobs on `release-gate`.
3. **Fail-Closed Release-Gate Integrity:** Hardened [`scripts/evaluate_release_gate.py`](../scripts/evaluate_release_gate.py) to parse timezone-aware UTC ISO-8601 timestamps, reject stale (`>30` days) or future timestamps, require existing `evidence_location` files, enforce boolean `blocks_scopes`, reject false `PASS` entries missing `independently_reviewed=true` on external reviews, and expose zero bypass/force CLI flags.
4. **Security & Privacy Assurance:** Re-verified 5-role RBAC + tenant triggers, append-only audit/history tables, HttpOnly + in-memory CSRF session hygiene, bounded upload MIME/XSS validation, redacted JSON logging, unranked recruiter privacy boundaries, and erasure redaction (`83/83` tests).

---

## 3. Preserved Mandatory Locks

- `A7 = MANDATORILY_DISABLED` (`ai_model_in_use = false`, `agents_implemented = false`)
- `IV-09..IV-12 = LOCKED`
- `Phase V = LOCKED`
- `UI-10 = FAIL_CLOSED`
- `CONF-14 = OPEN_DECISION`
- Competency-level rubric equivalence (`proficient`/`advanced`): `UNRESOLVED_FAIL_CLOSED`
- `Patent/IP = NO-GO / DEFERRED` (`SG-PATENT-06`, `SG-IP-41/42: NOT READY`)

---

## 4. Final Four Release Decisions

| Release Scope | Decision | Exact Passing Evidence | Remaining Blockers / Conditions |
|---|---|---|---|
| **Local synthetic development** | **`GO`** | `7/7` required checks: `83/83` pytest, SQLite `001`–`007` integrity (`53` triggers), `5/5` verified backups + restore drill, JS syntax & static a11y, production config/secret scan, SBOM `22/22`, preserved locks. | Synthetic data only; zero paid AI APIs; local dev flags explicit. |
| **Local synthetic release candidate** | **`GO`** | `11/11` required checks: all dev checks PLUS online `pip-audit` (`0` CVEs), hardened Docker build/runtime (`uid=10001`, `--read-only`, `--cap-drop=ALL`, `/api/health/ready` `200`, `/api/auth/register` `403`), Chrome `159` E2E & automated WCAG 2.2 AA (`12` views, `0` issues). | Strictly prohibited from claiming institutional pilot or public production readiness. |
| **Controlled institutional pilot (real student data)** | **`NO-GO`** | `12/18` checks (includes live `PostgreSQL 16.16` `FORCE ROW LEVEL SECURITY` isolation proof). | Blocked by `6` open checks (`HO-01`–`HO-10`): institutional pilot authorization, DPDP `<18` parental consent/legal/retention/grievance review, `CONF-14` & rubric equivalence decisions, target VM/TLS/off-host backup/NTP/CERT-In ops, manual screen-reader AT review, and independent penetration test. |
| **Public production deployment** | **`NO-GO`** | `12/22` checks. | Blocked by all `6` pilot blockers PLUS external audit-log anchoring (`HO-11`), multi-instance rate-limiter/object storage/DR (`CHK-OPS-MONITORING-DR`), IP/trademark clearance (`HO-12`), and formal launch sign-off (`CHK-PUBLIC-PROD-AUTH`). |

---

## 5. Consolidated Handover Documents

- [`REQUIREMENT_IMPLEMENTATION_TRACEABILITY.md`](./REQUIREMENT_IMPLEMENTATION_TRACEABILITY.md)
- [`FINAL_HANDOVER_CHECKLIST.md`](./FINAL_HANDOVER_CHECKLIST.md)
- [`FINAL_RELEASE_GATE_MATRIX.json`](./FINAL_RELEASE_GATE_MATRIX.json)
- [`MILESTONE9_FINDINGS_REGISTER.md`](./MILESTONE9_FINDINGS_REGISTER.md)
