# SkillGraph — Proof to Opportunity

**Synthetic-data-first, human-reviewed competency and placement readiness platform.**

SkillGraph connects student evidence, independent human rubric verification, deterministic eligibility & skill-gap closure workflows, and college-scoped placement orchestration.

## Current Implementation & Architecture Boundaries

- **Application runtime:** Python FastAPI (`app/main.py`) + **SQLite** (`skillgraph.db`, non-destructive migrations `001`–`007` via `app/migrations.py` & `scripts/migrate.py`).
- **PostgreSQL status:** PostgreSQL DDL and Row-Level Security (`db/postgres/001_schema_rls.sql`) plus transactional two-tenant `skillgraph_app` RLS tests (`scripts/verify_postgres_rls.sql`) have been verified against `PostgreSQL 16` (`postgres:16-alpine`), **but the Python application runtime has NOT migrated to PostgreSQL**. Multi-college production scaling still requires a PostgreSQL driver adapter and shared rate-limit/object storage.
- **Human verification mandatory:** Submitted evidence (`submitted`) never verifies skills automatically. Competency verification requires human assessor rubric scoring (`0–4` across understanding, independent execution, and validation) with expiry tracking (`30–730` days). Non-`"verified"` skill levels (`proficient`/`advanced`) fail closed (`unknown_pending_verification`) until a rubric equivalence contract is formally approved.
- **AI features and autonomous agents are disabled:** `GET /api/health` reports `"ai_model_in_use": false` and `"agents_implemented": false`. Zero external paid AI APIs or AI SDKs are installed or required (`A7: MANDATORILY_DISABLED`, INR 0 spend).
- **Synthetic data only:** All seeded accounts, institutions, and verification tests use synthetic data. Never load real student records, credentials, or production secrets into a local or demo instance.

## Reproducible Installation & Local Quick Start

Tested with **Python 3.14** using pinned lockfile dependencies ([`requirements.lock`](./requirements.lock)):

```bash
cd skillgraph-quasar-mvp
python3 -m venv .venv
source .venv/bin/activate   # Windows PowerShell: .venv\Scripts\Activate.ps1
python3 -m pip install --no-cache-dir -r requirements.lock

# Explicit local synthetic development startup (fail-closed production defaults stay off unless configured):
export SKILLGRAPH_ENV=development
export SKILLGRAPH_ENABLE_DEMO=true
export SKILLGRAPH_SEED_DEMO=true
export SKILLGRAPH_COOKIE_SECURE=false
export SKILLGRAPH_EXPOSE_DOCS=true
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

- Local UI: `http://127.0.0.1:8000/` · OpenAPI docs (dev only when `SKILLGRAPH_EXPOSE_DOCS=true`): `http://127.0.0.1:8000/docs`.
- Synthetic demo credentials (disabled when `SKILLGRAPH_ENV=production`): password **`DemoPass123!`** for seeded accounts (`rahul@northstar.demo`, `officer@northstar.demo`, `reviewer@northstar.demo`, `admin@northstar.demo`, `recruiter@northstar.demo`, `aarav@harbor.demo`, `officer@harbor.demo`, `platform@skillgraph.demo`). Never reuse demo passwords in staging or production.
- For production container/environment deployment configuration, see [`.env.example`](./.env.example), [`Dockerfile`](./Dockerfile), [`docker-compose.yml`](./docker-compose.yml), and [`docs/DEPLOYMENT_AND_OPERATIONS.md`](./docs/DEPLOYMENT_AND_OPERATIONS.md).

## Verification & Fail-Closed Release Gate

```bash
python3 -m pytest tests -v
node --check web/app.js
python3 scripts/generate_sbom.py --check
python3 scripts/migrate.py status
python3 scripts/verify_local_rc.py
python3 scripts/evaluate_release_gate.py --evidence docs/FINAL_RELEASE_GATE_MATRIX.json --target-scope local_synthetic_rc
```

- **Local synthetic development & local synthetic release candidate:** **`GO`** (maintainer-executed & automated verification complete across `83` tests, SQLite `001`–`007`, hardened Docker runtime, Chrome E2E & automated WCAG 2.2 AA checks, and `pip-audit`).
- **Controlled institutional pilot (real student data):** **`NO-GO`**
- **Public production deployment:** **`NO-GO`**
- **Pending external reviews & human governance decisions:** Independent external penetration testing and manual assistive-technology (VoiceOver/NVDA/Orca) WCAG 2.2 AA verification remain `PENDING_EXTERNAL_REVIEW`; institutional authorization, DPDP `<18` parental consent, `CONF-14`, rubric equivalence, hosting/TLS/off-host backup/CERT-In ops, external audit-log anchoring, and IP/legal review remain `PENDING_DECISION` / `BLOCKED` in [`docs/FINAL_HANDOVER_CHECKLIST.md`](./docs/FINAL_HANDOVER_CHECKLIST.md).

## Repository Layout

- `app/` — FastAPI routes (`app/main.py`), fail-closed settings (`app/config.py`), auth/upload/logging security (`app/security.py`), migrations `001`–`007` (`app/migrations.py`), SQLite store (`app/store.py`).
- `web/` — Vanilla ES module frontend (`web/index.html`, `web/styles.css`, `web/app.js`), using `HttpOnly` cookies + in-memory `X-CSRF-Token`.
- `db/postgres/001_schema_rls.sql` — PostgreSQL 16 schema specification (`FORCE ROW LEVEL SECURITY`, `skillgraph_app` `NOBYPASSRLS`).
- `scripts/` — Migration CLI, WAL-safe backup/restore CLI, SBOM `--check` generator, PostgreSQL RLS harness, Chrome CDP E2E runner, offline RC verifier, and fail-closed release gate evaluator.
- `tests/` — Automated verification suites (`tests/test_workflows.py` through `tests/test_milestone9_final_assurance.py`).
- `docs/` — Operational guides, dependency audit, traceability matrix, final handover checklist, and authoritative release-gate matrix ([`docs/FINAL_RELEASE_GATE_MATRIX.json`](./docs/FINAL_RELEASE_GATE_MATRIX.json)).

## Licensing, Dependencies & Legal Notices

- **Root repository license:** **No root `LICENSE` file is currently present in this repository.** Selecting and adding an explicit repository license remains an unresolved legal decision (`HO-03` in [`docs/FINAL_HANDOVER_CHECKLIST.md`](./docs/FINAL_HANDOVER_CHECKLIST.md)).
- **Third-party dependencies:** Pinned in [`requirements.lock`](./requirements.lock) and cataloged in [`sbom/cyclonedx-sbom.json`](./sbom/cyclonedx-sbom.json) and [`docs/DEPENDENCY_AND_LICENSE_AUDIT.md`](./docs/DEPENDENCY_AND_LICENSE_AUDIT.md). Observed packages are permissive except `certifi` (`MPL-2.0`), whose compatibility with the final repository distribution license requires qualified legal review.
- **No IP, patent, or trademark claims:** Patent, copyright registration, and trademark (`SKILLGRAPH`) clearance remain `NO-GO / DEFERRED` (`HO-12`); nothing in this repository constitutes legal, patentability, ownership, or trademark clearance.
