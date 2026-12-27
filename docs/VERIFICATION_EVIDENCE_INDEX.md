# SkillGraph — Verification Evidence Index

- **Milestone 7 Baseline Snapshot (Sections 1–3 hashes below):** `2026-12-28` (`be117ca` + Milestone 1–7 pack; `.github/workflows/ci.yml`, `scripts/generate_sbom.py`, `scripts/verify_local_rc.py`, gate matrices, and M8–M9 tests were subsequently updated through published `HEAD` `cb52efbb8919e22dbb5906d0a16d694f52fd3ce8`, passing all `6/6` jobs of GitHub Actions Run #6 [`52176695660`](https://github.com/nafisdevtale/SkillGraph/actions/runs/52176695660) — use [`FINAL_RELEASE_GATE_MATRIX.json`](./FINAL_RELEASE_GATE_MATRIX.json) for authoritative current gate status).
- **CI vs Maintainer-Local Reconciliation:** In Run #6 (`52176695660`), `scripts/generate_sbom.py --check` passed under `environment_mode="active_python_env"` (`22` packages matching `requirements.lock` and `sbom/`), and CI executed `scripts/verify_local_rc.py --skip-backups --skip-live-db` (`PASS`, skipping gitignored `backups/` and local live DB because clean CI checkouts do not contain `backups/`, while Section 3 below records the five persistent maintainer SQLite backups and job `postgres-rls-verify` exercises live PostgreSQL 16 RLS).

---

## 1. Automated Verification Scripts & Reproducible Tooling

| Artifact | Purpose | Bytes | SHA-256 |
|---|---|---|---|
| [`scripts/verify_local_rc.py`](../scripts/verify_local_rc.py) | Non-mutating Milestone 7 RC verifier (migrations, SQLite integrity/triggers, 5 backups, SBOM/lock parity, a11y/routes, prod hardening, secret scan, honest `BLOCKED` tooling check) | `14640` | `57cf06a369223b23b70691cd1d750fa4569e73fd7a54f8d202de4417cfe19b9d` |
| [`scripts/verify_postgres_rls.sql`](../scripts/verify_postgres_rls.sql) | Transactional (`ROLLBACK`) live PostgreSQL 15+ two-tenant RLS isolation, unset-context fail-closed, `WITH CHECK`, and immutability trigger verification | `5509` | `4cb29d732c9019d59a0eb1dbf438e314e5798295e7bc655fdcdad86f334360f0` |
| [`scripts/generate_sbom.py`](../scripts/generate_sbom.py) | CycloneDX 1.5 SBOM & `requirements.lock` generator + `--check` drift verifier | `5026` | `b33b47320eff3a2c561ff6d6b317512b8f4b3ea7002a1c6a83a9b3a0363c54f9` |
| [`scripts/backup_restore.py`](../scripts/backup_restore.py) | WAL-safe SQLite backup (`0o700` dir, `0o600` files), SHA-256 verification, and restore CLI | `4889` | `7cee60b646a97a98a038ea058dc6a717122e99469c13709e9db0de911cc8b174` |
| [`scripts/migrate.py`](../scripts/migrate.py) | Non-destructive migration CLI (`status`, `upgrade`, `bootstrap-admin`) | `4175` | `38f71ab958748c6b2688ede39c8dad871ec95aaa5f39a428768d6d7f52d08f2d` |

---

## 2. Core Application, Database & Deployment Artifacts

| Artifact | Purpose | Bytes | SHA-256 |
|---|---|---|---|
| [`app/main.py`](../app/main.py) | FastAPI application (`93` method+path routes, security headers, zero AI agents) | `223955` | `2f030d5c47a8bc0156e2820b829ca8ab1502ba3fe89490e74da20e853adfd73f` |
| [`app/config.py`](../app/config.py) | Fail-closed environment settings & `validate_production_config()` | `5372` | `b6824c77841c97390509c76dc0173601f5e253c0b3aed654be6562989f23ab3c` |
| [`app/security.py`](../app/security.py) | PBKDF2-SHA256 600k, upload validation, rate limiter, structured log redaction | `11148` | `b64a52a45c1ec15e9e18c06e197bff21fab5c8b2ce634c131042784daf8e32a` |
| [`app/migrations.py`](../app/migrations.py) | Non-destructive SQLite migrations `001`–`007` (`25` tables, `53` triggers, `31` explicit indexes) | `54753` | `cda0a78054f3741edb42a01592f2002e02cf9b5da6e1ae49120648c30b1f278a` |
| [`app/store.py`](../app/store.py) | SQLite WAL connection helper, hash-chained audit logging | `9126` | `8831c2267eb05d62de896a6cb03601188c191bcc3efc14fb450198587bb0a411` |
| [`db/postgres/001_schema_rls.sql`](../db/postgres/001_schema_rls.sql) | Mirrored PostgreSQL 15+ DDL with `FORCE ROW LEVEL SECURITY` & `skillgraph_app` (`NOBYPASSRLS`) | `29198` | `6328bd7f155974bd9bdecc954b864d8a09a17f07836480991eb201f54bee2c60` |
| [`web/app.js`](../web/app.js) | Single-page frontend (`aria-label` fixes applied in M7, `node --check` clean) | `109158` | `a02e6ed95fcbaa46436ae6573039a8bbc751dfe97d761edbf2fe035b2db156d4` |
| [`web/index.html`](../web/index.html) | Base HTML landmark shell (`lang="en"`, `aria-live="polite"`) | `480` | `6e6dcef8b2bd695e2b7f566f3843addd1a5f039f58f65ddf3cee5111a4b74add` |
| [`web/styles.css`](../web/styles.css) | Theme, `.skip-link`, `:focus-visible`, `.alert.error` styles | `9628` | `5116aa8feab0223adab0a7b00af4487afe9e0a7b3c0ef28804c56fb3901989ac` |
| [`requirements.lock`](../requirements.lock) | Pinned `22` non-pip runtime/test Python packages | `453` | `970e184068c3ec064dab7783edc75d4c131a5d0116ad810531b0a49c93e4f23` |
| [`sbom/cyclonedx-sbom.json`](../sbom/cyclonedx-sbom.json) | CycloneDX 1.5 SBOM matching `requirements.lock` (`22` components) | `5107` | `6e464886c116c850a7068f997963e121fd0f17289aa51bcba3070ce9150cd2d6` |
| [`Dockerfile`](../Dockerfile) | Hardened container image (`USER skillgraph`, `COOKIE_SECURE=true`, `127.0.0.1` forwarded ips) | `1123` | `cb16ffd04726356f64e796c765ea9a42fa4c2c3646c49f8f48aeec2d6e86a5c4` |
| [`docker-compose.yml`](../docker-compose.yml) | Hardened compose stack (`read_only: true`, `cap_drop: ALL`, `no-new-privileges`, opt-in PG) | `1897` | `f961baf7045f943a38fc5ea5a8330c51822b73a4de2b5c76d6caeae201e8d395` |
| [`.env.example`](../.env.example) | Production-safe fail-closed environment template | `1208` | `b21ac9adc3e76d8f939dd32fe520bc252301daf114bbba3bfeebeebdbc11bde4` |
| [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) | CI workflow (`pytest`, `node --check`, `generate_sbom --check`, `verify_local_rc`, `pip-audit`) | `974` | `072981e351a4fee7d97894e06a3936d85b919a42e8eea168f526b03d66dc5f80` |

---

## 3. Preserved Persistent SQLite Backups (`./backups/`, Mode `0o700`)

| Backup File | Milestone Stage | Size (B) | File Mode | SHA-256 | Integrity & Meta Check |
|---|---|---|---|---|---|
| `backups/skillgraph-20261227T194734Z.db` | Pre-Migration `005` (`schema_migrations=4`) | `200704` | `0o644` | `87cff675142f8623aec3a4b9a8c3fcc9a18978ba7613964e952fb5a782049e4e` | `ok: true` (`meta_sha256_match: true`) |
| `backups/skillgraph-20261227T195452Z.db` | Pre-Migration `006` (`schema_migrations=5`) | `208896` | `0o644` | `75d1a47d75d115ae8f833d0621b83064861f05e7d4ea135394ebfad8a45405be` | `ok: true` (`meta_sha256_match: true`) |
| `backups/skillgraph-20261227T200400Z.db` | Pre-Migration `007` (`schema_migrations=6`) | `258048` | `0o644` | `eb9b858b24e4d86939a95519f0807486dde690e03943332fac75b94a7f27e509` | `ok: true` (`meta_sha256_match: true`) |
| `backups/skillgraph-20261227T201501Z.db` | Pre-Milestone 5 (`schema_migrations=7`) | `327680` | `0o644` | `2bd8d5b25a69415769ceece6aa91481de1573ae60c10f9336a6375bd3f004d5b` | `ok: true` (`meta_sha256_match: true`) |
| `backups/skillgraph-20261227T201924Z.db` | Pre-Milestone 6 (`schema_migrations=7`, hardened perm) | `327680` | `0o600` | `2bd8d5b25a69415769ceece6aa91481de1573ae60c10f9336a6375bd3f004d5b` | `ok: true` (`meta_sha256_match: true`) |

---

## 4. Automated Test Suites (`tests/`)

- `tests/test_workflows.py` — `14` baseline workflow tests
- `tests/test_production_readiness.py` — `24` readiness + adversarial regression tests (`15 + 9`)
- `tests/test_milestone1_placement_workflow.py` — `7` Milestone 1 tests
- `tests/test_milestone2_eligibility_and_oversight.py` — `7` Stage B regression + Milestone 2 tests
- `tests/test_milestone3_skill_gap_closure.py` — `6` Milestone 3 skill-gap closure tests
- `tests/test_milestone4_placement_orchestration.py` — `4` Milestone 4 placement orchestration tests
- `tests/test_milestone5_hardening_and_adversarial.py` — `7` Milestone 5 hardening & PG DDL parity tests
- `tests/test_milestone6_release_rehearsal.py` — `3` Milestone 6 17-step synthetic rehearsal & config hardening tests
- `tests/test_milestone7_verification_closure.py` — `5` Milestone 7 accessible-name, SBOM `--check`, `verify_local_rc`, header, and PG verification package tests
- `tests/test_milestone8_release_gate.py` — `3` Milestone 8 PostgreSQL DDL-vs-RLS schema alignment, fail-closed release-gate evaluator, and CI job coverage tests
- `tests/test_milestone9_final_assurance.py` — `3` Milestone 9 PostgreSQL version alignment, CI non-skip & payload check, and adversarial release-gate tests
- **Total Verified Suite:** `83` automated tests.

---

## 5. Governance & Documentation Index (`docs/`)

- **Milestone 9 Final Assurance & Handover Pack:**
  - [`docs/MILESTONE9_FINAL_ASSURANCE_REPORT.md`](./MILESTONE9_FINAL_ASSURANCE_REPORT.md)
  - [`docs/REQUIREMENT_IMPLEMENTATION_TRACEABILITY.md`](./REQUIREMENT_IMPLEMENTATION_TRACEABILITY.md)
  - [`docs/FINAL_HANDOVER_CHECKLIST.md`](./FINAL_HANDOVER_CHECKLIST.md)
  - [`docs/FINAL_RELEASE_GATE_MATRIX.json`](./FINAL_RELEASE_GATE_MATRIX.json)
  - [`docs/MILESTONE9_FINDINGS_REGISTER.md`](./MILESTONE9_FINDINGS_REGISTER.md)
- **Milestone 8 Release Control & Verification Execution Pack:**
  - [`docs/MILESTONE8_EXTERNAL_TECHNICAL_VERIFICATION_REPORT.md`](./MILESTONE8_EXTERNAL_TECHNICAL_VERIFICATION_REPORT.md)
  - [`docs/RELEASE_GATE_SPECIFICATION.md`](./RELEASE_GATE_SPECIFICATION.md)
  - [`docs/RELEASE_GATE_EVIDENCE.json`](./RELEASE_GATE_EVIDENCE.json)
  - [`docs/EXTERNAL_VERIFICATION_EXECUTION_RESULTS.md`](./EXTERNAL_VERIFICATION_EXECUTION_RESULTS.md)
  - [`docs/MILESTONE8_DEFECT_AND_REMEDIATION_REGISTER.md`](./MILESTONE8_DEFECT_AND_REMEDIATION_REGISTER.md)
  - [`scripts/evaluate_release_gate.py`](../scripts/evaluate_release_gate.py)
  - [`scripts/verify_browser_e2e.mjs`](../scripts/verify_browser_e2e.mjs)
- **Milestone 7 Closure Pack:**
  - [`docs/MILESTONE7_EXTERNAL_VERIFICATION_REPORT.md`](./MILESTONE7_EXTERNAL_VERIFICATION_REPORT.md)
  - [`docs/FINAL_PRODUCTION_READINESS_REGISTER.md`](./FINAL_PRODUCTION_READINESS_REGISTER.md)
  - [`docs/EXTERNAL_VERIFICATION_RUNBOOK.md`](./EXTERNAL_VERIFICATION_RUNBOOK.md)
  - [`docs/PRODUCTION_BLOCKER_OWNERSHIP_REGISTER.md`](./PRODUCTION_BLOCKER_OWNERSHIP_REGISTER.md)
  - [`docs/VERIFICATION_EVIDENCE_INDEX.md`](./VERIFICATION_EVIDENCE_INDEX.md) (this file)
- **Operational & Audit Guides:**
  - [`docs/PRODUCTION_READINESS_REPORT.md`](./PRODUCTION_READINESS_REPORT.md) (cumulative M1–M6 engineering summary)
  - [`docs/DEPLOYMENT_AND_OPERATIONS.md`](./DEPLOYMENT_AND_OPERATIONS.md)
  - [`docs/DEPENDENCY_AND_LICENSE_AUDIT.md`](./DEPENDENCY_AND_LICENSE_AUDIT.md)
- **Historical Milestone-0 Hackathon Baseline (Superseded for Production Gates):**
  - [`docs/ARCHITECTURE.md`](./ARCHITECTURE.md), [`docs/REQUIREMENTS.md`](./REQUIREMENTS.md), [`docs/SUBMISSION.md`](./SUBMISSION.md) (`2026-12-03`, preserved unchanged as baseline reference).
