# SkillGraph — External Verification Runbook

**Purpose:** Self-contained, INR 0 / open-source-only execution guide for every verification check that cannot run inside this offline local macOS sandbox (`psql`/`postgres`, `docker`/`podman`/`colima`, `pip-audit`, Chromium/Playwright absent).  
**Constraint:** Use **synthetic data only** during every verification step. Never import real learner data before Decision C (`NO-GO` lifted).

---

## 1. Live PostgreSQL 15+ Migration & Two-Tenant RLS Test (`PRG-10`)

**Prerequisites:** PostgreSQL 15+ server (`psql`), superuser/schema-owner access to an isolated disposable database.

```bash
createdb skillgraph_rls_verify
psql -d skillgraph_rls_verify -v ON_ERROR_STOP=1 -f db/postgres/001_schema_rls.sql
psql -d skillgraph_rls_verify -v ON_ERROR_STOP=1 -f scripts/verify_postgres_rls.sql
dropdb skillgraph_rls_verify
```

**What [`scripts/verify_postgres_rls.sql`](../scripts/verify_postgres_rls.sql) proves:**
1. Seeds synthetic Tenant `9101` (`alpha-rls-test`) and Tenant `9102` (`beta-rls-test`) across `users`, `claims`, `evidence`, `jobs`, `audit_events`, and `eligibility_decisions`.
2. Switches session to `SET LOCAL ROLE skillgraph_app` (non-superuser, `NOBYPASSRLS`).
3. Resets `app.current_tenant_id` and asserts **0 rows** leak across `users`, `claims`, and `audit_events` (`FAIL_CLOSED_VIOLATION` otherwise).
4. Sets `app.current_tenant_id = '9101'`, verifies Tenant `9101` rows only (`0` Tenant `9102` rows), and asserts cross-tenant `INSERT` fails with `insufficient_privilege` under RLS `WITH CHECK`.
5. Repeats isolation check for `app.current_tenant_id = '9102'`.
6. Asserts `UPDATE` on `audit_events` and `DELETE` on `eligibility_decisions` fail cleanly, then finishes with `ROLLBACK;`.

**Pass Criterion:** Exit code `0` with zero raised exceptions. Capture full stdout/stderr log and DB server `SELECT version();` output.

---

## 2. Online Dependency CVE Scan (`pip-audit`) (`PRG-09`)

**Prerequisites:** Networked host or GitHub Actions CI runner (`.github/workflows/ci.yml`).

```bash
python3 -m venv /tmp/sg-audit-venv
/tmp/sg-audit-venv/bin/pip install --no-cache-dir pip-audit
python3 scripts/generate_sbom.py --check
/tmp/sg-audit-venv/bin/pip-audit -r requirements.lock --format json -o /tmp/pip-audit-report.json
/tmp/sg-audit-venv/bin/pip-audit -r requirements.lock
rm -rf /tmp/sg-audit-venv
```

**Pass Criterion:** Exit code `0` (`No known vulnerabilities found`) AND `scripts/generate_sbom.py --check` returns `{"ok": true, "lock_sbom_match": true}`. If any CVE is reported, patch/upgrade pinned dependencies, re-run `python3 scripts/generate_sbom.py`, re-run `pytest tests -v`, and store `/tmp/pip-audit-report.json` as audit evidence.

---

## 3. Isolated Docker Build & Container Startup Smoke Test (`PRG-11`)

**Prerequisites:** Docker Engine / Docker Compose v2.

```bash
export SKILLGRAPH_SIGNING_KEY="$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
docker compose build
docker compose up -d skillgraph
sleep 5
docker compose ps
curl -fsS http://127.0.0.1:8000/api/health
curl -fsS http://127.0.0.1:8000/api/health/ready
# Negative fail-closed registration check (must be 403):
curl -s -o /dev/null -w "%{http_code}\n" -X POST http://127.0.0.1:8000/api/auth/register \
  -H "Content-Type: application/json" -d '{}'
docker compose down -v
```

*(Optional PostgreSQL profile check:)* `POSTGRES_PASSWORD="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')" docker compose --profile postgres up -d postgres` -> verify `pg_isready` and `db/postgres/001_schema_rls.sql` init log -> `docker compose --profile postgres down -v`.

**Pass Criterion:** Container reaches `healthy` state under `read_only: true` + `cap_drop: ALL` + `USER skillgraph`; `/api/health` returns `{"status": "ok", "ai_model_in_use": false, "agents_implemented": false}`; `/api/health/ready` returns `200`; `/api/auth/register` returns `403`.

---

## 4. Real-Browser End-to-End Test Plan (Playwright / Chromium, Synthetic Only) (`PRG-12`)

**Prerequisites:** Free open-source Playwright + Chromium in an ephemeral virtual environment against a local synthetic server.

```bash
# Run against disposable synthetic DB:
SKILLGRAPH_DB=/tmp/sg_e2e.db SKILLGRAPH_UPLOAD_DIR=/tmp/sg_e2e_uploads \
  python3 -m uvicorn app.main:app --host 127.0.0.1 --port 8011
```

Verify in Chromium/Firefox across desktop (`1440x900`) and mobile (`390x844`):
1. Sign-in via demo buttons (dev mode) or seeded synthetic users; verify `sessionStorage` and `localStorage` remain empty (`length === 0`) and session uses `HttpOnly` cookie + memory CSRF token.
2. **Student journey:** Update career profile -> verify CGPA/backlogs remain read-only -> submit SQL evidence + PDF attachment -> check Opportunities eligibility (`ineligible` / `unknown_pending_verification` when unverified) -> create Gap-Closure Action -> link Evidence.
3. **Reviewer / Officer journey:** Verify student academic standing -> grade evidence with rubric -> confirm recalculated Eligibility + immutable Decision History -> inspect Drive -> transition Application stage -> create Schedule -> issue & confirm Offer.
4. **Student Offer & Timeline journey:** Acknowledge Schedule -> accept/confirm Offer -> verify Placement Timeline -> revoke Recruiter Consent -> export personal JSON -> test Erasure confirmation modal & submit.
5. **Recruiter journey:** Verify unranked opted-in list, absence of internal reviewer identities & salary figures, and error banner rendering on rejected actions.

---

## 5. WCAG 2.2 AA Browser & Assistive-Technology Audit Plan (`PRG-12`)

**Free OSS Tools:** `@axe-core/cli` / `playwright` + `axe-core`, Lighthouse Accessibility audit, plus manual macOS VoiceOver / Linux Orca / NVDA check.
1. Run automated `axe-core` scan on: Sign-in screen, Student Passport, Opportunities, Skill Gaps, Officer Review, Officer Operations, Placement Drives, Recruiter Candidates.
2. Verify keyboard-only navigation (`Tab` / `Shift+Tab` / `Enter` / `Escape`): `.skip-link` reaches `<main tabindex="-1">`, `:focus-visible` ring visible on every control, modal `confirm()` triggers before destructive actions.
3. Verify color contrast >= `4.5:1` for normal text and >= `3:1` for large text/controls in `web/styles.css` dark palette, and `200%` browser zoom with zero horizontal clipping or overlapped controls.

---

## 6. Independent External Security Review / Pentest Brief (`PRG-14`)

**Scope for qualified independent tester (synthetic staging instance only):**
- Auth & session lifecycle (cookie flags, CSRF enforcement, lockout bypass resistance, password-change invalidation).
- Cross-tenant & cross-role IDOR fuzzing across all `93` FastAPI endpoints (including URL encoding, negative/high IDs, and offer/schedule/evidence ownership boundaries).
- File upload polyglot / oversized chunk streaming / SVG-XSS / path-traversal tests (`app/security.py`).
- SSRF redirect-following resistance on `github_public_repo()` and HTTPS portfolio URL validation.
- Production startup fail-closed guarantees (`app/config.py`) and absence of sensitive fields (`compensation`, `internal_note`, tokens) in JSON logs (`_REDACTED_KEY_RE`).

---

## 7. External Audit-Log Anchoring Verification (`PRG-16`)

1. Verify `GET /api/audit/verify` and `GET /api/admin/audit/verify` pass `ok: true` before and after synthetic test load.
2. Once decision `OWN-06` selects an anchoring mechanism (e.g., periodic signed root hash exported to college-controlled WORM/object-lock bucket or append-only syslog/external transparency log), verify independently that rewriting a historical SQLite/PG row is detected against the off-host anchor even with local DBA filesystem access.

---

## 8. Encrypted Off-Host Backup & Restore Rehearsal (`PRG-13`)

```bash
python3 scripts/backup_restore.py backup --db /data/skillgraph.db --out ./backups
python3 scripts/backup_restore.py verify --backup ./backups/<latest>.db
# Encrypt off-host using college-managed key (e.g., age/gpg), transfer off-host, download to isolated staging host, decrypt, and test:
python3 scripts/backup_restore.py restore --backup /tmp/<decrypted>.db --target /tmp/restore-drill.db --overwrite
python3 scripts/verify_local_rc.py --skip-backups
```

**Pass Criterion:** Documented RPO/RTO measured end-to-end; restored DB passes `integrity_check = ["ok"]`, `0` FK errors, and `GET /api/audit/verify` `ok: true`.

---

## 9. Hosting, TLS, NIC/NPL NTP & CERT-In 6-Hour Readiness Check (`PRG-13`)

1. Confirm institutional subdomain DNS + TLS 1.2/1.3 certificate validity (`https://` only, `HSTS` enabled, Uvicorn bound to `127.0.0.1:8000` behind reverse proxy with exact `--forwarded-allow-ips`).
2. Confirm host OS clock synchronized to NIC/NPL India NTP (`chronyc tracking` / `timedatectl status`), UTC log timestamps active (`SKILLGRAPH_LOG_FORMAT=json`), and `180`-day India / `1`-year DPDP log retention configured.
3. Confirm written CERT-In `6`-hour incident escalation contacts, P1 runbook, and institutional grievance officer contact are active before go-live.
