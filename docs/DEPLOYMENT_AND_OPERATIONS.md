# Deployment, Operations, Backup & Recovery Guide

## 1. Cost & External Dependencies
- **Target cost:** INR 0 (self-hosted or free-tier container/VM; SQLite WAL mode works out of the box with zero paid managed database).
- **External AI APIs:** None required or configured. Autonomous AI agents remain disabled.

## 2. Production Environment Variables
Copy `.env.example` to `.env` (never commit `.env`) and configure:

```bash
export SKILLGRAPH_ENV=production
export SKILLGRAPH_SIGNING_KEY="$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
export SKILLGRAPH_ENABLE_DEMO=false
export SKILLGRAPH_SEED_DEMO=false
export SKILLGRAPH_COOKIE_SECURE=true
export SKILLGRAPH_EXPOSE_DOCS=false
export SKILLGRAPH_ALLOW_SELF_REGISTRATION=false
export SKILLGRAPH_ALLOWED_ORIGINS="https://your-domain.example"
export SKILLGRAPH_DB=/data/skillgraph.db
export SKILLGRAPH_UPLOAD_DIR=/data/uploads
```

Production startup **fails closed** if `SKILLGRAPH_SIGNING_KEY` is missing, shorter than 32 characters, or still a placeholder; if `SKILLGRAPH_ENABLE_DEMO=true` or `SKILLGRAPH_SEED_DEMO=true`; if `SKILLGRAPH_COOKIE_SECURE=false`; or if `SKILLGRAPH_ALLOWED_ORIGINS` contains `*`. Public self-registration (`POST /api/auth/register`) and tenant enumeration (`GET /api/public/tenants`) are **disabled by default** in production unless explicitly enabled via `SKILLGRAPH_ALLOW_SELF_REGISTRATION=true`.

## 3. HTTPS & Reverse Proxy
Terminate TLS in front of Uvicorn (Caddy, Nginx, or free-tier platform TLS proxy). Forward `X-Forwarded-Proto` and `X-Forwarded-For`, keep `SKILLGRAPH_COOKIE_SECURE=true`, configure `--forwarded-allow-ips` to the exact reverse-proxy IP (defaults to `127.0.0.1` in `Dockerfile`), and expose only port 443 publicly (bind Uvicorn to `127.0.0.1:8000`). Graceful shutdown waits up to 15s (`--timeout-graceful-shutdown 15`).

## 4. Database Migrations & Admin Bootstrap
Always take a backup before upgrading:

```bash
python3 scripts/migrate.py status
python3 scripts/migrate.py upgrade --backup-dir ./backups
python3 scripts/migrate.py bootstrap-admin --email admin@example.org --name "Platform Admin"
```

## 5. Backup, Verify & Restore (SQLite, PostgreSQL 16 & Attachment Storage)
```bash
# SQLite WAL-safe backup / verify / restore
python3 scripts/backup_restore.py backup --db /data/skillgraph.db --out ./backups
python3 scripts/backup_restore.py verify --backup ./backups/<file>.db
python3 scripts/backup_restore.py restore --backup ./backups/<file>.db --target /data/skillgraph.db --overwrite

# Coordinated recovery-point bundle backup (`recovery_manifest.json` snapshot + SHA-256 object verification;
# distinct from manifest-only legacy backups), non-destructive verify, and disposable restore drill
SKILLGRAPH_UPLOAD_DIR=/data/uploads python3 scripts/backup_restore.py bundle-backup --db /data/skillgraph.db --out ./backups
python3 scripts/backup_restore.py bundle-verify --bundle ./backups/bundle-<timestamp>
python3 scripts/backup_restore.py bundle-restore-verify --bundle ./backups/bundle-<timestamp> --target-dir /tmp/sg_restore_drill

# PostgreSQL 16 logical snapshot & disposable restore verification (measures RTO elapsed_ms)
python3 scripts/backup_restore.py pg-backup --dsn "$SKILLGRAPH_DATABASE_URL" --out ./pg_backups
python3 scripts/backup_restore.py pg-restore-verify --backup ./pg_backups/<file>.json --target-dsn "$TEST_PG_DSN"

# Reversible Local <-> S3-compatible private attachment migration
# Note: --delete-verified-local requires --confirm-delete-local, 100% SHA-256 readback verification,
# and non-local active SKILLGRAPH_STORAGE_BACKEND (unless --force-while-local-active).
python3 scripts/migrate_storage.py copy-to-s3
python3 scripts/migrate_storage.py sync-to-local --target-dir ./uploads_restored
```

## 6. Health, Readiness & Shared Rate-Limiter Outage Policy
- Liveness: `GET /api/health` and `GET /api/health/live` → `200` (`{"status": "ok", "ai_model_in_use": false, "agents_implemented": false}`)
- Readiness: `GET /api/health/ready` → `200` when active DB backend (`sqlite` or `postgres` with `NOBYPASSRLS` + `FORCE ROW LEVEL SECURITY` verified across all 24 tenant tables), migrations (`001`–`010`), storage backend (`local` or `s3`), and shared rate limiter pass; `503` otherwise (including when `PostgresRateLimiter` is `degraded`).
- Operational overview (`platform_admin` only): `GET /api/admin/ops/status` → reports schema version, DB/pool/RLS status, storage backend health, rate-limiter mode (`shared_atomic_postgres` vs `degraded_per_worker_emergency_local_throttle`), last retention run, 24h security failure count, and programme locks.
- **Shared Rate-Limiter Outage Behavior (`PostgresRateLimiter`):**
  - `GET /api/health`, `GET /api/health/live`, `GET /api/health/ready`: Exempt from rate limiting so orchestrators observe `200`/`503` probes reliably.
  - Sensitive mutations (`POST /api/me/erasure`, `POST /api/auth/change-password`): **Fail closed (`HTTP 503` + `Retry-After`)** whenever shared PostgreSQL counter enforcement is unavailable.
  - Authentication (`/api/auth/*`), attachment uploads, and standard API routes: Fall back to **per-worker local emergency LRU throttling** scaled down by `SKILLGRAPH_EXPECTED_WORKERS` (`limit // max(2, workers)`), explicitly reported as non-shared (`shared_enforcement_active: false`) rather than global protection.
  - Proxy client IP extraction trusts `X-Forwarded-For` right-to-left **only** when the peer socket belongs to `SKILLGRAPH_TRUSTED_PROXIES`.

## 7. Rollback Procedure
1. Stop the API process/container.
2. Preserve the current DB, storage objects, and logs for incident review.
3. Restore the pre-deployment backup using `scripts/backup_restore.py restore` (or PostgreSQL snapshot / PITR).
4. Redeploy the previous known-good container/commit.
5. Verify `/api/health/ready` and `GET /api/audit/verify` before re-opening traffic.

## 8. PostgreSQL 16 Runtime & Release Candidate Verification
`db/postgres/001_schema_rls.sql` provides the PostgreSQL 16 schema (**target: PostgreSQL 16 / `postgres:16-alpine`, compatible with PostgreSQL 15+**) with composite tenant-scoped foreign keys, `ENABLE/FORCE ROW LEVEL SECURITY`, non-superuser `skillgraph_app` role (`NOBYPASSRLS`), `SECURITY DEFINER` pre-auth lookup functions, `shared_rate_limit_counters`, and append-only audit triggers.
`app/store.py`, `app/security.py`, and `app/storage.py` now provide dual-backend runtime adapters selectable via:
- `SKILLGRAPH_DB_BACKEND=postgres` (`SKILLGRAPH_DATABASE_URL`, automatic pool `DISCARD ALL` reset + transaction-scoped `SET LOCAL ROLE skillgraph_app` and `set_config('app.current_tenant_id', ..., true)`)
- `SKILLGRAPH_RATE_LIMIT_BACKEND=postgres` (atomic DB-backed shared rate limiting with fail-safe local emergency auth throttle on DB outage)
- `SKILLGRAPH_STORAGE_BACKEND=s3` (pure-`httpx` AWS SigV4 private object storage, zero extra cloud SDKs, fail-closed prod validation)

Local SQLite remains the zero-cost default for single-node development and synthetic RC. Multi-instance PostgreSQL + S3 runtime has been verified against live `PostgreSQL 16` + local SigV4 HTTP object server (`tests/test_milestone12_infrastructure_and_recovery.py`) and `scripts/verify_postgres_rls.sql` (`SKILLGRAPH_PG_RLS_VERIFY_OK`); institutional pilot and public production remain `NO-GO` pending external legal, security, hosting/monitoring, and governance sign-offs.

Before any release or pilot cutover, run:
```bash
python3 scripts/generate_sbom.py --check
python3 scripts/verify_local_rc.py
# On a host with PostgreSQL 15+ (see docs/EXTERNAL_VERIFICATION_RUNBOOK.md):
psql -d skillgraph -v ON_ERROR_STOP=1 -f db/postgres/001_schema_rls.sql
psql -d skillgraph -v ON_ERROR_STOP=1 -f scripts/verify_postgres_rls.sql
```

