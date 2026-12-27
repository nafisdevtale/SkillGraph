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

## 5. Backup, Verify & Restore (SQLite WAL-safe)
```bash
python3 scripts/backup_restore.py backup --db /data/skillgraph.db --out ./backups
python3 scripts/backup_restore.py verify --backup ./backups/<file>.db
python3 scripts/backup_restore.py restore --backup ./backups/<file>.db --target /data/skillgraph.db --overwrite
```

## 6. Health & Readiness Checks
- Liveness: `GET /api/health` → `200` (`{"status": "ok", "ai_model_in_use": false, "agents_implemented": false}`)
- Readiness: `GET /api/health/ready` → `200` when DB `SELECT 1`, migrations, and upload storage are healthy; `503` otherwise.

## 7. Rollback Procedure
1. Stop the API process/container.
2. Preserve the current DB and logs for incident review.
3. Restore the pre-deployment backup using `scripts/backup_restore.py restore`.
4. Redeploy the previous known-good container/commit.
5. Verify `/api/health/ready` and `GET /api/audit/verify` before re-opening traffic.

## 8. PostgreSQL Cutover & Release Candidate Verification (External Stage)
`db/postgres/001_schema_rls.sql` provides the equivalent PostgreSQL schema (**target: PostgreSQL 16 / `postgres:16-alpine`, compatible with PostgreSQL 15+**) with composite tenant-scoped foreign keys, `ENABLE/FORCE ROW LEVEL SECURITY`, non-superuser `skillgraph_app` role (`NOBYPASSRLS`), and append-only audit triggers. It has been live-tested against ephemeral `PostgreSQL 16.16` via `scripts/verify_postgres_rls.sql`; production application runtime remains SQLite until a PostgreSQL driver adapter is cut over and authorized.

Before any release or pilot cutover, run:
```bash
python3 scripts/generate_sbom.py --check
python3 scripts/verify_local_rc.py
# On a host with PostgreSQL 15+ (see docs/EXTERNAL_VERIFICATION_RUNBOOK.md):
psql -d skillgraph -v ON_ERROR_STOP=1 -f db/postgres/001_schema_rls.sql
psql -d skillgraph -v ON_ERROR_STOP=1 -f scripts/verify_postgres_rls.sql
```

