"""Dual-backend persistence layer (SQLite & PostgreSQL 16) with pool isolation and hash-chained audits."""
from __future__ import annotations

import contextvars
import hashlib
import hmac
import json
import os
import re
import sqlite3
import threading
from contextlib import contextmanager
from datetime import date, datetime, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any

from .config import REPO_ROOT, Settings, load_settings
from .migrations import MIGRATIONS, _checksum, apply_migrations, get_applied_migrations
from .security import log_structured, pw_check, pw_hash, pw_needs_rehash  # noqa: F401 (re-exported)

DB = Path(os.environ.get("SKILLGRAPH_DB", str(REPO_ROOT / "skillgraph.db")))
UPLOAD_DIR = Path(os.environ.get("SKILLGRAPH_UPLOAD_DIR", str(REPO_ROOT / "uploads")))
PG_SCHEMA_PATH = REPO_ROOT / "db" / "postgres" / "001_schema_rls.sql"

_CURRENT_TENANT_ID: contextvars.ContextVar[int | None] = contextvars.ContextVar(
    "skillgraph_current_tenant_id",
    default=None,
)
_CURRENT_TENANT_BOX: contextvars.ContextVar[list[int | None] | None] = contextvars.ContextVar(
    "skillgraph_current_tenant_box",
    default=None,
)

_PG_POOL_LOCK = threading.Lock()
_PG_POOLS: dict[tuple[str, int, int, int, int], Any] = {}

_PG_TABLES_WITH_ID = frozenset({
    "tenants",
    "users",
    "claims",
    "evidence",
    "evidence_attachments",
    "jobs",
    "applications",
    "application_stage_transitions",
    "placement_schedules",
    "schedule_history",
    "placement_offers",
    "offer_outcomes_audit",
    "appeals",
    "learning_progress",
    "learning_actions",
    "eligibility_decisions",
    "consent_history",
    "mocks",
    "mock_reviews",
    "audit_events",
    "platform_audit_events",
    "security_failure_audit",
    "idempotency_records",
    "reviewer_coi_declarations",
    "student_experiences",
    "mentor_assignments",
    "workflow_escalations",
    "learning_recommendation_decisions",
    "intelligence_snapshots",
    "ucev_cacg_nodes",
    "ucev_cacg_edges",
    "ucev_contradictions",
    "care_plans",
    "fair_evaluations",
    "fair_opportunity_owners",
    "rise_facilities",
    "rise_reservations",
    "rise_execution_proofs",
    "engine_handoff_events",
    "agent_invocations",
})
_INSERT_INTO_RE = re.compile(r"^\s*INSERT\s+(OR\s+IGNORE\s+)?INTO\s+([a-zA-Z0-9_.]+)", re.IGNORECASE)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def bind_request_tenant_box(initial_tenant_id: int | None = None) -> contextvars.Token[list[int | None] | None]:
    return _CURRENT_TENANT_BOX.set([int(initial_tenant_id) if initial_tenant_id is not None else None])


def unbind_request_tenant_box(token: contextvars.Token[list[int | None] | None]) -> None:
    box = _CURRENT_TENANT_BOX.get()
    if box is not None:
        box[0] = None
    _CURRENT_TENANT_BOX.reset(token)


def set_request_tenant_id(tenant_id: int | None) -> contextvars.Token[int | None]:
    val = int(tenant_id) if tenant_id is not None else None
    box = _CURRENT_TENANT_BOX.get()
    if box is not None:
        box[0] = val
    return _CURRENT_TENANT_ID.set(val)


def reset_request_tenant_id(token: contextvars.Token[int | None]) -> None:
    _CURRENT_TENANT_ID.reset(token)


def get_request_tenant_id() -> int | None:
    box = _CURRENT_TENANT_BOX.get()
    if box is not None:
        return box[0]
    return _CURRENT_TENANT_ID.get()


def is_postgres(cfg: Settings | None = None) -> bool:
    s = cfg or load_settings()
    return s.db_backend == "postgres"


def db_backend_name() -> str:
    return load_settings().db_backend


def _normalize_pg_val(val: Any) -> Any:
    if isinstance(val, datetime):
        if val.tzinfo is None:
            val = val.replace(tzinfo=timezone.utc)
        return val.astimezone(timezone.utc).isoformat(timespec="seconds")
    if isinstance(val, date):
        return val.isoformat()
    if isinstance(val, Decimal):
        return float(val)
    if isinstance(val, (dict, list)):
        return json.dumps(val)
    return val


class _PgRow(dict):
    """Row mapping compatible with both sqlite3.Row dict keys and tuple indices."""

    def __init__(self, columns: list[str], values: tuple[Any, ...]):
        norm_vals = tuple(_normalize_pg_val(v) for v in values)
        super().__init__(zip(columns, norm_vals))
        self._values = norm_vals

    def __getitem__(self, key: str | int) -> Any:
        if isinstance(key, int):
            return self._values[key]
        return super().__getitem__(key)


_DOLLAR_TAG_RE = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)?\$")
_TENANT_SCOPED_PG_TABLES = (
    "users", "student_profiles", "sessions", "claims", "evidence", "evidence_attachments",
    "jobs", "applications", "application_stage_transitions", "placement_schedules", "schedule_history",
    "placement_offers", "offer_outcomes_audit", "appeals", "learning_progress",
    "learning_actions", "learning_action_evidence", "eligibility_decisions",
    "consent_history", "mocks", "mock_reviews", "audit_events", "idempotency_records",
    "reviewer_coi_declarations", "student_experiences", "mentor_assignments", "workflow_escalations",
    "learning_recommendation_decisions", "intelligence_snapshots",
    "ucev_cacg_nodes", "ucev_cacg_edges", "ucev_contradictions", "care_plans", "fair_evaluations",
    "fair_opportunity_owners",
    "rise_facilities", "rise_reservations", "rise_execution_proofs",
    "engine_handoff_events", "agent_invocations",
)


def _scan_sql(sql: str, *, replace_qmarks: bool = True, strip_non_code: bool = False) -> str:
    """Lexer handling PG/SQLite literals, comments, quoted identifiers, dollar-quotes, and JSONB ?|/?&."""
    out: list[str] = []
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        # Line comment: -- ... \n
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            end = sql.find("\n", i)
            seg = sql[i:] if end == -1 else sql[i : end + 1]
            out.append(" " if strip_non_code else seg)
            i = n if end == -1 else end + 1
            continue
        # Block comment: /* ... */ (supports PostgreSQL nested block comments)
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            depth = 1
            j = i + 2
            while j < n and depth > 0:
                if sql[j] == "/" and j + 1 < n and sql[j + 1] == "*":
                    depth += 1
                    j += 2
                elif sql[j] == "*" and j + 1 < n and sql[j + 1] == "/":
                    depth -= 1
                    j += 2
                else:
                    j += 1
            out.append(" " if strip_non_code else sql[i:j])
            i = j
            continue
        # Double-quoted identifier: "col""name"
        if ch == '"':
            j = i + 1
            while j < n:
                if sql[j] == '"':
                    if j + 1 < n and sql[j + 1] == '"':
                        j += 2
                        continue
                    j += 1
                    break
                j += 1
            out.append(" " if strip_non_code else sql[i:j])
            i = j
            continue
        # PostgreSQL E'...' backslash-escaped string literal
        if (ch in ("e", "E")) and i + 1 < n and sql[i + 1] == "'":
            j = i + 2
            while j < n:
                if sql[j] == "\\":
                    j += 2
                    continue
                if sql[j] == "'":
                    if j + 1 < n and sql[j + 1] == "'":
                        j += 2
                        continue
                    j += 1
                    break
                j += 1
            out.append(" '' " if strip_non_code else sql[i:j])
            i = j
            continue
        # Standard SQL single-quoted string literal: 'it''s'
        if ch == "'":
            j = i + 1
            while j < n:
                if sql[j] == "'":
                    if j + 1 < n and sql[j + 1] == "'":
                        j += 2
                        continue
                    j += 1
                    break
                j += 1
            out.append(" '' " if strip_non_code else sql[i:j])
            i = j
            continue
        # PostgreSQL dollar-quoted string: $tag$...$tag$
        if ch == "$":
            m_tag = _DOLLAR_TAG_RE.match(sql, i)
            if m_tag:
                tag = m_tag.group(0)
                end_idx = sql.find(tag, m_tag.end())
                j = (end_idx + len(tag)) if end_idx != -1 else n
                out.append(" '' " if strip_non_code else sql[i:j])
                i = j
                continue
        # Parameter placeholder vs PostgreSQL JSONB operators (?|, ?&)
        if ch == "?" and replace_qmarks:
            if i + 1 < n and sql[i + 1] in ("|", "&"):
                out.append(sql[i : i + 2])
                i += 2
                continue
            out.append("%s")
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _translate_qmarks_outside_literals(sql: str) -> str:
    return _scan_sql(sql, replace_qmarks=True, strip_non_code=False)


def _strip_sql_literals_and_comments(sql: str) -> str:
    return _scan_sql(sql, replace_qmarks=False, strip_non_code=True)


def _translate_sql_to_postgres(sql: str, *, allow_returning_id: bool = True) -> tuple[str, bool]:
    translated = _translate_qmarks_outside_literals(sql.strip())
    stripped_raw = _strip_sql_literals_and_comments(translated).strip()
    stripped_upper = stripped_raw.upper()
    had_or_ignore = False
    m = _INSERT_INTO_RE.match(stripped_raw)
    returning_id = False
    if m:
        if m.group(1):
            had_or_ignore = True
            translated = re.sub(
                r"\bINSERT\s+OR\s+IGNORE\s+INTO\s+" + re.escape(m.group(2)),
                f"INSERT INTO {m.group(2)}",
                translated,
                count=1,
                flags=re.IGNORECASE,
            )
        tbl = m.group(2).split(".")[-1].lower()
        has_semicolon = translated.endswith(";")
        core = translated[:-1].rstrip() if has_semicolon else translated
        if had_or_ignore and not re.search(r"\bON\s+CONFLICT\b", stripped_upper):
            core = f"{core} ON CONFLICT DO NOTHING"
        if allow_returning_id and tbl in _PG_TABLES_WITH_ID and not re.search(r"\bRETURNING\b", stripped_upper):
            core = f"{core} RETURNING id"
            returning_id = True
        translated = core + (";" if has_semicolon else "")
    return translated, returning_id


class _PgCursorWrapper:
    def __init__(self, raw_cur: Any, lastrowid: int | None = None):
        self._cur = raw_cur
        self.lastrowid = lastrowid
        self.rowcount = raw_cur.rowcount
        self._cols = [d.name for d in raw_cur.description] if raw_cur.description else []
        self._prefetched: list[_PgRow] | None = None

    def fetchone(self) -> _PgRow | None:
        if not self._cols:
            return None
        row = self._cur.fetchone()
        return _PgRow(self._cols, row) if row is not None else None

    def fetchall(self) -> list[_PgRow]:
        if not self._cols:
            return []
        return [_PgRow(self._cols, row) for row in self._cur.fetchall()]

    def __iter__(self):
        return iter(self.fetchall())


class _PgConnectionWrapper:
    """Adapter presenting a sqlite3.Connection-compatible interface over a psycopg connection."""

    def __init__(self, raw_conn: Any):
        self._conn = raw_conn

    def execute(self, sql: str, params: Any = ()) -> _PgCursorWrapper:
        pg_sql, auto_ret = _translate_sql_to_postgres(sql, allow_returning_id=True)
        cur = self._conn.cursor()
        bind = tuple(params) if params is not None else ()
        cur.execute(pg_sql, bind)
        lastrowid = None
        if auto_ret:
            row = cur.fetchone()
            if row is not None:
                lastrowid = int(row[0])
        return _PgCursorWrapper(cur, lastrowid=lastrowid)

    def executemany(self, sql: str, seq_of_params: Any) -> _PgCursorWrapper:
        pg_sql, _ = _translate_sql_to_postgres(sql, allow_returning_id=False)
        cur = self._conn.cursor()
        cur.executemany(pg_sql, seq_of_params)
        return _PgCursorWrapper(cur)

    def commit(self) -> None:
        self._conn.commit()

    def rollback(self) -> None:
        self._conn.rollback()

    def close(self) -> None:
        self._conn.close()


def _configure_pg_conn(raw_conn: Any, statement_timeout_ms: int) -> None:
    raw_conn.autocommit = False
    with raw_conn.cursor() as cur:
        cur.execute("SET TIME ZONE 'UTC'")
        cur.execute("SET search_path TO skillgraph")
        cur.execute(f"SET statement_timeout = {int(statement_timeout_ms)}")
    raw_conn.commit()


def _reset_pg_conn(raw_conn: Any) -> None:
    from psycopg.pq import TransactionStatus

    try:
        if raw_conn.info.transaction_status != TransactionStatus.IDLE:
            raw_conn.rollback()
        prev_ac = raw_conn.autocommit
        raw_conn.autocommit = True
        try:
            with raw_conn.cursor() as cur:
                # Clears session GUCs (`app.current_tenant_id`), temporary tables, and `SET ROLE`
                cur.execute("DISCARD ALL")
        finally:
            if not raw_conn.closed:
                raw_conn.autocommit = prev_ac
    except BaseException as exc:
        log_structured("warning", "pool.reset_failed_discarded", error_type=type(exc).__name__)
        try:
            raw_conn.close()
        except Exception:
            pass
        raise


def _get_pg_pool(cfg: Settings):
    if not cfg.database_url:
        raise RuntimeError("SKILLGRAPH_DATABASE_URL must be configured for PostgreSQL backend")
    key = (
        cfg.database_url,
        cfg.pg_pool_min,
        cfg.pg_pool_max,
        cfg.pg_connect_timeout,
        cfg.pg_statement_timeout_ms,
        cfg.pg_app_role,
    )
    with _PG_POOL_LOCK:
        pool = _PG_POOLS.get(key)
        if pool is None:
            from psycopg_pool import ConnectionPool

            timeout_ms = cfg.pg_statement_timeout_ms
            conninfo = cfg.database_url
            pool = ConnectionPool(
                conninfo=conninfo,
                min_size=cfg.pg_pool_min,
                max_size=cfg.pg_pool_max,
                timeout=float(cfg.pg_connect_timeout),
                max_idle=300.0,
                max_lifetime=3600.0,
                check=ConnectionPool.check_connection,
                kwargs={"connect_timeout": cfg.pg_connect_timeout},
                configure=lambda c: _configure_pg_conn(c, timeout_ms),
                reset=_reset_pg_conn,
                open=True,
            )
            _PG_POOLS[key] = pool
        return pool


def close_db_pools() -> None:
    with _PG_POOL_LOCK:
        for pool in list(_PG_POOLS.values()):
            try:
                pool.close(timeout=5.0)
            except Exception as exc:
                log_structured("warning", "pool.close_error", error_type=type(exc).__name__)
        _PG_POOLS.clear()


def pg_pool_stats() -> dict[str, Any]:
    cfg = load_settings()
    if cfg.db_backend != "postgres":
        return {"backend": "sqlite", "pool_active": False}
    try:
        pool = _get_pg_pool(cfg)
        return {"backend": "postgres", "pool_active": True, **pool.get_stats()}
    except Exception as exc:
        return {"backend": "postgres", "pool_active": False, "error": type(exc).__name__}


@contextmanager
def connection(*, immediate: bool = False, tenant_id: int | None = None, as_owner: bool = False):
    cfg = load_settings()
    if cfg.db_backend == "postgres":
        from psycopg import sql as psql

        effective_tid = tenant_id if tenant_id is not None else get_request_tenant_id()
        pool = _get_pg_pool(cfg)
        with pool.connection() as raw_conn:
            try:
                with raw_conn.cursor() as cur:
                    cur.execute("SET LOCAL search_path TO skillgraph")
                    cur.execute(f"SET LOCAL statement_timeout = {int(cfg.pg_statement_timeout_ms)}")
                    if not as_owner and cfg.pg_app_role:
                        cur.execute("SELECT current_user")
                        curr_user = cur.fetchone()[0]
                        if curr_user != cfg.pg_app_role:
                            cur.execute(psql.SQL("SET LOCAL ROLE {}").format(psql.Identifier(cfg.pg_app_role)))
                        cur.execute("SELECT current_user, rolbypassrls, rolsuper FROM pg_roles WHERE rolname = current_user")
                        role_info = cur.fetchone()
                        if not role_info or role_info[0] != cfg.pg_app_role or role_info[1] or role_info[2]:
                            raise RuntimeError("PostgreSQL runtime role failed least-privilege NOBYPASSRLS verification")
                    tid_str = str(int(effective_tid)) if effective_tid is not None else ""
                    cur.execute("SELECT set_config('app.current_tenant_id', %s, true)", (tid_str,))
                wrapper = _PgConnectionWrapper(raw_conn)
                yield wrapper
                raw_conn.commit()
            except BaseException:
                try:
                    if not raw_conn.closed:
                        raw_conn.rollback()
                except Exception:
                    pass
                raise
        return

    DB.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(str(DB), timeout=15)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA busy_timeout=15000")
    c.execute("PRAGMA synchronous=NORMAL")
    if immediate:
        c.execute("BEGIN IMMEDIATE")
    try:
        yield c
        c.commit()
    except BaseException:
        try:
            c.rollback()
        except Exception:
            pass
        raise
    finally:
        c.close()


def as_dict(row):
    return dict(row) if row else None


def check_db_readiness() -> dict[str, Any]:
    cfg = load_settings()
    expected_max = max(v for v, _, _ in MIGRATIONS)
    if cfg.db_backend == "postgres":
        with connection(tenant_id=None) as c:
            c.execute("SELECT 1").fetchone()
            role_row = c.execute(
                "SELECT current_user, r.rolbypassrls, r.rolsuper "
                "FROM pg_roles r WHERE r.rolname = current_user"
            ).fetchone()
            placeholders = ", ".join("?" for _ in _TENANT_SCOPED_PG_TABLES)
            rls_rows = c.execute(
                "SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity "
                "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                f"WHERE n.nspname='skillgraph' AND c.relname IN ({placeholders})",
                _TENANT_SCOPED_PG_TABLES,
            ).fetchall()
            rls_by_name = {str(r["relname"]): r for r in rls_rows}
            missing_or_disabled = [
                t for t in _TENANT_SCOPED_PG_TABLES
                if t not in rls_by_name
                or not (rls_by_name[t]["relrowsecurity"] and rls_by_name[t]["relforcerowsecurity"])
            ]
            rls_active = bool(
                role_row
                and not role_row["rolbypassrls"]
                and not role_row["rolsuper"]
                and len(missing_or_disabled) == 0
            )
            mig_row = c.execute(
                "SELECT COALESCE(MAX(version), 0) AS v FROM schema_migrations"
            ).fetchone()
            current_max = int(mig_row["v"]) if mig_row else 0
        return {
            "backend": "postgres",
            "database": "ok",
            "rls_active": rls_active,
            "rls_tables_verified": len(_TENANT_SCOPED_PG_TABLES) - len(missing_or_disabled),
            "rls_tables_expected": len(_TENANT_SCOPED_PG_TABLES),
            "runtime_role": str(role_row["current_user"]) if role_row else "unknown",
            "schema_version": current_max,
            "migrations_current": current_max >= expected_max,
            "pool": pg_pool_stats(),
        }

    with connection() as c:
        c.execute("SELECT 1").fetchone()
        has_mig = c.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_migrations'"
        ).fetchone()
        if has_mig:
            mig_row = c.execute("SELECT COALESCE(MAX(version), 0) AS v FROM schema_migrations").fetchone()
            current_max = int(mig_row["v"]) if mig_row else 0
        else:
            current_max = 0
    return {
        "backend": "sqlite",
        "database": "ok",
        "rls_active": None,
        "schema_version": current_max,
        "migrations_current": current_max >= expected_max,
    }


def log_event(c, tenant_id: int, actor_id: int, action: str, data: dict):
    prior = c.execute(
        "SELECT digest FROM audit_events WHERE tenant_id=? ORDER BY id DESC LIMIT 1",
        (tenant_id,),
    ).fetchone()
    prev = prior["digest"] if prior else "GENESIS"
    stamp = utc_now()
    payload = json.dumps(
        {
            "tenant_id": tenant_id,
            "actor_id": actor_id,
            "action": action,
            "data": data,
            "stamp": stamp,
            "prev": prev,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    c.execute(
        "INSERT INTO audit_events (tenant_id, actor_id, action, payload, created_at, prev_digest, digest) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (tenant_id, actor_id, action, json.dumps(data, sort_keys=True), stamp, prev, digest),
    )


def log_platform_event(c, actor_id: int, action: str, data: dict):
    """Append a hash-chained governance event isolated from college tenant audit logs."""
    prior = c.execute(
        "SELECT digest FROM platform_audit_events ORDER BY id DESC LIMIT 1"
    ).fetchone()
    prev = prior["digest"] if prior else "GENESIS"
    stamp = utc_now()
    payload = json.dumps(
        {
            "scope": "platform",
            "actor_id": actor_id,
            "action": action,
            "data": data,
            "stamp": stamp,
            "prev": prev,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    c.execute(
        "INSERT INTO platform_audit_events (actor_id, action, payload, created_at, prev_digest, digest) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (actor_id, action, json.dumps(data, sort_keys=True), stamp, prev, digest),
    )


def verify_platform_audit(c) -> dict:
    events = c.execute(
        "SELECT * FROM platform_audit_events ORDER BY id ASC"
    ).fetchall()
    previous = "GENESIS"
    failures = []
    for e in events:
        data = json.loads(e["payload"])
        payload = json.dumps(
            {
                "scope": "platform",
                "actor_id": e["actor_id"],
                "action": e["action"],
                "data": data,
                "stamp": e["created_at"],
                "prev": previous,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        if e["prev_digest"] != previous or e["digest"] != digest:
            failures.append(e["id"])
        previous = e["digest"]
    return {
        "integrity": "chain_matches" if not failures else "chain_mismatch",
        "events_checked": len(events),
        "failed_event_ids": failures,
        "limitation": "Database administrators can rewrite all records and recalculate hashes; not externally anchored",
    }


def log_security_failure(
    *,
    tenant_id: int | None,
    actor_id: int | None,
    operation: str,
    failure_code: str,
    http_status: int,
    detail: str = "",
) -> None:
    """Best-effort isolated failure-audit sink surviving rolled-back business transactions."""
    stamp = utc_now()
    safe_detail = (detail or "")[:300]
    cfg = load_settings()
    try:
        if cfg.db_backend == "postgres":
            # Use an independent short-timeout non-pooled connection so failure auditing
            # never deadlocks even when pg_pool_max=1 and caller holds a transaction.
            import psycopg
            from psycopg import sql as psql

            with psycopg.connect(cfg.database_url, connect_timeout=min(3, cfg.pg_connect_timeout)) as raw:
                with raw.cursor() as cur:
                    cur.execute("SET LOCAL search_path TO skillgraph")
                    if cfg.pg_app_role:
                        cur.execute("SELECT current_user")
                        if cur.fetchone()[0] != cfg.pg_app_role:
                            cur.execute(psql.SQL("SET LOCAL ROLE {}").format(psql.Identifier(cfg.pg_app_role)))
                    cur.execute(
                        "INSERT INTO security_failure_audit(tenant_id, actor_id, operation, failure_code, http_status, detail, created_at) "
                        "VALUES (%s, %s, %s, %s, %s, %s, %s)",
                        (tenant_id, actor_id, operation[:120], failure_code[:80], int(http_status), safe_detail, stamp),
                    )
                raw.commit()
            return

        DB.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(DB), timeout=5)
        try:
            conn.execute("PRAGMA busy_timeout=5000")
            conn.execute(
                "INSERT INTO security_failure_audit(tenant_id, actor_id, operation, failure_code, http_status, detail, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (tenant_id, actor_id, operation[:120], failure_code[:80], int(http_status), safe_detail, stamp),
            )
            conn.commit()
        finally:
            conn.close()
    except Exception as exc:
        log_structured(
            "warning",
            "security.failure_audit_fallback",
            operation=operation,
            failure_code=failure_code,
            http_status=http_status,
            error_type=type(exc).__name__,
        )


def compute_merkle_root(digests: list[str]) -> str:
    """Deterministic binary SHA-256 Merkle root over ordered event digests."""
    if not digests:
        return hashlib.sha256(b"EMPTY_AUDIT_STREAM").hexdigest()
    level = [d.encode("ascii") for d in digests]
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        nxt: list[bytes] = []
        for i in range(0, len(level), 2):
            nxt.append(hashlib.sha256(level[i] + b":" + level[i + 1]).hexdigest().encode("ascii"))
        level = nxt
    return level[0].decode("ascii")


def build_audit_checkpoint(
    events: list[dict],
    *,
    scope: str,
    integrity: str,
    secret_key: str,
    tenant_id: int | None = None,
) -> dict:
    """Build a verifiable cryptographic checkpoint bundle (exportable off-host)."""
    ordered = sorted(events, key=lambda e: int(e["id"]))
    digests = [str(e["digest"]) for e in ordered]
    body = {
        "checkpoint_version": "1.0",
        "scope": scope,
        "tenant_id": tenant_id,
        "integrity": integrity,
        "events_checked": len(ordered),
        "first_event_id": int(ordered[0]["id"]) if ordered else None,
        "last_event_id": int(ordered[-1]["id"]) if ordered else None,
        "last_digest": digests[-1] if digests else "GENESIS",
        "merkle_root_sha256": compute_merkle_root(digests),
        "generated_at": utc_now(),
        "external_anchoring_status": "PENDING_GOVERNANCE_DECISION_HO11",
    }
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
    sig = hmac.new(secret_key.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()
    return {**body, "checkpoint_hmac_sha256": sig}


def verify_audit_checkpoint(checkpoint: dict, secret_key: str, events: list[dict] | None = None) -> dict:
    """Verify HMAC signature (and optional Merkle root against raw events) of an exported checkpoint."""
    provided_sig = str(checkpoint.get("checkpoint_hmac_sha256") or "")
    body = {k: v for k, v in checkpoint.items() if k != "checkpoint_hmac_sha256"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
    expected_sig = hmac.new(secret_key.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()
    hmac_ok = bool(provided_sig) and hmac.compare_digest(provided_sig, expected_sig)
    merkle_ok = None
    if events is not None:
        ordered = sorted(events, key=lambda e: int(e["id"]))
        merkle_ok = compute_merkle_root([str(e["digest"]) for e in ordered]) == checkpoint.get("merkle_root_sha256")
    return {
        "valid": hmac_ok and (merkle_ok is not False),
        "hmac_valid": hmac_ok,
        "merkle_valid": merkle_ok,
        "events_checked": checkpoint.get("events_checked"),
        "scope": checkpoint.get("scope"),
        "external_anchoring_status": checkpoint.get("external_anchoring_status"),
    }


def _seed_demo_data(cfg: Settings) -> None:
    if not cfg.seed_demo:
        return
    with connection(as_owner=True) as c:
        if c.execute("SELECT COUNT(*) AS n FROM tenants").fetchone()["n"]:
            return
    now = utc_now()
    with connection(as_owner=True) as c:
        c.executemany(
            "INSERT INTO tenants(id, name, slug, status, created_at) VALUES (?, ?, ?, ?, ?)",
            [
                (1, "Northstar Engineering College", "northstar", "active", now),
                (2, "Harbor Institute of Technology", "harbor", "active", now),
            ],
        )

    pass_hash = pw_hash("DemoPass123!")
    users = [
        (1, 1, "Rahul Sharma", "rahul@northstar.demo", pass_hash, "student", "Computer Engineering", 8.2, 0, True, now, False, False, True, now, now),
        (2, 1, "Priya Kulkarni", "priya@northstar.demo", pass_hash, "student", "Electronics Engineering", 7.6, 1, True, now, False, False, True, now, now),
        (3, 1, "Dr. Meera Rao", "officer@northstar.demo", pass_hash, "officer", "Placement Office", 0, 0, False, None, False, False, True, now, now),
        (4, 1, "Samir Iyer", "recruiter@northstar.demo", pass_hash, "recruiter", "Recruitment", 0, 0, False, None, False, False, True, now, now),
        (5, 2, "Aarav Desai", "aarav@harbor.demo", pass_hash, "student", "Computer Engineering", 9.1, 0, True, now, False, False, True, now, now),
        (6, 2, "Dr. Leena Nair", "officer@harbor.demo", pass_hash, "officer", "Placement Office", 0, 0, False, None, False, False, True, now, now),
        (7, 1, "Prof. Arjun Menon", "reviewer@northstar.demo", pass_hash, "reviewer", "Faculty Review Board", 0, 0, False, None, False, False, True, now, now),
        (8, 1, "Ananya Joshi", "admin@northstar.demo", pass_hash, "college_admin", "Administration", 0, 0, False, None, False, False, True, now, now),
        (9, 1, "Platform Governance", "platform@skillgraph.demo", pass_hash, "platform_admin", "Platform Ops", 0, 0, False, None, False, False, True, now, now),
        (10, 2, "Prof. Vikram Sen", "reviewer@harbor.demo", pass_hash, "reviewer", "Faculty Review Board", 0, 0, False, None, False, False, True, now, now),
    ]
    with connection(tenant_id=1) as c1:
        c1.executemany(
            """
            INSERT INTO users(
                id, tenant_id, name, email, password_hash, role, branch, cgpa, backlogs,
                academic_verified, academic_verified_at,
                github_consent, share_with_recruiters, is_active, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [row for row in users if row[1] == 1],
        )
        for skill in ("Python", "SQL", "REST APIs", "Git"):
            c1.execute("INSERT INTO claims(tenant_id, user_id, skill, created_at) VALUES (?, ?, ?, ?)", (1, 1, skill, now))
        for skill in ("C++", "PCB Design", "Embedded Systems"):
            c1.execute("INSERT INTO claims(tenant_id, user_id, skill, created_at) VALUES (?, ?, ?, ?)", (1, 2, skill, now))
        c1.executemany(
            "INSERT INTO evidence(tenant_id, user_id, skill, kind, title, source_url, details, status, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (1, 1, "Python", "project", "Demo: API project source record", "", "Synthetic seed evidence, not externally validated", "submitted", now),
                (1, 1, "REST APIs", "project", "Demo: REST endpoint design", "", "Synthetic seed evidence, not externally validated", "submitted", now),
                (1, 2, "PCB Design", "lab", "Demo: PCB design lab record", "", "Synthetic seed evidence, not externally validated", "submitted", now),
            ],
        )
        c1.executemany(
            "INSERT INTO jobs(id, tenant_id, company, title, role_type, min_cgpa, max_backlogs, required_skills, date_text, rule_version) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (1, 1, "Nimbus Systems", "Backend Developer", "backend", 7.0, 0, json.dumps(["Python", "SQL", "REST APIs"]), "2027-01-12", 1),
                (2, 1, "Aster Robotics", "Embedded Systems Engineer", "embedded", 7.0, 1, json.dumps(["C++", "Embedded Systems", "PCB Design"]), "2027-01-17", 1),
                (3, 1, "Bluebird Labs", "Full Stack Engineer", "fullstack", 7.5, 0, json.dumps(["JavaScript", "SQL", "Git"]), "2027-01-20", 1),
            ],
        )
        log_event(c1, 1, 3, "demo.seed", {"note": "synthetic data only; no skills verified"})

    with connection(tenant_id=2) as c2:
        c2.executemany(
            """
            INSERT INTO users(
                id, tenant_id, name, email, password_hash, role, branch, cgpa, backlogs,
                academic_verified, academic_verified_at,
                github_consent, share_with_recruiters, is_active, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [row for row in users if row[1] == 2],
        )
        for skill in ("Python", "SQL"):
            c2.execute("INSERT INTO claims(tenant_id, user_id, skill, created_at) VALUES (?, ?, ?, ?)", (2, 5, skill, now))
        c2.execute(
            "INSERT INTO evidence(tenant_id, user_id, skill, kind, title, source_url, details, status, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (2, 5, "Python", "project", "Demo: Python assignment", "", "Synthetic seed evidence, not externally validated", "submitted", now),
        )
        c2.execute(
            "INSERT INTO jobs(id, tenant_id, company, title, role_type, min_cgpa, max_backlogs, required_skills, date_text, rule_version) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (4, 2, "Harbor Tech", "Backend Engineer", "backend", 7.5, 0, json.dumps(["Python", "SQL"]), "2027-01-22", 1),
        )
        log_event(c2, 2, 6, "demo.seed", {"note": "synthetic data only; no skills verified"})

    if cfg.db_backend == "postgres":
        with connection(as_owner=True) as cw:
            for tbl in ("tenants", "users", "jobs"):
                cw._conn.execute(
                    f"SELECT setval(pg_get_serial_sequence('skillgraph.{tbl}', 'id'), COALESCE((SELECT MAX(id) FROM skillgraph.{tbl}), 1), true)"
                )


def _init_postgres_db(cfg: Settings) -> None:
    import psycopg

    schema_sql = PG_SCHEMA_PATH.read_text(encoding="utf-8")
    with psycopg.connect(cfg.database_url, autocommit=True, connect_timeout=cfg.pg_connect_timeout) as raw:
        with raw.cursor() as cur:
            cur.execute("SELECT to_regclass('skillgraph.tenants')")
            has_schema = cur.fetchone()[0] is not None
        if not has_schema:
            raw.execute(schema_sql)
        raw.execute(
            """
            SET search_path TO skillgraph, public;
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version    INTEGER PRIMARY KEY,
                name       TEXT NOT NULL,
                checksum   TEXT NOT NULL,
                applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );
            GRANT SELECT, INSERT ON schema_migrations TO """
            + cfg.pg_app_role
        )
        with raw.cursor() as cur:
            cur.execute("SET search_path TO skillgraph, public")
            applied = {int(r[0]) for r in cur.execute("SELECT version FROM schema_migrations").fetchall()}
            for ver, name, _fn in MIGRATIONS:
                if ver not in applied:
                    cur.execute(
                        "INSERT INTO schema_migrations (version, name, checksum, applied_at) VALUES (%s, %s, %s, %s)",
                        (ver, name, _checksum(name), utc_now()),
                    )
    _seed_demo_data(cfg)


def init_db() -> None:
    cfg = load_settings()
    if cfg.db_backend == "postgres":
        _init_postgres_db(cfg)
        return
    with connection() as c:
        apply_migrations(c)
    _seed_demo_data(cfg)
