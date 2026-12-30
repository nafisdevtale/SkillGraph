"""SkillGraph Proof-to-Opportunity API.

Human-reviewed, tenant-scoped competency and placement workflow.
No mandatory external AI APIs are used; autonomous agentic scoring is disabled.
"""
from __future__ import annotations

import base64
import csv
import hashlib
import hmac
import io
import ipaddress
import json
import random
import re
import secrets
import time
import urllib.error
import urllib.request
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from . import intelligence as intel
from . import store
from .routes_agents import register_agents_routes
from .routes_engines import register_engines_routes
from .config import load_settings, validate_production_config
from .migrations import MIGRATIONS, get_applied_migrations
from .security import (
    RateLimiterOutageError,
    configure_logging,
    log_structured,
    pw_check,
    pw_hash,
    pw_needs_rehash,
    rate_limiter,
    validate_https_url,
    validate_password_strength,
    validate_upload,
)
from .storage import (
    StorageBackendError,
    StorageKeyError,
    StorageNotFoundError,
    assert_tenant_key_ownership,
    get_storage_backend,
)
from .store import (
    as_dict,
    bind_request_tenant_box,
    build_audit_checkpoint,
    close_db_pools,
    connection,
    init_db,
    is_postgres,
    log_event,
    log_platform_event,
    log_security_failure,
    pg_pool_stats,
    set_request_tenant_id,
    unbind_request_tenant_box,
    utc_now,
    verify_platform_audit,
)

MAX_ATTACHMENTS_PER_EVIDENCE = 5
MAX_TOTAL_ATTACHMENT_BYTES_PER_STUDENT = 25 * 1024 * 1024
EXPIRY_WARNING_DAYS = 30
PRIVACY_NOTICE_VERSION = "2026-12-28-v1"

_BOOT_CFG = load_settings()
configure_logging(_BOOT_CFG.log_format)

SESSION_COOKIE = "sg_session"
_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9\-]{1,48}[a-z0-9]$")
_DUMMY_PW_HASH = pw_hash("Constant-Time-Dummy-Value!99")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "Redirect blocked", headers, fp)


SKILL_ALIASES: dict[str, str] = {
    "py": "Python",
    "python": "Python",
    "python3": "Python",
    "sql": "SQL",
    "postgres": "PostgreSQL",
    "postgresql": "PostgreSQL",
    "pgsql": "PostgreSQL",
    "rest": "REST APIs",
    "rest api": "REST APIs",
    "rest apis": "REST APIs",
    "js": "JavaScript",
    "javascript": "JavaScript",
    "ts": "TypeScript",
    "typescript": "TypeScript",
    "git": "Git",
    "cpp": "C++",
    "c++": "C++",
    "embedded": "Embedded Systems",
    "embedded systems": "Embedded Systems",
    "pcb": "PCB Design",
    "pcb design": "PCB Design",
    "docker": "Docker",
    "linux": "Linux",
    "dsa": "Data Structures & Algorithms",
    "data structures & algorithms": "Data Structures & Algorithms",
    "testing": "Automated Testing",
    "automated testing": "Automated Testing",
}

LOCAL_SKILL_TAXONOMY: list[dict[str, object]] = [
    {"skill": "Python", "domain": "Backend & APIs", "aliases": ["py", "python3"]},
    {"skill": "REST APIs", "domain": "Backend & APIs", "aliases": ["rest", "rest api"]},
    {"skill": "SQL", "domain": "Databases & Data", "aliases": []},
    {"skill": "PostgreSQL", "domain": "Databases & Data", "aliases": ["postgres", "pgsql"]},
    {"skill": "JavaScript", "domain": "Web Frontend", "aliases": ["js"]},
    {"skill": "TypeScript", "domain": "Web Frontend", "aliases": ["ts"]},
    {"skill": "C++", "domain": "Systems & Embedded", "aliases": ["cpp"]},
    {"skill": "Embedded Systems", "domain": "Systems & Embedded", "aliases": ["embedded"]},
    {"skill": "PCB Design", "domain": "Systems & Embedded", "aliases": ["pcb"]},
    {"skill": "Git", "domain": "Tooling & Operations", "aliases": []},
    {"skill": "Docker", "domain": "Tooling & Operations", "aliases": []},
    {"skill": "Linux", "domain": "Tooling & Operations", "aliases": []},
    {"skill": "Data Structures & Algorithms", "domain": "CS Foundations", "aliases": ["dsa"]},
    {"skill": "Automated Testing", "domain": "Quality & Verification", "aliases": ["testing"]},
]
_SKILL_DOMAIN_BY_KEY = {str(item["skill"]).casefold(): str(item["domain"]) for item in LOCAL_SKILL_TAXONOMY}


def _skill_domain(skill: str) -> str:
    norm = _normalize_skill(skill)
    return _SKILL_DOMAIN_BY_KEY.get(norm.casefold(), "General / Custom")


def _normalize_skill(raw: str) -> str:
    collapsed = re.sub(r"\s+", " ", raw.strip())
    return SKILL_ALIASES.get(collapsed.casefold(), collapsed)


def _upsert_claim(c, tenant_id: int, user_id: int, raw_skill: str) -> str:
    norm = _normalize_skill(raw_skill)
    row = c.execute(
        "SELECT skill FROM claims WHERE tenant_id=? AND user_id=? AND LOWER(TRIM(skill))=LOWER(?)",
        (tenant_id, user_id, norm),
    ).fetchone()
    if row:
        return row["skill"]
    c.execute(
        "INSERT OR IGNORE INTO claims(tenant_id, user_id, skill, created_at) VALUES (?, ?, ?, ?)",
        (tenant_id, user_id, norm, utc_now()),
    )
    return norm


def _request_payload_hash(payload_obj: Any) -> str:
    canonical = json.dumps(payload_obj, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _check_idempotency(
    c, tenant_id: int, user_id: int, endpoint_key: str, idem_key: str | None, payload_obj: Any
) -> tuple[str | None, str | None, JSONResponse | None]:
    if not idem_key or not idem_key.strip():
        return None, None, None
    clean_key = idem_key.strip()[:120]
    req_hash = _request_payload_hash(payload_obj)
    row = c.execute(
        "SELECT request_hash, status_code, response_json FROM idempotency_records "
        "WHERE tenant_id=? AND user_id=? AND endpoint_key=? AND idempotency_key=?",
        (tenant_id, user_id, endpoint_key, clean_key),
    ).fetchone()
    if row:
        if row["request_hash"] != req_hash:
            log_security_failure(
                tenant_id=tenant_id,
                actor_id=user_id,
                operation=endpoint_key,
                failure_code="IDEMPOTENCY_KEY_REUSE_MISMATCH",
                http_status=409,
                detail="Same Idempotency-Key reused with different request payload",
            )
            raise HTTPException(409, "Idempotency-Key reused with a different request payload")
        return clean_key, req_hash, JSONResponse(status_code=row["status_code"], content=json.loads(row["response_json"]))
    return clean_key, req_hash, None


def _save_idempotency(
    c, tenant_id: int, user_id: int, endpoint_key: str, clean_key: str | None, req_hash: str | None, status_code: int, body: dict
) -> None:
    if not clean_key or not req_hash:
        return
    c.execute(
        "INSERT OR IGNORE INTO idempotency_records("
        "tenant_id, user_id, endpoint_key, idempotency_key, request_hash, status_code, response_json, created_at"
        ") VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (tenant_id, user_id, endpoint_key, clean_key, req_hash, int(status_code), json.dumps(body, sort_keys=True), utc_now()),
    )


def _audit_for_actor(c, role: str, tenant_id: int, actor_id: int, action: str, data: dict) -> None:
    if role == "platform_admin":
        log_platform_event(c, actor_id, action, data)
    else:
        log_event(c, tenant_id, actor_id, action, data)


class _ConcurrencyConflict(Exception):
    def __init__(
        self,
        status_code: int,
        failure_code: str,
        detail: str,
        resource_type: str,
        resource_id: int,
        current_version: int | None = None,
    ):
        super().__init__(detail)
        self.status_code = status_code
        self.failure_code = failure_code
        self.detail = detail
        self.resource_type = resource_type
        self.resource_id = resource_id
        self.current_version = current_version


class _CoiViolation(Exception):
    def __init__(
        self,
        status_code: int,
        failure_code: str,
        detail: str,
        target_type: str,
        target_id: int,
        reason_code: str,
    ):
        super().__init__(detail)
        self.status_code = status_code
        self.failure_code = failure_code
        self.detail = detail
        self.target_type = target_type
        self.target_id = target_id
        self.reason_code = reason_code


def _parse_if_match_version(if_match: str | None) -> int | None:
    if if_match is None:
        return None
    raw = if_match.strip()
    if not raw or raw == "*":
        raise ValueError("Invalid If-Match version precondition")
    m = re.fullmatch(r'(?:[Ww]/)?"?(\d+)"?', raw)
    if not m:
        raise ValueError("Invalid If-Match version precondition")
    ver = int(m.group(1))
    if ver < 1:
        raise ValueError("Invalid If-Match version precondition")
    return ver


def _resolve_expected_version(
    if_match: str | None,
    expected_version: int | None,
    *,
    operation: str,
    u: dict,
) -> int | None:
    try:
        hdr_ver = _parse_if_match_version(if_match)
    except ValueError as exc:
        log_security_failure(
            tenant_id=u["tenant_id"],
            actor_id=u["id"],
            operation=operation,
            failure_code="CONCURRENCY_BAD_PRECONDITION",
            http_status=400,
            detail=str(exc),
        )
        raise HTTPException(400, str(exc))
    if hdr_ver is not None and expected_version is not None and hdr_ver != expected_version:
        log_security_failure(
            tenant_id=u["tenant_id"],
            actor_id=u["id"],
            operation=operation,
            failure_code="CONCURRENCY_PRECONDITION_CONFLICT",
            http_status=400,
            detail="If-Match header disagrees with expected_version field",
        )
        raise HTTPException(400, "Conflicting If-Match header and expected_version value")
    return hdr_ver if hdr_ver is not None else expected_version


def _record_concurrency_conflict(
    *,
    u: dict,
    operation: str,
    status_code: int,
    failure_code: str,
    detail: str,
    resource_type: str,
    resource_id: int,
    expected_version: int | None = None,
    current_version: int | None = None,
) -> None:
    log_security_failure(
        tenant_id=u["tenant_id"],
        actor_id=u["id"],
        operation=operation,
        failure_code=failure_code,
        http_status=status_code,
        detail=detail,
    )
    with connection() as ac:
        log_event(
            ac,
            u["tenant_id"],
            u["id"],
            "concurrency.conflict_blocked",
            {
                "operation": operation,
                "resource_type": resource_type,
                "resource_id": resource_id,
                "http_status": status_code,
                "expected_version": expected_version,
                "current_version": current_version,
            },
        )


def _enforce_version_match(
    *,
    expected_ver: int | None,
    current_ver: int,
    resource_type: str,
    resource_id: int,
    operation: str,
    u: dict,
) -> None:
    if expected_ver is not None and int(current_ver) != int(expected_ver):
        detail = f"Precondition failed: stale {resource_type}#{resource_id} version {expected_ver}; current version is {int(current_ver)}"
        raise _ConcurrencyConflict(
            412,
            "STALE_WRITE_PRECONDITION_FAILED",
            detail,
            resource_type,
            resource_id,
            current_version=int(current_ver),
        )


def _assert_atomic_update(
    cur,
    *,
    precondition_supplied: bool,
    resource_type: str,
    resource_id: int,
) -> None:
    if cur.rowcount == 1:
        return
    status = 412 if precondition_supplied else 409
    code = "STALE_WRITE_PRECONDITION_FAILED" if precondition_supplied else "CONCURRENCY_RACE_CONFLICT"
    raise _ConcurrencyConflict(
        status,
        code,
        f"Concurrent modification detected on {resource_type}#{resource_id}; reload latest version and retry",
        resource_type,
        resource_id,
    )


def _set_etag(response: Response | None, version: int) -> None:
    if response is not None:
        response.headers["ETag"] = f'"{int(version)}"'


def _enforce_and_record_reviewer_coi(
    c,
    *,
    target_type: Literal["evidence", "mock"],
    target_id: int,
    student_id: int,
    reviewer_user: dict,
    coi_attestation: str | None,
    operation: str,
) -> dict:
    """Enforce server-side Reviewer COI checks across evidence and mock assessments."""
    uid = int(reviewer_user["id"])
    tid = int(reviewer_user["tenant_id"])
    if int(student_id) == uid:
        raise _CoiViolation(
            403,
            "COI_SELF_REVIEW_BLOCKED",
            "Self-review is prohibited",
            target_type,
            target_id,
            "self_review",
        )

    rows = [
        as_dict(r)
        for r in c.execute(
            "SELECT * FROM reviewer_coi_declarations WHERE tenant_id=? AND target_type=? AND target_id=? ORDER BY id ASC",
            (tid, target_type, target_id),
        ).fetchall()
    ]
    mine = next((r for r in rows if int(r["reviewer_id"]) == uid), None)

    def _fail_coi(status_code: int, code: str, msg: str, reason_code: str) -> None:
        raise _CoiViolation(status_code, code, msg, target_type, target_id, reason_code)

    if mine:
        st = mine["declaration_status"]
        if mine["conflict_reason_code"] == "unresolved_policy":
            _fail_coi(
                403,
                "COI_UNRESOLVED_POLICY_BLOCKED",
                "Unresolved institutional COI policy prohibits reviewing this item",
                "unresolved_policy",
            )
        if st in ("conflict_declared", "review_declined", "reassigned_pending", "reassigned"):
            _fail_coi(
                403,
                "COI_REVIEW_BLOCKED",
                f"Reviewer COI declaration ({st}) prohibits reviewing this {target_type}",
                st,
            )

    # Fail closed if any unresolved conflict/recusal/pending-reassignment exists on this item
    unresolved_states = ("conflict_declared", "review_declined", "reassigned_pending")
    if any(r["declaration_status"] in unresolved_states for r in rows):
        _fail_coi(
            409,
            "COI_REASSIGNMENT_PENDING",
            f"Assessment of {target_type}#{target_id} is paused pending explicit COI reassignment",
            "reassigned_pending",
        )

    active_reassignments = [
        r for r in rows if r["declaration_status"] == "reassigned" and r["reassigned_to_reviewer_id"] is not None
    ]
    if active_reassignments:
        latest_re = sorted(active_reassignments, key=lambda r: (str(r["decided_at"] or r["updated_at"] or ""), int(r["id"])))[-1]
        if uid != int(latest_re["reassigned_to_reviewer_id"]):
            _fail_coi(
                403,
                "COI_ASSIGNED_TO_OTHER_REVIEWER",
                f"Review of {target_type}#{target_id} has been reassigned to another assessor",
                "reassigned_exclusivity",
            )

    now = utc_now()
    if coi_attestation == "no_known_conflict" and mine is None:
        c.execute(
            """
            INSERT INTO reviewer_coi_declarations(
                tenant_id, target_type, target_id, student_id, reviewer_id,
                declaration_status, conflict_reason_code, rationale, policy_version,
                row_version, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, 'no_known_conflict', 'none', '', 'institutional_baseline_v1', 1, ?, ?)
            """,
            (tid, target_type, target_id, int(student_id), uid, now, now),
        )
        return {"coi_status": "no_known_conflict", "policy_version": "institutional_baseline_v1"}

    return {
        "coi_status": mine["declaration_status"] if mine else "no_conflict_on_file",
        "policy_version": mine["policy_version"] if mine else "institutional_baseline_v1",
    }


async def _read_bounded_body(request: Request, max_bytes: int) -> bytes:
    cl_raw = request.headers.get("Content-Length")
    if cl_raw is not None:
        try:
            if int(cl_raw) > max_bytes:
                raise HTTPException(413, f"Uploaded payload exceeds limit of {max_bytes} bytes")
        except ValueError:
            raise HTTPException(400, "Invalid Content-Length header")
    buf = bytearray()
    async for chunk in request.stream():
        if not chunk:
            continue
        if len(buf) + len(chunk) > max_bytes:
            raise HTTPException(413, f"Uploaded payload exceeds limit of {max_bytes} bytes")
        buf.extend(chunk)
    return bytes(buf)


_APP_START_MONO = time.monotonic()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    cfg = validate_production_config(load_settings())
    configure_logging(cfg.log_format)
    if cfg.storage_backend == "local":
        store.UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    init_db()
    log_structured(
        "info",
        "app.startup",
        env=cfg.env,
        db_backend=cfg.db_backend,
        storage_backend=cfg.storage_backend,
        rate_limit_backend=rate_limiter.status().get("backend"),
        enable_demo=cfg.enable_demo,
        ai_model_in_use=False,
        agents_implemented=False,
    )
    try:
        yield
    finally:
        close_db_pools()


app = FastAPI(
    title="SkillGraph API",
    version="0.2.0",
    description="Human-reviewed, tenant-scoped proof-to-placement platform (AI agents disabled).",
    lifespan=lifespan,
    docs_url="/docs" if _BOOT_CFG.expose_docs else None,
    redoc_url="/redoc" if _BOOT_CFG.expose_docs else None,
    openapi_url="/openapi.json" if _BOOT_CFG.expose_docs else None,
)

if _BOOT_CFG.allowed_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(_BOOT_CFG.allowed_origins),
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-CSRF-Token", "X-Filename", "X-Request-ID"],
    )

WEB = Path(__file__).resolve().parents[1] / "web"
app.mount("/assets", StaticFiles(directory=WEB), name="assets")


def _is_trusted_proxy_ip(ip_str: str, trusted_cidrs: tuple[str, ...]) -> bool:
    if not trusted_cidrs:
        return False
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    for cidr in trusted_cidrs:
        try:
            if addr in ipaddress.ip_network(cidr, strict=False):
                return True
        except ValueError:
            continue
    return False


def _client_ip(request: Request) -> str:
    raw_peer = request.client.host if request.client else ""
    try:
        peer_addr = ipaddress.ip_address(raw_peer).compressed if raw_peer else "unknown"
    except ValueError:
        return "unknown"

    cfg = load_settings()
    if not _is_trusted_proxy_ip(peer_addr, cfg.trusted_proxy_cidrs):
        return peer_addr

    xff = request.headers.get("X-Forwarded-For") or ""
    if not xff.strip():
        return peer_addr

    # Walk right-to-left: strip trusted proxy hops until first untrusted valid client IP
    parts = [p.strip() for p in xff.split(",") if p.strip()]
    for tok in reversed(parts):
        try:
            cand = ipaddress.ip_address(tok).compressed
        except ValueError:
            return peer_addr
        if not _is_trusted_proxy_ip(cand, cfg.trusted_proxy_cidrs):
            return cand
    return peer_addr


def _security_headers(response: Response, path: str, cookie_secure: bool, req_id: str) -> None:
    response.headers["X-Request-ID"] = req_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'none'; "
        "form-action 'self'",
    )
    if cookie_secure:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if path.startswith("/api/"):
        response.headers.setdefault("Cache-Control", "no-store")


@app.middleware("http")
async def security_and_logging_middleware(request: Request, call_next):
    cfg = load_settings()
    req_id = (request.headers.get("X-Request-ID") or str(uuid.uuid4()))[:64]
    request.state.request_id = req_id
    path = request.url.path
    start = time.monotonic()
    tenant_tok = bind_request_tenant_box(None)

    try:
        if path.startswith("/api/") and not path.startswith("/api/health"):
            ip = _client_ip(request)
            if path.startswith("/api/auth/"):
                bucket = "auth"
                limit = cfg.auth_rate_limit_per_min
            elif path.endswith("/attachments") and request.method == "POST":
                bucket = "upload"
                limit = min(cfg.rate_limit_per_min, 60)
            elif path in ("/api/me/erasure", "/api/auth/change-password") and request.method == "POST":
                bucket = "sensitive"
                limit = cfg.auth_rate_limit_per_min
            else:
                bucket = "api"
                limit = cfg.rate_limit_per_min
            try:
                allowed, retry_after = await run_in_threadpool(
                    rate_limiter.allow,
                    bucket,
                    ip,
                    limit,
                    window_seconds=60,
                )
            except RateLimiterOutageError:
                resp = JSONResponse(
                    status_code=503,
                    content={"detail": "Service temporarily unavailable: shared security throttling degraded", "request_id": req_id},
                    headers={"Retry-After": "5"},
                )
                _security_headers(resp, path, cfg.cookie_secure, req_id)
                return resp
            if not allowed:
                resp = JSONResponse(
                    status_code=429,
                    content={"detail": "Too many requests. Please try again later.", "request_id": req_id},
                    headers={"Retry-After": str(retry_after)},
                )
                _security_headers(resp, path, cfg.cookie_secure, req_id)
                return resp

        try:
            response = await call_next(request)
        except Exception as exc:
            log_structured(
                "error",
                "http.unhandled_error",
                request_id=req_id,
                method=request.method,
                path=path,
                error_type=type(exc).__name__,
            )
            resp = JSONResponse(
                status_code=500,
                content={"detail": "Internal server error", "request_id": req_id},
            )
            _security_headers(resp, path, cfg.cookie_secure, req_id)
            return resp

        duration_ms = round((time.monotonic() - start) * 1000, 2)
        _security_headers(response, path, cfg.cookie_secure, req_id)
        log_structured(
            "info",
            "http.request",
            request_id=req_id,
            method=request.method,
            path=path,
            status=response.status_code,
            duration_ms=duration_ms,
        )
        return response
    finally:
        unbind_request_tenant_box(tenant_tok)


@app.get("/", include_in_schema=False)
def home():
    return FileResponse(WEB / "index.html")


def _sign_token(uid: int, jti: str, exp: int, secret_key: str) -> str:
    payload = (
        base64.urlsafe_b64encode(
            json.dumps({"uid": uid, "jti": jti, "exp": exp}, separators=(",", ":")).encode("utf-8")
        )
        .rstrip(b"=")
        .decode("ascii")
    )
    sig = hmac.new(secret_key.encode("utf-8"), payload.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"


def _create_session(c, user_id: int, tenant_id: int, request: Request) -> tuple[str, str, str]:
    cfg = load_settings()
    jti = secrets.token_urlsafe(24)
    csrf_token = secrets.token_urlsafe(24)
    now_dt = datetime.now(timezone.utc)
    exp_dt = now_dt + timedelta(seconds=cfg.session_ttl_seconds)
    ip = _client_ip(request)[:64]
    ua = (request.headers.get("User-Agent") or "")[:200]
    c.execute(
        "INSERT INTO sessions (jti, user_id, tenant_id, csrf_token, created_at, expires_at, ip_addr, user_agent) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (
            jti,
            user_id,
            tenant_id,
            csrf_token,
            now_dt.isoformat(timespec="seconds"),
            exp_dt.isoformat(timespec="seconds"),
            ip,
            ua,
        ),
    )
    token = _sign_token(user_id, jti, int(exp_dt.timestamp()), cfg.effective_signing_key)
    return token, csrf_token, jti


def principal(
    request: Request,
    authorization: str | None = Header(default=None),
):
    cfg = load_settings()
    auth_mode = ""
    raw_token = ""
    if authorization and authorization.startswith("Bearer "):
        raw_token = authorization[7:].strip()
        auth_mode = "bearer"
    elif request.cookies.get(SESSION_COOKIE):
        raw_token = request.cookies.get(SESSION_COOKIE, "").strip()
        auth_mode = "cookie"
    else:
        raise HTTPException(401, "Please sign in")

    try:
        payload, sig = raw_token.split(".", 1)
        expected_sig = hmac.new(
            cfg.effective_signing_key.encode("utf-8"),
            payload.encode("ascii"),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            raise ValueError("bad_sig")
        data = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        if int(data["exp"]) < time.time():
            raise ValueError("expired")
        uid = int(data["uid"])
        jti = str(data["jti"])
        now = utc_now()
        with connection(tenant_id=None) as c:
            if is_postgres(cfg):
                sess = c.execute(
                    "SELECT * FROM skillgraph.lookup_session_and_user(?, ?)",
                    (jti, uid),
                ).fetchone()
                if not sess or sess["revoked_at"] is not None or sess["expires_at"] <= now:
                    raise ValueError("session_revoked")
                u = sess
            else:
                sess = c.execute(
                    "SELECT jti, user_id, tenant_id, csrf_token, expires_at, revoked_at "
                    "FROM sessions WHERE jti=? AND user_id=?",
                    (jti, uid),
                ).fetchone()
                if not sess or sess["revoked_at"] is not None or sess["expires_at"] <= now:
                    raise ValueError("session_revoked")
                u = c.execute(
                    "SELECT u.id, u.tenant_id, u.name, u.email, u.role, u.branch, u.cgpa, u.backlogs, "
                    "u.academic_verified, u.academic_verified_at, "
                    "u.github_consent, u.share_with_recruiters, u.is_active, u.erased_at, t.status AS tenant_status "
                    "FROM users u JOIN tenants t ON t.id = u.tenant_id WHERE u.id=?",
                    (uid,),
                ).fetchone()
        if not u or not u["is_active"] or u["erased_at"] is not None:
            raise ValueError("inactive_user")
        if u["tenant_status"] != "active" and u["role"] != "platform_admin":
            raise HTTPException(403, "College workspace is suspended")
    except HTTPException:
        raise
    except (ValueError, KeyError, TypeError, UnicodeDecodeError, RuntimeError):
        raise HTTPException(401, "Invalid or expired session")

    if auth_mode == "cookie" and request.method in _MUTATING_METHODS:
        csrf_header = (request.headers.get("X-CSRF-Token") or "").strip()
        if not csrf_header or not hmac.compare_digest(csrf_header, sess["csrf_token"]):
            log_security_failure(
                tenant_id=u["tenant_id"] if u else None,
                actor_id=uid,
                operation=f"{request.method}:{request.url.path}",
                failure_code="CSRF_VALIDATION_FAILED",
                http_status=403,
                detail="Cookie-authenticated mutation missing or invalid X-CSRF-Token",
            )
            raise HTTPException(403, "CSRF token missing or invalid")

    user_dict = as_dict(u)
    user_dict.setdefault("id", uid)
    user_dict.pop("is_active", None)
    user_dict.pop("erased_at", None)
    user_dict.pop("tenant_status", None)
    user_dict.pop("jti", None)
    user_dict.pop("user_id", None)
    user_dict.pop("csrf_token", None)
    user_dict.pop("expires_at", None)
    user_dict.pop("revoked_at", None)
    set_request_tenant_id(int(user_dict["tenant_id"]))
    user_dict["_session_jti"] = jti
    user_dict["_csrf_token"] = sess["csrf_token"]
    return user_dict


def _public_user(u: dict) -> dict:
    return {k: v for k, v in u.items() if not k.startswith("_")}


def role_check(u, *roles):
    if u["role"] not in roles:
        log_security_failure(
            tenant_id=u.get("tenant_id"),
            actor_id=u.get("id"),
            operation="role_check",
            failure_code="ROLE_FORBIDDEN",
            http_status=403,
            detail=f"Role {u.get('role')} denied; required {','.join(roles)}",
        )
        raise HTTPException(403, "Not authorized for this role")


def student_scope(u, student_id: int):
    if u["role"] in ("recruiter", "platform_admin"):
        raise HTTPException(404, "Student not found")
    if u["role"] == "student" and u["id"] != student_id:
        raise HTTPException(404, "Student not found")
    with connection() as c:
        st = c.execute(
            "SELECT id, tenant_id, name, branch, cgpa, backlogs, academic_verified, academic_verified_at, share_with_recruiters "
            "FROM users WHERE id=? AND tenant_id=? AND role='student' AND is_active=TRUE AND erased_at IS NULL",
            (student_id, u["tenant_id"]),
        ).fetchone()
    if not st:
        raise HTTPException(404, "Student not found")
    return as_dict(st)


def _parse_json_safe(raw: str | None, fallback):
    if not raw:
        return fallback
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return fallback


def get_job(c, u, job_id: int):
    row = c.execute("SELECT * FROM jobs WHERE id=? AND tenant_id=?", (job_id, u["tenant_id"])).fetchone()
    if not row:
        raise HTTPException(404, "Drive not found")
    d = as_dict(row)
    d["required_skills"] = _parse_json_safe(d.get("required_skills"), [])
    d["allowed_branches"] = _parse_json_safe(d.get("allowed_branches"), [])
    d["allowed_graduation_years"] = _parse_json_safe(d.get("allowed_graduation_years"), [])
    d["required_skill_levels"] = _parse_json_safe(d.get("required_skill_levels"), {})
    return d


def get_profile(c, student_id: int, tenant_id: int):
    claims = [
        as_dict(r)
        for r in c.execute(
            "SELECT * FROM claims WHERE user_id=? AND tenant_id=? ORDER BY skill",
            (student_id, tenant_id),
        )
    ]
    evidences = [
        as_dict(r)
        for r in c.execute(
            "SELECT e.*, rev.name AS verifier_name "
            "FROM evidence e "
            "LEFT JOIN users rev ON rev.id = e.verified_by AND rev.tenant_id = e.tenant_id "
            "WHERE e.user_id=? AND e.tenant_id=? ORDER BY e.id DESC",
            (student_id, tenant_id),
        )
    ]
    att_rows = [
        as_dict(r)
        for r in c.execute(
            "SELECT id, evidence_id, original_filename, mime_type, size_bytes, sha256, created_at "
            "FROM evidence_attachments WHERE tenant_id=? ORDER BY id ASC",
            (tenant_id,),
        )
    ]
    att_by_ev: dict[int, list[dict]] = {}
    for att in att_rows:
        att_by_ev.setdefault(att["evidence_id"], []).append(att)
    for ev in evidences:
        ev["attachments"] = att_by_ev.get(ev["id"], [])

    now = utc_now()
    skills = intel.compute_student_skills(claims, evidences, now, _skill_domain)
    return skills, evidences


def _safe_tenant_upload_path(tenant_id: int, stored_name: str) -> Path:
    base = store.UPLOAD_DIR.resolve()
    target = (base / str(tenant_id) / stored_name).resolve()
    if not target.is_relative_to(base):
        raise HTTPException(400, "Invalid storage path")
    return target


def _verify_tenant_audit(c, tenant_id: int) -> dict:
    events = c.execute(
        "SELECT * FROM audit_events WHERE tenant_id=? ORDER BY id ASC", (tenant_id,)
    ).fetchall()
    previous = "GENESIS"
    failures = []
    for e in events:
        data = json.loads(e["payload"])
        payload = json.dumps(
            {
                "tenant_id": e["tenant_id"],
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


# ---------- Pydantic Request Models ----------

class Login(BaseModel):
    email: str = Field(min_length=3, max_length=200)
    password: str = Field(min_length=1, max_length=200)


class RegisterInput(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    email: str = Field(min_length=5, max_length=200)
    password: str = Field(min_length=10, max_length=128)
    tenant_id: int = Field(ge=1)
    branch: str = Field(default="General Engineering", min_length=2, max_length=100)


class ChangePasswordInput(BaseModel):
    current_password: str = Field(min_length=1, max_length=200)
    new_password: str = Field(min_length=10, max_length=128)


class ErasureInput(BaseModel):
    password: str = Field(min_length=1, max_length=200)
    confirmation: Literal["DELETE_MY_PERSONAL_DATA"]


class ClaimInput(BaseModel):
    skill: str = Field(min_length=2, max_length=70)


class EvidenceInput(BaseModel):
    skill: str = Field(min_length=2, max_length=70)
    kind: Literal["project", "lab", "certificate", "github", "test", "mentor_attestation"]
    title: str = Field(min_length=4, max_length=150)
    source_url: str = Field(default="", max_length=400)
    details: str = Field(default="", max_length=1000)
    supersedes_evidence_id: int | None = Field(default=None, ge=1)


class AttachmentJsonInput(BaseModel):
    filename: str = Field(min_length=1, max_length=180)
    content_type: str = Field(default="", max_length=120)
    content_base64: str = Field(min_length=1)


class VerifyInput(BaseModel):
    decision: Literal["verified", "rejected"]
    method: Literal["practical_challenge", "mentor_assessment", "lab_assessment"]
    note: str = Field(min_length=12, max_length=1000)
    technical_understanding: int = Field(ge=0, le=4)
    independent_execution: int = Field(ge=0, le=4)
    validation: int = Field(ge=0, le=4)
    rubric_code: Literal[
        "practical_competency_v1",
        "code_modification_v1",
        "lab_demonstration_v1",
        "mentor_viva_v1",
    ] = "practical_competency_v1"
    validity_days: int = Field(default=365, ge=30, le=730)
    reverification_note: str = Field(default="", max_length=500)
    expected_version: int | None = Field(default=None, ge=1)
    coi_attestation: Literal["no_known_conflict"] | None = None


class CoiDeclarationInput(BaseModel):
    target_type: Literal["evidence", "mock"]
    target_id: int = Field(ge=1)
    declaration_status: Literal["no_known_conflict", "conflict_declared", "review_declined"]
    conflict_reason_code: Literal[
        "none",
        "personal_or_family",
        "mentor_or_supervisor",
        "department_policy",
        "other_declared",
        "unresolved_policy",
    ] = "none"
    rationale: str = Field(default="", max_length=1000)


class CoiReassignInput(BaseModel):
    action: Literal["reassign", "mark_pending"] = "reassign"
    reassigned_to_reviewer_id: int | None = Field(default=None, ge=1)
    note: str = Field(min_length=6, max_length=500)
    expected_version: int | None = Field(default=None, ge=1)


class LearningActionCreateInput(BaseModel):
    skill: str = Field(min_length=2, max_length=70)
    objective: str = Field(min_length=6, max_length=200)
    description: str = Field(default="", max_length=1000)
    suggested_activity: str = Field(default="", max_length=400)
    reference_resources: list[str] = Field(default_factory=list, max_length=6)
    target_date: str | None = Field(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$")
    job_id: int | None = Field(default=None, ge=1)
    status: Literal["planned", "in_progress", "completed", "evidence_submitted"] = "planned"
    completion_notes: str = Field(default="", max_length=1000)


class LearningActionUpdateInput(BaseModel):
    objective: str | None = Field(default=None, min_length=6, max_length=200)
    description: str | None = Field(default=None, max_length=1000)
    suggested_activity: str | None = Field(default=None, max_length=400)
    target_date: str | None = None
    status: Literal["planned", "in_progress", "completed", "evidence_submitted"] | None = None
    completion_notes: str | None = Field(default=None, max_length=1000)


class LinkActionEvidenceInput(BaseModel):
    evidence_id: int = Field(ge=1)


class ActionEvidenceSubmitInput(BaseModel):
    kind: Literal["project", "lab", "certificate", "github", "test", "mentor_attestation"]
    title: str = Field(min_length=4, max_length=150)
    source_url: str = Field(default="", max_length=400)
    details: str = Field(default="", max_length=1000)
    supersedes_evidence_id: int | None = Field(default=None, ge=1)


class RecalculateEligibilityInput(BaseModel):
    job_id: int | None = Field(default=None, ge=1)


class AppealDecisionInput(BaseModel):
    state: Literal["resolved", "rejected"]
    note: str = Field(min_length=12, max_length=500)
    expected_version: int | None = Field(default=None, ge=1)


class ConsentInput(BaseModel):
    github_consent: bool | None = None
    share_with_recruiters: bool | None = None


class GithubInput(BaseModel):
    url: str


class StudentProfileUpdateInput(BaseModel):
    roll_number: str = Field(default="", max_length=40)
    graduation_year: int | None = Field(default=None, ge=2020, le=2040)
    degree_programme: str = Field(default="", max_length=100)
    current_semester: int | None = Field(default=None, ge=1, le=12)
    headline: str = Field(default="", max_length=140)
    bio: str = Field(default="", max_length=800)
    portfolio_url: str = Field(default="", max_length=400)
    target_roles: list[str] = Field(default_factory=list, max_length=6)


class JobInput(BaseModel):
    company: str = Field(min_length=2, max_length=100)
    title: str = Field(min_length=3, max_length=100)
    role_type: str = Field(min_length=2, max_length=40)
    min_cgpa: float = Field(ge=0, le=10)
    max_backlogs: int = Field(ge=0, le=20)
    required_skills: list[str] = Field(min_length=1, max_length=12)
    date_text: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$")
    opportunity_kind: Literal["full_time", "internship"] = "full_time"
    location: str = Field(default="", max_length=120)
    description: str = Field(default="", max_length=1000)
    allowed_branches: list[str] = Field(default_factory=list, max_length=20)
    allowed_graduation_years: list[int] = Field(default_factory=list, max_length=10)
    required_skill_levels: dict[str, Literal["verified", "proficient", "advanced"]] = Field(default_factory=dict)
    application_open_date: str | None = Field(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$")
    application_close_date: str | None = Field(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$")


class JobStateInput(BaseModel):
    state: Literal["upcoming", "open", "closed", "completed"]
    expected_version: int | None = Field(default=None, ge=1)


class RuleInput(BaseModel):
    min_cgpa: float = Field(ge=0, le=10)
    max_backlogs: int = Field(ge=0, le=20)
    required_skills: list[str] = Field(min_length=1, max_length=12)
    allowed_branches: list[str] | None = Field(default=None, max_length=20)
    allowed_graduation_years: list[int] | None = Field(default=None, max_length=10)
    required_skill_levels: dict[str, Literal["verified", "proficient", "advanced"]] | None = None
    application_open_date: str | None = None
    application_close_date: str | None = None
    expected_version: int | None = Field(default=None, ge=1)
    expected_rule_version: int | None = Field(default=None, ge=1)


class StageTransitionInput(BaseModel):
    to_stage: Literal[
        "officer_screening",
        "shortlisted",
        "assessment",
        "interview",
        "final_selection",
        "rejected",
    ]
    student_visible_note: str = Field(min_length=6, max_length=500)
    internal_note: str = Field(default="", max_length=1000)
    expected_version: int | None = Field(default=None, ge=1)


class ScheduleCreateInput(BaseModel):
    stage_type: Literal["assessment", "technical_interview", "hr_interview", "group_discussion"]
    scheduled_at: str = Field(min_length=10, max_length=64)
    location_or_link: str = Field(min_length=2, max_length=300)
    notes: str = Field(default="", max_length=500)


class ScheduleUpdateInput(BaseModel):
    action: Literal["reschedule", "complete", "cancel"]
    scheduled_at: str | None = Field(default=None, max_length=64)
    location_or_link: str | None = Field(default=None, max_length=300)
    reason: str = Field(default="", max_length=500)
    interview_outcome: Literal["pending", "pass", "hold", "fail", "no_show"] | None = None
    outcome_note: str | None = Field(default=None, max_length=500)
    expected_version: int | None = Field(default=None, ge=1)


class OfferCreateInput(BaseModel):
    issue_date: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$")
    response_deadline: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$")
    compensation_summary: str = Field(min_length=4, max_length=300)


class OfferRespondInput(BaseModel):
    decision: Literal["accept", "decline"]
    note: str = Field(default="", max_length=500)
    expected_version: int | None = Field(default=None, ge=1)


class OfferVerifyOutcomeInput(BaseModel):
    note: str = Field(min_length=6, max_length=500)
    expected_version: int | None = Field(default=None, ge=1)


class OfferCorrectionInput(BaseModel):
    new_offer_status: Literal["withdrawn_by_officer", "superseded"]
    reason: str = Field(min_length=12, max_length=500)
    expected_version: int | None = Field(default=None, ge=1)


class AppealInput(BaseModel):
    reason: str = Field(min_length=12, max_length=500)


class DecisionInput(BaseModel):
    decision: Literal["approved", "rejected"]
    note: str = Field(min_length=8, max_length=500)
    expected_version: int | None = Field(default=None, ge=1)


class MockInput(BaseModel):
    role: str = Field(default="backend", max_length=50)
    answers: dict[str, str]
    interview_reflection: str = Field(min_length=12, max_length=1000)


class MockReviewInput(BaseModel):
    feedback: str = Field(min_length=12, max_length=1000)
    readiness_rating: int = Field(ge=1, le=4)
    coi_attestation: Literal["no_known_conflict"] | None = None


class LearningProgressInput(BaseModel):
    skill: str = Field(min_length=2, max_length=70)
    task_title: str = Field(min_length=4, max_length=200)
    status: Literal["not_started", "in_progress", "completed"]
    evidence_id: int | None = None
    notes: str = Field(default="", max_length=500)


class ProvisionUserInput(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    email: str = Field(min_length=5, max_length=200)
    password: str = Field(min_length=10, max_length=128)
    role: Literal["student", "reviewer", "officer", "recruiter"]
    branch: str = Field(default="", max_length=100)
    cgpa: float | None = Field(default=None, ge=0, le=10)
    backlogs: int | None = Field(default=None, ge=0, le=20)
    academic_verified: bool | None = None


class VerifyAcademicsInput(BaseModel):
    branch: str = Field(min_length=2, max_length=100)
    cgpa: float = Field(ge=0, le=10)
    backlogs: int = Field(ge=0, le=20)
    note: str = Field(min_length=6, max_length=500)


class UpdateCollegeUserInput(BaseModel):
    is_active: bool | None = None
    branch: str | None = Field(default=None, max_length=100)
    cgpa: float | None = Field(default=None, ge=0, le=10)
    backlogs: int | None = Field(default=None, ge=0, le=20)


class CreateTenantInput(BaseModel):
    name: str = Field(min_length=3, max_length=150)
    slug: str = Field(min_length=3, max_length=50)


class UpdateTenantInput(BaseModel):
    status: Literal["active", "suspended"]


class RetentionRunInput(BaseModel):
    dry_run: bool = True


# ---------- Health & Demo ----------

@app.get("/api/health")
@app.get("/api/health/live")
def health():
    cfg = load_settings()
    return {
        "status": "ok",
        "prototype": not cfg.is_production,
        "environment": cfg.env,
        "uptime_seconds": round(time.monotonic() - _APP_START_MONO, 2),
        "ai_model_in_use": False,
        "agents_implemented": False,
        "ai_status": "disabled_not_implemented",
        "advisory_agent_contracts_ready": True,
        "ai_inference_enabled": cfg.enable_ai_inference,
        "autonomous_agents_active": False,
        "four_engines_active": True,
        "a7_status": "MANDATORILY_DISABLED",
        "ui_10_status": "FAIL_CLOSED",
        "conf_14_status": "OPEN_DECISION",
    }


@app.get("/api/health/ready")
def health_ready():
    checks: dict[str, object] = {}
    ready = True
    try:
        db_info = store.check_db_readiness()
        checks["database"] = db_info["database"]
        checks["db_backend"] = db_info["backend"]
        checks["schema_version"] = db_info["schema_version"]
        checks["migrations_current"] = db_info["migrations_current"]
        if db_info["backend"] == "postgres":
            checks["rls_active"] = db_info["rls_active"]
            if not db_info["rls_active"]:
                ready = False
        if not checks["migrations_current"]:
            ready = False
    except Exception as exc:
        checks["database"] = f"error:{type(exc).__name__}"
        ready = False

    try:
        st_info = get_storage_backend().health_check()
        checks["upload_storage"] = st_info["status"]
        checks["storage_backend"] = st_info["backend"]
    except Exception as exc:
        checks["upload_storage"] = f"error:{type(exc).__name__}"
        checks["storage_backend"] = load_settings().storage_backend
        ready = False

    rl_info = rate_limiter.status()
    checks["rate_limiter"] = rl_info["status"]
    checks["rate_limit_backend"] = rl_info["backend"]
    checks["rate_limit_shared_active"] = rl_info.get("shared_enforcement_active", False)
    if rl_info["status"] == "degraded":
        ready = False
    checks["ai_agents"] = "disabled_not_implemented"
    status_code = 200 if ready else 503
    return JSONResponse(status_code=status_code, content={"ready": ready, "checks": checks})


@app.get("/api/demo/accounts")
def accounts():
    cfg = load_settings()
    if not cfg.enable_demo:
        raise HTTPException(404, "Not found")
    # Deliberately demo-only: disabled in production.
    return {
        "password": "DemoPass123!",
        "users": [
            {"email": "rahul@northstar.demo", "role": "student", "tenant": "Northstar"},
            {"email": "priya@northstar.demo", "role": "student", "tenant": "Northstar"},
            {"email": "reviewer@northstar.demo", "role": "reviewer", "tenant": "Northstar"},
            {"email": "officer@northstar.demo", "role": "officer", "tenant": "Northstar"},
            {"email": "admin@northstar.demo", "role": "college_admin", "tenant": "Northstar"},
            {"email": "recruiter@northstar.demo", "role": "recruiter", "tenant": "Northstar"},
            {"email": "aarav@harbor.demo", "role": "student", "tenant": "Harbor"},
            {"email": "reviewer@harbor.demo", "role": "reviewer", "tenant": "Harbor"},
            {"email": "officer@harbor.demo", "role": "officer", "tenant": "Harbor"},
            {"email": "platform@skillgraph.demo", "role": "platform_admin", "tenant": "Platform"},
        ],
    }


@app.get("/api/public/tenants")
def public_tenants():
    """Public list of active college tenants for student self-registration."""
    cfg = load_settings()
    if not cfg.allow_self_registration:
        return []
    with connection() as c:
        rows = c.execute(
            "SELECT id, name, slug FROM tenants WHERE status='active' ORDER BY name"
        ).fetchall()
    return [as_dict(r) for r in rows]


# ---------- Auth & Session Management ----------

@app.post("/api/auth/register", status_code=201)
def register(body: RegisterInput, request: Request):
    cfg = load_settings()
    if not cfg.allow_self_registration:
        raise HTTPException(403, "Public self-registration is disabled in this environment")
    email = body.email.strip().lower()
    if not _EMAIL_RE.match(email):
        raise HTTPException(422, "Invalid email address")
    pw_errors = validate_password_strength(body.password)
    if pw_errors:
        raise HTTPException(422, " ".join(pw_errors))
    now = utc_now()
    with connection(tenant_id=body.tenant_id) as c:
        t = c.execute("SELECT id, status FROM tenants WHERE id=?", (body.tenant_id,)).fetchone()
        if not t or t["status"] != "active":
            raise HTTPException(404, "Active college workspace not found")
        if is_postgres(cfg):
            exists_flag = bool(c.execute("SELECT skillgraph.check_email_exists(?) AS f", (email,)).fetchone()["f"])
        else:
            exists_flag = bool(c.execute("SELECT id FROM users WHERE email=?", (email,)).fetchone())
        if exists_flag:
            raise HTTPException(409, "An account with this email already exists")
        # Always force student role on self-registration — no privilege escalation.
        # Academic standing starts unverified (NULL/False) until confirmed by the college.
        cur = c.execute(
            """
            INSERT INTO users(
                tenant_id, name, email, password_hash, role, branch, cgpa, backlogs,
                academic_verified, academic_verified_at,
                github_consent, share_with_recruiters, is_active, created_at, updated_at, password_changed_at
            ) VALUES (?, ?, ?, ?, 'student', ?, NULL, NULL, FALSE, NULL, FALSE, FALSE, TRUE, ?, ?, ?)
            """,
            (body.tenant_id, body.name.strip(), email, pw_hash(body.password), body.branch.strip(), now, now, now),
        )
        uid = cur.lastrowid
        log_event(c, body.tenant_id, uid, "auth.registered", {"role": "student", "academic_verified": False})
    return {"id": uid, "email": email, "role": "student", "tenant_id": body.tenant_id, "academic_verified": False}


@app.post("/api/auth/login")
def login(body: Login, request: Request, response: Response):
    cfg = load_settings()
    email = body.email.strip().lower()
    now_dt = datetime.now(timezone.utc)
    now = now_dt.isoformat(timespec="seconds")

    id_bucket_key = f"login:{hashlib.sha256(email.encode('utf-8')).hexdigest()[:24]}"
    id_allowed, id_retry = rate_limiter.allow("auth_identity", id_bucket_key, cfg.auth_rate_limit_per_min, window_seconds=60)
    if not id_allowed:
        raise HTTPException(
            429,
            "Too many login attempts for this identity. Please try again later.",
            headers={"Retry-After": str(id_retry)},
        )

    with connection(tenant_id=None) as c0:
        if is_postgres(cfg):
            r = c0.execute("SELECT * FROM skillgraph.lookup_user_for_login(?)", (email,)).fetchone()
        else:
            r = c0.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()

    if not r:
        pw_check(body.password, _DUMMY_PW_HASH)
        log_security_failure(
            tenant_id=None,
            actor_id=None,
            operation="POST:/api/auth/login",
            failure_code="AUTH_UNKNOWN_ACCOUNT",
            http_status=401,
            detail="Login attempt for unknown account",
        )
        raise HTTPException(401, "Invalid login")
    if r["erased_at"] is not None or not r["is_active"]:
        pw_check(body.password, r["password_hash"])
        log_security_failure(
            tenant_id=r["tenant_id"],
            actor_id=r["id"],
            operation="POST:/api/auth/login",
            failure_code="AUTH_INACTIVE_OR_ERASED",
            http_status=401,
            detail="Login attempt on inactive or erased account",
        )
        raise HTTPException(401, "Invalid login")
    if r["locked_until"] and r["locked_until"] > now:
        log_security_failure(
            tenant_id=r["tenant_id"],
            actor_id=r["id"],
            operation="POST:/api/auth/login",
            failure_code="AUTH_ACCOUNT_LOCKED",
            http_status=429,
            detail="Login attempt while account locked",
        )
        raise HTTPException(
            429,
            "Account temporarily locked due to repeated failed attempts. Try again later.",
            headers={"Retry-After": str(cfg.lockout_seconds)},
        )

    with connection(tenant_id=r["tenant_id"]) as c:
        if not pw_check(body.password, r["password_hash"]):
            attempts = int(r["failed_login_attempts"] or 0) + 1
            locked_until = (
                (now_dt + timedelta(seconds=cfg.lockout_seconds)).isoformat(timespec="seconds")
                if attempts >= cfg.lockout_threshold
                else None
            )
            c.execute(
                "UPDATE users SET failed_login_attempts=?, locked_until=?, updated_at=? WHERE id=?",
                (attempts, locked_until, now, r["id"]),
            )
            _audit_for_actor(c, r["role"], r["tenant_id"], r["id"], "auth.login_failed", {"locked": bool(locked_until)})
            c.commit()
            log_security_failure(
                tenant_id=r["tenant_id"],
                actor_id=r["id"],
                operation="POST:/api/auth/login",
                failure_code="AUTH_LOCKOUT_TRIGGERED" if locked_until else "AUTH_BAD_PASSWORD",
                http_status=429 if locked_until else 401,
                detail=f"Failed password attempt #{attempts}",
            )
            if locked_until:
                raise HTTPException(
                    429,
                    "Account temporarily locked due to repeated failed attempts.",
                    headers={"Retry-After": str(cfg.lockout_seconds)},
                )
            raise HTTPException(401, "Invalid login")

        # Upgrade legacy hash transparently on successful login
        if pw_needs_rehash(r["password_hash"]):
            c.execute(
                "UPDATE users SET password_hash=?, failed_login_attempts=0, locked_until=NULL, updated_at=?, password_changed_at=? WHERE id=?",
                (pw_hash(body.password), now, now, r["id"]),
            )
        else:
            c.execute(
                "UPDATE users SET failed_login_attempts=0, locked_until=NULL, updated_at=? WHERE id=?",
                (now, r["id"]),
            )
        token, csrf_token, _jti = _create_session(c, r["id"], r["tenant_id"], request)
        _audit_for_actor(c, r["role"], r["tenant_id"], r["id"], "auth.login", {"role": r["role"]})

    response.set_cookie(
        key=SESSION_COOKIE,
        value=token,
        max_age=cfg.session_ttl_seconds,
        httponly=True,
        secure=cfg.cookie_secure,
        samesite="lax",
        path="/",
    )
    return {
        "token": token,
        "csrf_token": csrf_token,
        "user": {"id": r["id"], "name": r["name"], "role": r["role"], "tenant_id": r["tenant_id"]},
    }


@app.post("/api/auth/logout")
def logout(response: Response, u=Depends(principal)):
    now = utc_now()
    with connection() as c:
        c.execute(
            "UPDATE sessions SET revoked_at=? WHERE jti=? AND user_id=?",
            (now, u["_session_jti"], u["id"]),
        )
        _audit_for_actor(c, u["role"], u["tenant_id"], u["id"], "auth.logout", {})
    response.delete_cookie(SESSION_COOKIE, path="/")
    return {"success": True}


@app.post("/api/auth/logout-all")
def logout_all(response: Response, u=Depends(principal)):
    now = utc_now()
    with connection() as c:
        cur = c.execute(
            "UPDATE sessions SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL",
            (now, u["id"]),
        )
        _audit_for_actor(c, u["role"], u["tenant_id"], u["id"], "auth.logout_all", {"revoked_sessions": cur.rowcount})
    response.delete_cookie(SESSION_COOKIE, path="/")
    return {"success": True, "revoked_sessions": cur.rowcount}


@app.post("/api/auth/change-password")
def change_password(body: ChangePasswordInput, u=Depends(principal)):
    pw_errors = validate_password_strength(body.new_password)
    if pw_errors:
        raise HTTPException(422, " ".join(pw_errors))
    now = utc_now()
    with connection() as c:
        r = c.execute("SELECT password_hash FROM users WHERE id=?", (u["id"],)).fetchone()
        if not r or not pw_check(body.current_password, r["password_hash"]):
            raise HTTPException(401, "Current password is incorrect")
        c.execute(
            "UPDATE users SET password_hash=?, password_changed_at=?, updated_at=? WHERE id=?",
            (pw_hash(body.new_password), now, now, u["id"]),
        )
        # Revoke all other active sessions on credential change
        c.execute(
            "UPDATE sessions SET revoked_at=? WHERE user_id=? AND jti!=? AND revoked_at IS NULL",
            (now, u["id"], u["_session_jti"]),
        )
        _audit_for_actor(c, u["role"], u["tenant_id"], u["id"], "auth.password_changed", {})
    return {"success": True, "other_sessions_revoked": True}


def _session_ref(jti: str) -> str:
    return hashlib.sha256(jti.encode("utf-8")).hexdigest()[:16]


@app.get("/api/auth/sessions")
def list_my_sessions(u=Depends(principal)):
    now = utc_now()
    with connection() as c:
        rows = c.execute(
            "SELECT jti, created_at, expires_at, revoked_at, ip_addr, user_agent "
            "FROM sessions WHERE user_id=? ORDER BY created_at DESC LIMIT 25",
            (u["id"],),
        ).fetchall()
    out = []
    for r in rows:
        out.append({
            "session_ref": _session_ref(r["jti"]),
            "is_current": r["jti"] == u["_session_jti"],
            "active": r["revoked_at"] is None and r["expires_at"] > now,
            "created_at": r["created_at"],
            "expires_at": r["expires_at"],
            "revoked_at": r["revoked_at"],
            "ip_addr": r["ip_addr"],
            "user_agent": (r["user_agent"] or "")[:120],
        })
    return {"sessions": out}


@app.delete("/api/auth/sessions/{session_ref}")
def revoke_specific_session(session_ref: str, response: Response, u=Depends(principal)):
    now = utc_now()
    with connection() as c:
        rows = c.execute(
            "SELECT jti, revoked_at FROM sessions WHERE user_id=?",
            (u["id"],),
        ).fetchall()
        matched_jti = None
        for r in rows:
            if _session_ref(r["jti"]) == session_ref:
                matched_jti = r["jti"]
                if r["revoked_at"] is not None:
                    return {"revoked": False, "already_revoked": True, "session_ref": session_ref}
                break
        if matched_jti is None:
            raise HTTPException(404, "Session not found")
        c.execute(
            "UPDATE sessions SET revoked_at=? WHERE jti=? AND user_id=?",
            (now, matched_jti, u["id"]),
        )
        _audit_for_actor(
            c, u["role"], u["tenant_id"], u["id"], "auth.session_revoked",
            {"session_ref": session_ref, "was_current": matched_jti == u["_session_jti"]},
        )
    if matched_jti == u["_session_jti"]:
        response.delete_cookie(SESSION_COOKIE, path="/")
    return {"revoked": True, "session_ref": session_ref, "signed_out_current": matched_jti == u["_session_jti"]}


@app.get("/api/privacy/notice")
def privacy_notice():
    cfg = load_settings()
    return {
        "notice_version": PRIVACY_NOTICE_VERSION,
        "environment": cfg.env,
        "synthetic_only": True,
        "ai_model_in_use": False,
        "agents_implemented": False,
        "a7_status": "MANDATORILY_DISABLED",
        "advisory_agent_contracts_ready": True,
        "ai_inference_enabled": cfg.enable_ai_inference,
        "autonomous_agents_active": False,
        "four_engines_active": True,
        "ui_10_status": "FAIL_CLOSED",
        "conf_14_status": "OPEN_DECISION",
        "minor_dpdp_status": "PENDING_QUALIFIED_LEGAL_AND_GUARDIAN_REVIEW",
        "legal_signoff_status": "PENDING_DECISION",
        "data_rights": [
            "JSON personal data export via GET /api/me/data-export",
            "Reversible GitHub/recruiter consent via POST /api/consent",
            "Self-service personal data erasure & snapshot redaction via POST /api/me/erasure",
        ],
        "summary": (
            "SkillGraph processes college-scoped records using deterministic rules and human review only. "
            "Autonomous AI agents and A7 analytics are disabled. Real minor (<18) student data must NOT be entered "
            "until DPDP Rule 10 verifiable guardian consent and legal counsel review (HO-02/HO-03/HO-06) are approved."
        ),
    }


@app.get("/api/skills/taxonomy")
def skills_taxonomy(u=Depends(principal)):
    role_check(u, "student", "reviewer", "officer", "college_admin", "recruiter", "platform_admin")
    return {
        "taxonomy_version": "local-deterministic-v1",
        "competency_level_equivalence": "UNRESOLVED_FAIL_CLOSED",
        "domains": sorted({str(item["domain"]) for item in LOCAL_SKILL_TAXONOMY}),
        "skills": LOCAL_SKILL_TAXONOMY,
    }


@app.get("/api/me")
def me(u=Depends(principal)):
    with connection() as c:
        t = c.execute("SELECT name, slug, status FROM tenants WHERE id=?", (u["tenant_id"],)).fetchone()
    return {
        **_public_user(u),
        "tenant_name": t["name"] if t else "",
        "tenant_slug": t["slug"] if t else "",
        "csrf_token": u["_csrf_token"],
    }


# ---------- Student, Profile & Evidence ----------

@app.get("/api/students")
def students(u=Depends(principal)):
    role_check(u, "reviewer", "officer", "college_admin")
    with connection() as c:
        out = []
        for row in c.execute(
            "SELECT id, name, branch, cgpa, backlogs, academic_verified, academic_verified_at FROM users "
            "WHERE tenant_id=? AND role='student' AND is_active=TRUE AND erased_at IS NULL ORDER BY name",
            (u["tenant_id"],),
        ):
            s = as_dict(row)
            s["skills"], _ = get_profile(c, s["id"], u["tenant_id"])
            out.append(s)
    return out


def _get_student_profile_details(c, student_id: int, tenant_id: int) -> dict:
    row = c.execute(
        "SELECT roll_number, graduation_year, degree_programme, current_semester, headline, bio, portfolio_url, target_roles, updated_at "
        "FROM student_profiles WHERE user_id=? AND tenant_id=?",
        (student_id, tenant_id),
    ).fetchone()
    if not row:
        return {
            "roll_number": "",
            "graduation_year": None,
            "degree_programme": "",
            "current_semester": None,
            "headline": "",
            "bio": "",
            "portfolio_url": "",
            "target_roles": [],
            "updated_at": None,
        }
    d = as_dict(row)
    try:
        parsed_roles = json.loads(d["target_roles"] or "[]")
        d["target_roles"] = parsed_roles if isinstance(parsed_roles, list) else []
    except json.JSONDecodeError:
        d["target_roles"] = []
    return d


@app.get("/api/students/{student_id}/profile")
def student_profile(student_id: int, u=Depends(principal)):
    st = student_scope(u, student_id)
    with connection() as c:
        skills, evidences = get_profile(c, student_id, u["tenant_id"])
        details = _get_student_profile_details(c, student_id, u["tenant_id"])
    return {"student": st, "profile_details": details, "skills": skills, "evidence": evidences}


@app.get("/api/me/profile")
def my_profile(u=Depends(principal)):
    role_check(u, "student")
    return student_profile(u["id"], u)


@app.put("/api/me/profile")
def update_my_profile(body: StudentProfileUpdateInput, u=Depends(principal)):
    role_check(u, "student")
    try:
        clean_portfolio = validate_https_url(body.portfolio_url)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    roles = list(dict.fromkeys(r.strip()[:40] for r in body.target_roles if r.strip()))[:6]
    now = utc_now()
    with connection() as c:
        c.execute(
            """
            INSERT INTO student_profiles(
                user_id, tenant_id, roll_number, graduation_year, degree_programme, current_semester, headline, bio, portfolio_url, target_roles, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(user_id) DO UPDATE SET
                roll_number=excluded.roll_number,
                graduation_year=excluded.graduation_year,
                degree_programme=excluded.degree_programme,
                current_semester=excluded.current_semester,
                headline=excluded.headline,
                bio=excluded.bio,
                portfolio_url=excluded.portfolio_url,
                target_roles=excluded.target_roles,
                updated_at=excluded.updated_at
            """,
            (
                u["id"],
                u["tenant_id"],
                body.roll_number.strip(),
                body.graduation_year,
                body.degree_programme.strip(),
                body.current_semester,
                body.headline.strip(),
                body.bio.strip(),
                clean_portfolio,
                json.dumps(roles),
                now,
            ),
        )
        log_event(c, u["tenant_id"], u["id"], "profile.updated", {"graduation_year": body.graduation_year})
        details = _get_student_profile_details(c, u["id"], u["tenant_id"])
    return {"success": True, "profile_details": details}


@app.post("/api/skills/claim")
def claim(body: ClaimInput, u=Depends(principal)):
    role_check(u, "student")
    name = _normalize_skill(body.skill)
    if len(name) < 2:
        raise HTTPException(422, "Skill name must be at least 2 characters")
    with connection() as c:
        canonical = _upsert_claim(c, u["tenant_id"], u["id"], name)
        log_event(c, u["tenant_id"], u["id"], "skill.claim", {"skill": canonical})
    return {"skill": canonical, "status": "claimed"}


RUBRIC_CATALOG: dict[str, dict] = {
    "practical_competency_v1": {
        "code": "practical_competency_v1",
        "title": "Practical Competency Assessment v1",
        "description": "General hands-on verification across technical understanding, independent execution, and validation.",
        "dimensions": ["technical_understanding", "independent_execution", "validation"],
        "min_dimension_score": 3,
        "default_validity_days": 365,
        "min_validity_days": 30,
        "max_validity_days": 730,
    },
    "code_modification_v1": {
        "code": "code_modification_v1",
        "title": "Live Code Modification Challenge v1",
        "description": "Assessor observes candidate modifying, debugging, and explaining code without unreviewed copy-paste.",
        "dimensions": ["technical_understanding", "independent_execution", "validation"],
        "min_dimension_score": 3,
        "default_validity_days": 365,
        "min_validity_days": 30,
        "max_validity_days": 730,
    },
    "lab_demonstration_v1": {
        "code": "lab_demonstration_v1",
        "title": "Supervised Lab Demonstration v1",
        "description": "Verification performed in a supervised lab or simulator environment with reproducible test checks.",
        "dimensions": ["technical_understanding", "independent_execution", "validation"],
        "min_dimension_score": 3,
        "default_validity_days": 365,
        "min_validity_days": 30,
        "max_validity_days": 730,
    },
    "mentor_viva_v1": {
        "code": "mentor_viva_v1",
        "title": "Mentor Technical Viva v1",
        "description": "Structured faculty/mentor oral review questioning design trade-offs, limitations, and verification steps.",
        "dimensions": ["technical_understanding", "independent_execution", "validation"],
        "min_dimension_score": 3,
        "default_validity_days": 180,
        "min_validity_days": 30,
        "max_validity_days": 730,
    },
}

LOCAL_SKILL_RESOURCES: dict[str, dict] = {
    "python": {
        "suggested_activity": "Build a small tested Python API endpoint or CLI utility and prepare to modify a function live during review.",
        "reference_resources": [
            "Local SkillGraph task checklist: Build a Python API endpoint with tests",
            "Local lab guideline: Include unit tests covering edge cases and input validation",
        ],
    },
    "sql": {
        "suggested_activity": "Write and document JOIN, GROUP BY, and indexing queries against a synthetic SQLite dataset.",
        "reference_resources": [
            "Local SkillGraph task checklist: Solve two JOIN and aggregation exercises",
            "Local lab guideline: Document query plans and foreign-key constraints",
        ],
    },
    "rest apis": {
        "suggested_activity": "Design and test a versioned REST contract with pagination, validation errors, and authorization checks.",
        "reference_resources": [
            "Local SkillGraph task checklist: Implement and test pagination and error codes",
            "Local lab guideline: Document HTTP status semantics and request schemas",
        ],
    },
    "c++": {
        "suggested_activity": "Modify a sample C++ parser with explicit memory ownership and verify behavior with unit tests.",
        "reference_resources": [
            "Local SkillGraph task checklist: Explain memory ownership in a sample firmware routine",
        ],
    },
    "embedded systems": {
        "suggested_activity": "Implement a simulated sensor interface demonstrating fault handling and deterministic recovery.",
        "reference_resources": [
            "Local SkillGraph task checklist: Implement a sensor interface in a simulator",
        ],
    },
    "pcb design": {
        "suggested_activity": "Walk through a power-path schematic and run a netlist validation against interface requirements.",
        "reference_resources": [
            "Local SkillGraph task checklist: Explain a power-path schematic",
        ],
    },
    "git": {
        "suggested_activity": "Prepare a small branch demonstrating clean commits, diff review, and conflict resolution.",
        "reference_resources": [
            "Local SkillGraph task checklist: Create a reviewed pull request demonstrating a clear change",
        ],
    },
    "javascript": {
        "suggested_activity": "Build an accessible client-side form with client validation and zero unsafe HTML injection.",
        "reference_resources": [
            "Local SkillGraph task checklist: Build and test a client-side data form",
        ],
    },
    "postgresql": {
        "suggested_activity": "Write a schema migration and test PostgreSQL row-level security isolation across two synthetic tenants.",
        "reference_resources": [
            "Local SkillGraph task checklist: Validate FORCE ROW LEVEL SECURITY and composite tenant FKs",
        ],
    },
    "typescript": {
        "suggested_activity": "Create strictly typed API request/response validators with zero 'any' bypasses and unit tests.",
        "reference_resources": [
            "Local SkillGraph task checklist: Enforce closed unions and schema validation in TypeScript",
        ],
    },
    "docker": {
        "suggested_activity": "Package an unprivileged non-root container with read-only rootfs and verified /api/health/ready probe.",
        "reference_resources": [
            "Local SkillGraph task checklist: Verify non-root uid, dropped capabilities, and clean shutdown",
        ],
    },
    "linux": {
        "suggested_activity": "Document least-privilege file permissions (0700/0600), service logs, and backup verification steps.",
        "reference_resources": [
            "Local SkillGraph task checklist: Audit directory permissions and process inspection outputs",
        ],
    },
    "data structures & algorithms": {
        "suggested_activity": "Implement and benchmark hash maps, balanced trees, or graph traversal with invariant unit tests.",
        "reference_resources": [
            "Local SkillGraph task checklist: Prove time/space bounds with deterministic test cases",
        ],
    },
    "automated testing": {
        "suggested_activity": "Write adversarial negative tests covering boundary conditions, auth failures, and regression cases.",
        "reference_resources": [
            "Local SkillGraph task checklist: Verify negative assertions alongside happy-path tests",
        ],
    },
}


def _local_resources_for_skill(skill: str) -> dict:
    entry = LOCAL_SKILL_RESOURCES.get(skill.strip().casefold())
    if entry:
        return entry
    return {
        "suggested_activity": f"Complete a scoped practical artifact demonstrating {skill.strip()} with reproducible checks for reviewer evaluation.",
        "reference_resources": [
            f"Local SkillGraph guideline: Prepare verifiable evidence explaining design, execution, and limits for {skill.strip()}",
        ],
    }


def _validate_supersedes_evidence(c, tenant_id: int, user_id: int, skill_norm: str, supersedes_id: int | None) -> None:
    if supersedes_id is None:
        return
    prior = c.execute(
        "SELECT id, user_id, skill, status, expires_at FROM evidence WHERE id=? AND tenant_id=?",
        (supersedes_id, tenant_id),
    ).fetchone()
    if not prior or prior["user_id"] != user_id:
        raise HTTPException(404, "Referenced prior evidence not found")
    if prior["skill"].strip().casefold() != skill_norm.strip().casefold():
        raise HTTPException(400, "Resubmitted evidence must match the competency of the prior evidence")
    now = utc_now()
    is_expired_verified = prior["status"] == "verified" and bool(prior["expires_at"]) and prior["expires_at"] <= now
    if prior["status"] != "rejected" and not is_expired_verified:
        raise HTTPException(400, "Only rejected or expired verified evidence can be superseded by a resubmission")


def _prior_criteria_map(c, tenant_id: int, student_id: int, job_id: int) -> tuple[str | None, dict[str, str]]:
    rows = c.execute(
        "SELECT new_status, changed_criteria_json FROM eligibility_decisions "
        "WHERE tenant_id=? AND user_id=? AND job_id=? ORDER BY id ASC",
        (tenant_id, student_id, job_id),
    ).fetchall()
    if not rows:
        return None, {}
    state_map: dict[str, str] = {}
    last_status = None
    for row in rows:
        last_status = row["new_status"]
        try:
            changes = json.loads(row["changed_criteria_json"] or "[]")
            for ch in changes:
                if isinstance(ch, dict) and ch.get("criterion") and ch.get("to_status") is not None:
                    state_map[ch["criterion"]] = ch["to_status"]
        except json.JSONDecodeError:
            continue
    return last_status, state_map


def _recalculate_for_student(
    c,
    tenant_id: int,
    student_id: int,
    actor_id: int,
    trigger_event: str,
    trigger_ref_id: int | None = None,
    skill_filter: str | None = None,
    job_id_filter: int | None = None,
    record_unchanged: bool = False,
) -> list[dict]:
    if job_id_filter is not None:
        raw_jobs = c.execute(
            "SELECT * FROM jobs WHERE id=? AND tenant_id=? ORDER BY date_text",
            (job_id_filter, tenant_id),
        ).fetchall()
    else:
        raw_jobs = c.execute(
            "SELECT * FROM jobs WHERE tenant_id=? ORDER BY date_text",
            (tenant_id,),
        ).fetchall()

    now = utc_now()
    sf = skill_filter.strip().casefold() if skill_filter else None
    skills_prof, evidences_prof = get_profile(c, student_id, tenant_id)
    verified_ev_by_skill: dict[str, list[dict]] = {}
    for ev in evidences_prof:
        if ev["status"] == "verified" and ev["expires_at"] and ev["expires_at"] > now:
            verified_ev_by_skill.setdefault(ev["skill"].strip().casefold(), []).append({
                "evidence_id": ev["id"],
                "skill": ev["skill"],
                "rubric_code": ev.get("rubric_code") or "practical_competency_v1",
                "expires_at": ev["expires_at"],
            })

    app_rows = c.execute(
        "SELECT id, job_id, status FROM applications WHERE tenant_id=? AND user_id=?",
        (tenant_id, student_id),
    ).fetchall()
    app_by_job = {r["job_id"]: as_dict(r) for r in app_rows}

    recorded: list[dict] = []
    for raw in raw_jobs:
        job = as_dict(raw)
        job["required_skills"] = _parse_json_safe(job.get("required_skills"), [])
        job["allowed_branches"] = _parse_json_safe(job.get("allowed_branches"), [])
        job["allowed_graduation_years"] = _parse_json_safe(job.get("allowed_graduation_years"), [])
        job["required_skill_levels"] = _parse_json_safe(job.get("required_skill_levels"), {})
        if sf and not any(s.strip().casefold() == sf for s in job["required_skills"]):
            continue

        prev_status, prev_crit_map = _prior_criteria_map(c, tenant_id, student_id, job["id"])
        e = eligibility(c, {"tenant_id": tenant_id}, student_id, job)

        changed_criteria: list[dict] = []
        for crit in e["criteria"]:
            cname = crit["criterion"]
            new_st = crit["status"]
            old_st = prev_crit_map.get(cname)
            if prev_status is None or old_st != new_st:
                changed_criteria.append({
                    "criterion": cname,
                    "from_status": old_st,
                    "to_status": new_st,
                    "explanation": crit["explanation"],
                })

        if not record_unchanged and prev_status is not None and prev_status == e["status"] and not changed_criteria:
            continue

        evidence_refs: list[dict] = []
        for req_sk in job["required_skills"]:
            evidence_refs.extend(verified_ev_by_skill.get(req_sk.strip().casefold(), []))

        app_obj = app_by_job.get(job["id"])
        if app_obj:
            if app_obj["status"] == "pending_officer_review":
                app_note = "Existing application remains pending_officer_review; competency updates never auto-approve applications (officer review required)."
            elif app_obj["status"] in ("approved", "rejected"):
                app_note = f"Existing application remains '{app_obj['status']}'; officer decision is unchanged by subsequent competency updates."
            elif app_obj["status"] == "withdrawn":
                app_note = "Prior application was withdrawn; student may re-apply if eligible (subject to officer review)."
            else:
                app_note = f"Existing application status is '{app_obj['status']}'."
        elif e["eligible"]:
            app_note = "No active application; student now satisfies deterministic rules and may submit an application for officer review."
        else:
            app_note = "No active application; remaining eligibility gaps must be resolved before applying (or submit an appeal)."

        cur = c.execute(
            """
            INSERT INTO eligibility_decisions(
                tenant_id, user_id, job_id, trigger_event, trigger_ref_id, actor_id,
                rule_version, previous_status, new_status, eligible,
                changed_criteria_json, evidence_refs_json, application_status_note,
                explanation, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                tenant_id,
                student_id,
                job["id"],
                trigger_event,
                trigger_ref_id,
                actor_id,
                job["rule_version"],
                prev_status,
                e["status"],
                bool(e["eligible"]),
                json.dumps(changed_criteria),
                json.dumps(evidence_refs),
                app_note,
                e["explanation"],
                now,
            ),
        )
        log_event(
            c,
            tenant_id,
            actor_id,
            "eligibility.recalculated",
            {
                "decision_id": cur.lastrowid,
                "student_id": student_id,
                "job_id": job["id"],
                "trigger_event": trigger_event,
                "previous_status": prev_status,
                "new_status": e["status"],
                "eligible": e["eligible"],
                "changed_criteria_count": len(changed_criteria),
            },
        )
        recorded.append({
            "decision_id": cur.lastrowid,
            "job_id": job["id"],
            "company": job["company"],
            "job_title": job["title"],
            "rule_version": job["rule_version"],
            "trigger_event": trigger_event,
            "previous_status": prev_status,
            "new_status": e["status"],
            "eligible": e["eligible"],
            "changed_criteria": changed_criteria,
            "evidence_refs": evidence_refs,
            "application_status_note": app_note,
            "created_at": now,
        })
    return recorded


def _decode_decision_row(row) -> dict:
    d = as_dict(row)
    d["eligible"] = bool(d["eligible"])
    try:
        d["changed_criteria"] = json.loads(d.pop("changed_criteria_json") or "[]")
    except json.JSONDecodeError:
        d["changed_criteria"] = []
    try:
        d["evidence_refs"] = json.loads(d.pop("evidence_refs_json") or "[]")
    except json.JSONDecodeError:
        d["evidence_refs"] = []
    return d


@app.post("/api/evidence")
def add_evidence(
    body: EvidenceInput,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    u=Depends(principal),
):
    role_check(u, "student")
    if body.kind == "github" and not u["github_consent"]:
        raise HTTPException(400, "Enable GitHub consent first")
    try:
        clean_url = validate_https_url(body.source_url)
    except ValueError as exc:
        log_security_failure(
            tenant_id=u["tenant_id"],
            actor_id=u["id"],
            operation="POST:/api/evidence",
            failure_code="INVALID_OR_SSRF_URL",
            http_status=400,
            detail=str(exc),
        )
        raise HTTPException(400, str(exc))
    skill_name = _normalize_skill(body.skill)
    title = body.title.strip()
    if len(skill_name) < 2 or len(title) < 4:
        raise HTTPException(422, "Skill and title must meet minimum lengths")
    with connection() as c:
        idem_clean, idem_hash, cached = _check_idempotency(
            c, u["tenant_id"], u["id"], "POST:/api/evidence", idempotency_key,
            {"skill": skill_name, "kind": body.kind, "title": title, "source_url": clean_url, "details": body.details.strip(), "supersedes_evidence_id": body.supersedes_evidence_id},
        )
        if cached is not None:
            return cached
        _validate_supersedes_evidence(c, u["tenant_id"], u["id"], skill_name, body.supersedes_evidence_id)
        canonical = _upsert_claim(c, u["tenant_id"], u["id"], skill_name)
        cur = c.execute(
            "INSERT INTO evidence(tenant_id, user_id, skill, kind, title, source_url, details, status, supersedes_evidence_id, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, 'submitted', ?, ?)",
            (u["tenant_id"], u["id"], canonical, body.kind, title, clean_url, body.details.strip(), body.supersedes_evidence_id, utc_now()),
        )
        log_event(
            c,
            u["tenant_id"],
            u["id"],
            "evidence.submitted",
            {"evidence_id": cur.lastrowid, "kind": body.kind, "supersedes_evidence_id": body.supersedes_evidence_id},
        )
        resp_body = {
            "id": cur.lastrowid,
            "status": "submitted",
            "supersedes_evidence_id": body.supersedes_evidence_id,
            "message": "Evidence recorded for independent review, not verified",
        }
        _save_idempotency(c, u["tenant_id"], u["id"], "POST:/api/evidence", idem_clean, idem_hash, 200, resp_body)
        return resp_body


@app.delete("/api/evidence/{evidence_id}")
def withdraw_evidence(evidence_id: int, u=Depends(principal)):
    role_check(u, "student")
    storage = get_storage_backend()
    keys_to_remove: list[str] = []
    with connection() as c:
        ev = c.execute(
            "SELECT id, user_id, status FROM evidence WHERE id=? AND tenant_id=?",
            (evidence_id, u["tenant_id"]),
        ).fetchone()
        if not ev or ev["user_id"] != u["id"]:
            raise HTTPException(404, "Evidence not found")
        if ev["status"] != "submitted":
            raise HTTPException(409, "Only unreviewed submitted evidence can be withdrawn")
        att_rows = c.execute(
            "SELECT storage_relpath FROM evidence_attachments WHERE evidence_id=? AND tenant_id=?",
            (evidence_id, u["tenant_id"]),
        ).fetchall()
        for att in att_rows:
            keys_to_remove.append(assert_tenant_key_ownership(att["storage_relpath"], u["tenant_id"]))
        linked_actions = [
            r["action_id"]
            for r in c.execute(
                "SELECT action_id FROM learning_action_evidence WHERE evidence_id=? AND tenant_id=?",
                (evidence_id, u["tenant_id"]),
            ).fetchall()
        ]
        c.execute("DELETE FROM learning_action_evidence WHERE evidence_id=? AND tenant_id=?", (evidence_id, u["tenant_id"]))
        for aid in linked_actions:
            rem = c.execute(
                "SELECT COUNT(*) AS n FROM learning_action_evidence WHERE action_id=? AND tenant_id=?",
                (aid, u["tenant_id"]),
            ).fetchone()["n"]
            if rem == 0:
                c.execute(
                    "UPDATE learning_actions SET status='in_progress', updated_at=? "
                    "WHERE id=? AND tenant_id=? AND user_id=? AND status='evidence_submitted'",
                    (utc_now(), aid, u["tenant_id"], u["id"]),
                )
        c.execute("DELETE FROM evidence_attachments WHERE evidence_id=? AND tenant_id=?", (evidence_id, u["tenant_id"]))
        c.execute("UPDATE learning_progress SET evidence_id=NULL WHERE evidence_id=? AND tenant_id=?", (evidence_id, u["tenant_id"]))
        c.execute("UPDATE evidence SET supersedes_evidence_id=NULL WHERE supersedes_evidence_id=? AND tenant_id=?", (evidence_id, u["tenant_id"]))
        c.execute("DELETE FROM evidence WHERE id=? AND tenant_id=? AND user_id=?", (evidence_id, u["tenant_id"], u["id"]))
        log_event(
            c,
            u["tenant_id"],
            u["id"],
            "evidence.withdrawn",
            {"evidence_id": evidence_id, "attachments_removed": len(keys_to_remove), "unlinked_actions": len(linked_actions)},
        )
        try:
            for key in keys_to_remove:
                storage.delete_object(key, tenant_id=u["tenant_id"])
        except StorageBackendError:
            raise HTTPException(503, "Storage backend unavailable during evidence withdrawal reconciliation")
    return {"deleted": True, "id": evidence_id, "attachments_removed": len(keys_to_remove)}


@app.get("/api/reviews/rubrics")
def list_review_rubrics(u=Depends(principal)):
    role_check(u, "student", "reviewer", "officer", "college_admin")
    return {"rubrics": list(RUBRIC_CATALOG.values())}


@app.get("/api/reviews/evidence")
def evidence_review_queue(
    status: Literal["submitted", "verified", "rejected", "all"] = "submitted",
    skill: str = "",
    kind: str = "",
    assigned_to_me: bool = False,
    limit: int = 50,
    u=Depends(principal),
):
    role_check(u, "reviewer", "officer", "college_admin")
    clamped_limit = max(1, min(limit, 200))
    where = ["e.tenant_id=?", "st.is_active=TRUE", "st.erased_at IS NULL"]
    params: list = [u["tenant_id"]]
    if status != "all":
        where.append("e.status=?")
        params.append(status)
    if skill.strip():
        where.append("LOWER(e.skill) LIKE ?")
        params.append(f"%{skill.strip().lower()}%")
    if kind.strip():
        where.append("e.kind=?")
        params.append(kind.strip().lower())
    if assigned_to_me:
        where.append("e.assigned_reviewer_id=?")
        params.append(u["id"])
    params.append(clamped_limit)

    with connection() as c:
        rows = [
            as_dict(r)
            for r in c.execute(
                f"""
                SELECT e.*, st.id AS student_id, st.name AS student_name, st.branch AS student_branch,
                       rev.name AS verifier_name, asg.name AS assigned_reviewer_name,
                       (SELECT COUNT(*) FROM learning_action_evidence lae WHERE lae.evidence_id = e.id AND lae.tenant_id = e.tenant_id) AS linked_action_count
                FROM evidence e
                JOIN users st ON st.id = e.user_id AND st.tenant_id = e.tenant_id
                LEFT JOIN users rev ON rev.id = e.verified_by AND rev.tenant_id = e.tenant_id
                LEFT JOIN users asg ON asg.id = e.assigned_reviewer_id AND asg.tenant_id = e.tenant_id
                WHERE {' AND '.join(where)}
                ORDER BY e.id DESC
                LIMIT ?
                """,
                params,
            )
        ]
        ev_ids = [r["id"] for r in rows]
        att_by_ev: dict[int, list[dict]] = {}
        if ev_ids:
            placeholders = ",".join("?" for _ in ev_ids)
            for att in c.execute(
                f"SELECT id, evidence_id, original_filename, mime_type, size_bytes, sha256, created_at "
                f"FROM evidence_attachments WHERE tenant_id=? AND evidence_id IN ({placeholders}) ORDER BY id ASC",
                [u["tenant_id"], *ev_ids],
            ):
                ad = as_dict(att)
                att_by_ev.setdefault(ad["evidence_id"], []).append(ad)
            coi_by_ev: dict[int, list[dict]] = {}
            for cr in c.execute(
                f"SELECT d.id, d.target_id, d.reviewer_id, d.declaration_status, d.conflict_reason_code, "
                f"d.reassigned_to_reviewer_id, d.row_version, r2.name AS reassigned_to_name "
                f"FROM reviewer_coi_declarations d "
                f"LEFT JOIN users r2 ON r2.id = d.reassigned_to_reviewer_id AND r2.tenant_id = d.tenant_id "
                f"WHERE d.tenant_id=? AND d.target_type='evidence' AND d.target_id IN ({placeholders}) "
                f"ORDER BY d.id ASC",
                [u["tenant_id"], *ev_ids],
            ):
                coi_by_ev.setdefault(cr["target_id"], []).append(as_dict(cr))
        else:
            coi_by_ev = {}
        for r in rows:
            r["attachments"] = att_by_ev.get(r["id"], [])
            decls = coi_by_ev.get(r["id"], [])
            mine = next((d for d in decls if int(d["reviewer_id"]) == u["id"]), None)
            reassigned = next((d for d in reversed(decls) if d["declaration_status"] == "reassigned"), None)
            pending_re = next((d for d in decls if d["declaration_status"] in ("conflict_declared", "review_declined", "reassigned_pending")), None)
            r["my_coi_status"] = mine["declaration_status"] if mine else None
            # Prioritize any unresolved conflict/recusal over older reassigned rows
            r["coi_reassignment_status"] = (
                "reassigned_pending" if pending_re
                else "reassigned" if reassigned
                else (mine["declaration_status"] if mine else "unattested")
            )
            r["reassigned_to_reviewer_id"] = reassigned["reassigned_to_reviewer_id"] if (reassigned and not pending_re) else None
            r["reassigned_to_name"] = reassigned["reassigned_to_name"] if (reassigned and not pending_re) else None

        # Batch deterministic review context (zero N+1 queries)
        now_ctx = utc_now()
        stu_ids = sorted({int(r["user_id"]) for r in rows})
        if stu_ids:
            ph = ",".join("?" for _ in stu_ids)
            hist_rows = c.execute(
                f"SELECT user_id, skill, status, expires_at FROM evidence WHERE tenant_id=? AND user_id IN ({ph})",
                [u["tenant_id"], *stu_ids],
            ).fetchall()
            hist_map: dict[tuple[int, str], list[dict]] = {}
            for hr in hist_rows:
                hist_map.setdefault((int(hr["user_id"]), hr["skill"].strip().casefold()), []).append(as_dict(hr))
            for r in rows:
                sk_k = r["skill"].strip().casefold()
                related = hist_map.get((int(r["user_id"]), sk_k), [])
                ver_active = sum(
                    1 for e in related
                    if e["status"] == "verified" and e.get("expires_at") and str(e["expires_at"]) > now_ctx
                )
                exp_cnt = sum(
                    1 for e in related
                    if e["status"] == "verified" and e.get("expires_at") and str(e["expires_at"]) <= now_ctx
                )
                rej_cnt = sum(1 for e in related if e["status"] == "rejected")
                sub_cnt = sum(1 for e in related if e["status"] == "submitted")
                st_state = (
                    "verified" if ver_active
                    else "expired" if exp_cnt
                    else "evidence-linked" if sub_cnt
                    else "claimed"
                )
                if r["status"] == "submitted":
                    att_n = len(r.get("attachments") or [])
                    has_src = bool((r.get("source_url") or "").strip())
                    hint = (
                        "Has supporting attachment/link; verify hands-on rubric dimensions (all >= 3/4)."
                        if (att_n > 0 or has_src)
                        else "No attachment or HTTPS link provided; assess carefully via live task/lab check."
                    )
                else:
                    hint = f"Completed review ({r['status']}); immutable historical decision."
                r["review_context"] = {
                    "skill_domain": _skill_domain(r["skill"]),
                    "student_current_skill_state": st_state,
                    "prior_verified_count": ver_active,
                    "prior_expired_count": exp_cnt,
                    "prior_rejected_count": rej_cnt,
                    "sufficiency_hint": hint,
                }
    return rows


def _store_attachment_bytes(evidence_id: int, filename: str, content_type: str, data: bytes, u: dict) -> dict:
    cfg = load_settings()
    try:
        meta = validate_upload(filename, content_type, data, cfg.max_upload_bytes)
    except OverflowError as exc:
        log_security_failure(
            tenant_id=u["tenant_id"],
            actor_id=u["id"],
            operation="POST:/api/evidence/attachments",
            failure_code="UPLOAD_SIZE_EXCEEDED",
            http_status=413,
            detail=str(exc),
        )
        raise HTTPException(413, str(exc))
    except ValueError as exc:
        log_security_failure(
            tenant_id=u["tenant_id"],
            actor_id=u["id"],
            operation="POST:/api/evidence/attachments",
            failure_code="UPLOAD_VALIDATION_REJECTED",
            http_status=400,
            detail=str(exc),
        )
        raise HTTPException(400, str(exc))

    with connection() as c:
        ev = c.execute(
            "SELECT id, user_id, status FROM evidence WHERE id=? AND tenant_id=?",
            (evidence_id, u["tenant_id"]),
        ).fetchone()
        if not ev or ev["user_id"] != u["id"]:
            raise HTTPException(404, "Evidence not found")
        if ev["status"] != "submitted":
            raise HTTPException(409, "Cannot attach files after evidence review has completed")

        ev_att_count = c.execute(
            "SELECT COUNT(*) AS n FROM evidence_attachments WHERE tenant_id=? AND evidence_id=?",
            (u["tenant_id"], evidence_id),
        ).fetchone()["n"]
        if ev_att_count >= MAX_ATTACHMENTS_PER_EVIDENCE:
            raise HTTPException(409, f"Maximum {MAX_ATTACHMENTS_PER_EVIDENCE} attachments allowed per evidence item")

        total_bytes = c.execute(
            "SELECT COALESCE(SUM(size_bytes), 0) AS total FROM evidence_attachments "
            "WHERE tenant_id=? AND uploaded_by=?",
            (u["tenant_id"], u["id"]),
        ).fetchone()["total"]
        if int(total_bytes) + int(meta["size_bytes"]) > MAX_TOTAL_ATTACHMENT_BYTES_PER_STUDENT:
            raise HTTPException(413, "Student total attachment storage quota (25 MB) exceeded")

        stored_name = f"{uuid.uuid4().hex}{meta['safe_ext']}"
        rel_path = f"{u['tenant_id']}/{stored_name}"
        storage = get_storage_backend()
        try:
            storage.put_object(
                rel_path,
                data,
                content_type=meta["mime_type"],
                tenant_id=u["tenant_id"],
                metadata={"evidence_id": str(evidence_id), "sha256": meta["sha256"]},
            )
        except StorageBackendError as exc:
            log_security_failure(
                tenant_id=u["tenant_id"],
                actor_id=u["id"],
                operation="POST:/api/evidence/attachments",
                failure_code="STORAGE_BACKEND_UNAVAILABLE",
                http_status=503,
                detail=f"Attachment storage write error: {type(exc).__name__}",
            )
            raise HTTPException(503, "Private attachment storage is temporarily unavailable")

        try:
            cur = c.execute(
                """
                INSERT INTO evidence_attachments(
                    tenant_id, evidence_id, uploaded_by, original_filename, storage_relpath,
                    mime_type, size_bytes, sha256, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    u["tenant_id"],
                    evidence_id,
                    u["id"],
                    meta["display_name"],
                    rel_path,
                    meta["mime_type"],
                    meta["size_bytes"],
                    meta["sha256"],
                    utc_now(),
                ),
            )
            log_event(
                c,
                u["tenant_id"],
                u["id"],
                "evidence.attachment_uploaded",
                {"evidence_id": evidence_id, "attachment_id": cur.lastrowid, "sha256": meta["sha256"], "size_bytes": meta["size_bytes"]},
            )
        except Exception:
            try:
                storage.delete_object(rel_path, tenant_id=u["tenant_id"])
            except Exception:
                pass
            raise

    return {
        "id": cur.lastrowid,
        "evidence_id": evidence_id,
        "original_filename": meta["display_name"],
        "mime_type": meta["mime_type"],
        "size_bytes": meta["size_bytes"],
        "sha256": meta["sha256"],
    }


@app.post("/api/evidence/{evidence_id}/attachments", status_code=201)
async def upload_attachment(
    evidence_id: int,
    request: Request,
    u=Depends(principal),
):
    role_check(u, "student")
    cfg = load_settings()
    ctype = (request.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
    if ctype == "application/json":
        max_json_bytes = ((cfg.max_upload_bytes * 4) // 3) + 4096
        raw_bytes = await _read_bounded_body(request, max_json_bytes)
        try:
            raw_json = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise HTTPException(400, "Malformed JSON attachment payload")
        body = AttachmentJsonInput.model_validate(raw_json)
        try:
            data = base64.b64decode(body.content_base64, validate=True)
        except Exception:
            raise HTTPException(400, "Invalid base64 attachment payload")
        return await run_in_threadpool(_store_attachment_bytes, evidence_id, body.filename, body.content_type, data, u)
    # Raw binary upload fallback (no multipart parser dependency required)
    filename = request.headers.get("X-Filename") or ""
    if not filename:
        raise HTTPException(400, "Missing X-Filename header")
    data = await _read_bounded_body(request, cfg.max_upload_bytes)
    return await run_in_threadpool(_store_attachment_bytes, evidence_id, filename, ctype, data, u)


@app.get("/api/evidence/{evidence_id}/attachments")
def list_attachments(evidence_id: int, u=Depends(principal)):
    role_check(u, "student", "reviewer", "officer", "college_admin")
    with connection() as c:
        ev = c.execute(
            "SELECT id, user_id FROM evidence WHERE id=? AND tenant_id=?",
            (evidence_id, u["tenant_id"]),
        ).fetchone()
        if not ev or (u["role"] == "student" and ev["user_id"] != u["id"]):
            raise HTTPException(404, "Evidence not found")
        rows = c.execute(
            "SELECT id, evidence_id, original_filename, mime_type, size_bytes, sha256, created_at "
            "FROM evidence_attachments WHERE evidence_id=? AND tenant_id=? ORDER BY id ASC",
            (evidence_id, u["tenant_id"]),
        ).fetchall()
    return [as_dict(r) for r in rows]


@app.get("/api/evidence/{evidence_id}/attachments/{att_id}")
def download_attachment(evidence_id: int, att_id: int, u=Depends(principal)):
    role_check(u, "student", "reviewer", "officer", "college_admin")
    with connection() as c:
        ev = c.execute(
            "SELECT id, user_id FROM evidence WHERE id=? AND tenant_id=?",
            (evidence_id, u["tenant_id"]),
        ).fetchone()
        if not ev or (u["role"] == "student" and ev["user_id"] != u["id"]):
            raise HTTPException(404, "Attachment not found")
        att = c.execute(
            "SELECT * FROM evidence_attachments WHERE id=? AND evidence_id=? AND tenant_id=?",
            (att_id, evidence_id, u["tenant_id"]),
        ).fetchone()
    if not att:
        raise HTTPException(404, "Attachment not found")
    storage = get_storage_backend()
    try:
        obj_key = assert_tenant_key_ownership(att["storage_relpath"], u["tenant_id"])
        blob = storage.get_object(obj_key, tenant_id=u["tenant_id"])
    except StorageKeyError:
        raise HTTPException(403, "Attachment tenant boundary violation")
    except StorageNotFoundError:
        raise HTTPException(404, "Attachment file unavailable")
    except StorageBackendError:
        raise HTTPException(503, "Private attachment storage is temporarily unavailable")
    blob_sha = hashlib.sha256(blob).hexdigest()
    if blob_sha != att["sha256"] or len(blob) != int(att["size_bytes"]):
        log_security_failure(
            tenant_id=u["tenant_id"],
            actor_id=u["id"],
            operation=f"GET:/api/evidence/{evidence_id}/attachments/{att_id}",
            failure_code="STORAGE_INTEGRITY_MISMATCH",
            http_status=500,
            detail="Stored object checksum or size diverged from evidence_attachments record",
        )
        raise HTTPException(500, "Private attachment integrity check failed")
    safe_name = att["original_filename"].replace('"', "").replace("\r", "").replace("\n", "")
    return Response(
        content=blob,
        media_type=att["mime_type"],
        headers={
            "Content-Disposition": f'attachment; filename="{safe_name}"',
            "Content-Security-Policy": "sandbox",
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )


@app.post("/api/evidence/{evidence_id}/review")
def review_evidence(
    evidence_id: int,
    body: VerifyInput,
    response: Response,
    if_match: str | None = Header(default=None, alias="If-Match"),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    u=Depends(principal),
):
    role_check(u, "reviewer", "officer", "college_admin")
    op = f"POST:/api/evidence/{evidence_id}/review"
    expected_ver = _resolve_expected_version(if_match, body.expected_version, operation=op, u=u)
    try:
        with connection(immediate=True) as c:
            idem_clean, idem_hash, cached = _check_idempotency(
                c, u["tenant_id"], u["id"], op, idempotency_key,
                body.model_dump(),
            )
            if cached is not None:
                return cached
            r = c.execute(
                "SELECT * FROM evidence WHERE id=? AND tenant_id=?",
                (evidence_id, u["tenant_id"]),
            ).fetchone()
            if not r:
                raise HTTPException(404, "Evidence not found")
            current_ver = int(r["row_version"] or 1)
            _enforce_version_match(
                expected_ver=expected_ver,
                current_ver=current_ver,
                resource_type="evidence",
                resource_id=evidence_id,
                operation=op,
                u=u,
            )
            coi_meta = _enforce_and_record_reviewer_coi(
                c,
                target_type="evidence",
                target_id=evidence_id,
                student_id=int(r["user_id"]),
                reviewer_user=u,
                coi_attestation=body.coi_attestation,
                operation=op,
            )
            if r["status"] != "submitted":
                raise HTTPException(409, "Evidence has already been reviewed")
            if r["assigned_reviewer_id"] is not None and int(r["assigned_reviewer_id"]) != int(u["id"]):
                log_security_failure(
                    tenant_id=u["tenant_id"],
                    actor_id=u["id"],
                    operation=op,
                    failure_code="REVIEW_ASSIGNED_TO_OTHER_REVIEWER",
                    http_status=403,
                    detail=f"evidence#{evidence_id} assigned to reviewer#{r['assigned_reviewer_id']}",
                )
                raise HTTPException(
                    403,
                    "Evidence is assigned to a different reviewer; officer reassignment is required",
                )
            if body.decision == "verified" and min(
                body.technical_understanding, body.independent_execution, body.validation
            ) < 3:
                raise HTTPException(
                    422,
                    "Each practical assessment rubric dimension must score at least 3/4 to verify competence",
                )
            rubric = {
                "technical_understanding": body.technical_understanding,
                "independent_execution": body.independent_execution,
                "validation": body.validation,
            }
            now_dt = datetime.now(timezone.utc)
            now = now_dt.isoformat(timespec="seconds")
            note_clean = body.note.strip()
            note_sha256 = hashlib.sha256(note_clean.encode("utf-8")).hexdigest()
            reverify_note = body.reverification_note.strip()
            validity_days = body.validity_days if body.decision == "verified" else None
            expires = (
                (now_dt + timedelta(days=body.validity_days)).isoformat(timespec="seconds")
                if body.decision == "verified"
                else None
            )
            upd = c.execute(
                "UPDATE evidence SET status=?, verified_by=?, verified_at=?, expires_at=?, review_note=?, "
                "verification_method=?, rubric_json=?, rubric_code=?, validity_days=?, reverification_note=?, "
                "row_version=row_version+1 "
                "WHERE id=? AND tenant_id=? AND status='submitted' AND row_version=?",
                (
                    body.decision,
                    u["id"],
                    now,
                    expires,
                    note_clean,
                    body.method,
                    json.dumps(rubric),
                    body.rubric_code,
                    validity_days,
                    reverify_note,
                    evidence_id,
                    u["tenant_id"],
                    current_ver,
                ),
            )
            _assert_atomic_update(
                upd,
                precondition_supplied=expected_ver is not None,
                resource_type="evidence",
                resource_id=evidence_id,
            )
            new_ver = current_ver + 1
            log_event(
                c,
                u["tenant_id"],
                u["id"],
                "evidence.review",
                {
                    "evidence_id": evidence_id,
                    "decision": body.decision,
                    "method": body.method,
                    "rubric_code": body.rubric_code,
                    "rubric": rubric,
                    "validity_days": validity_days,
                    "coi_status": coi_meta["coi_status"],
                    "coi_policy_version": coi_meta["policy_version"],
                    "row_version": new_ver,
                    "note_sha256": note_sha256,
                    "note_len": len(note_clean),
                },
            )
            eligibility_updates = _recalculate_for_student(
                c,
                u["tenant_id"],
                r["user_id"],
                u["id"],
                trigger_event="evidence_verified" if body.decision == "verified" else "evidence_rejected",
                trigger_ref_id=evidence_id,
                skill_filter=r["skill"],
                record_unchanged=True,
            )
            resp_body = {
                "id": evidence_id,
                "status": body.decision,
                "rubric_code": body.rubric_code,
                "validity_days": validity_days,
                "expires_at": expires,
                "row_version": new_ver,
                "coi_status": coi_meta["coi_status"],
                "eligibility_updates": eligibility_updates,
                "note": "Reviewer-attested competency outcome; original authorship not automatically established",
            }
            _save_idempotency(
                c, u["tenant_id"], u["id"], op,
                idem_clean, idem_hash, 200, resp_body,
            )
    except _ConcurrencyConflict as exc:
        _record_concurrency_conflict(
            u=u,
            operation=op,
            status_code=exc.status_code,
            failure_code=exc.failure_code,
            detail=exc.detail,
            resource_type=exc.resource_type,
            resource_id=exc.resource_id,
            expected_version=expected_ver,
            current_version=exc.current_version,
        )
        raise HTTPException(exc.status_code, exc.detail)
    except _CoiViolation as exc:
        log_security_failure(
            tenant_id=u["tenant_id"],
            actor_id=u["id"],
            operation=op,
            failure_code=exc.failure_code,
            http_status=exc.status_code,
            detail=f"{exc.target_type}#{exc.target_id} blocked ({exc.reason_code})",
        )
        with connection() as ac:
            log_event(
                ac,
                u["tenant_id"],
                u["id"],
                "coi.review_blocked",
                {"target_type": exc.target_type, "target_id": exc.target_id, "reason_code": exc.reason_code},
            )
        raise HTTPException(exc.status_code, exc.detail)
    _set_etag(response, new_ver)
    return resp_body


# ---------- Consent, Data Export & Account Erasure ----------

@app.post("/api/consent")
def consent(body: ConsentInput, u=Depends(principal)):
    role_check(u, "student")
    now = utc_now()
    with connection() as c:
        if body.github_consent is not None:
            c.execute(
                "UPDATE users SET github_consent=?, updated_at=? WHERE id=? AND tenant_id=?",
                (bool(body.github_consent), now, u["id"], u["tenant_id"]),
            )
            c.execute(
                "INSERT INTO consent_history(tenant_id, user_id, consent_type, granted, recorded_at) VALUES (?, ?, 'github_import', ?, ?)",
                (u["tenant_id"], u["id"], bool(body.github_consent), now),
            )
            if not body.github_consent:
                c.execute(
                    "DELETE FROM evidence WHERE user_id=? AND tenant_id=? AND kind='github'",
                    (u["id"], u["tenant_id"]),
                )
        if body.share_with_recruiters is not None:
            c.execute(
                "UPDATE users SET share_with_recruiters=?, updated_at=? WHERE id=? AND tenant_id=?",
                (bool(body.share_with_recruiters), now, u["id"], u["tenant_id"]),
            )
            c.execute(
                "INSERT INTO consent_history(tenant_id, user_id, consent_type, granted, recorded_at) VALUES (?, ?, 'recruiter_share', ?, ?)",
                (u["tenant_id"], u["id"], bool(body.share_with_recruiters), now),
            )
        log_event(
            c,
            u["tenant_id"],
            u["id"],
            "consent.changed",
            {"github": body.github_consent, "recruiter_share": body.share_with_recruiters},
        )
    return {
        "success": True,
        "github_consent": body.github_consent,
        "share_with_recruiters": body.share_with_recruiters,
    }


@app.get("/api/me/consent-history")
def my_consent_history(u=Depends(principal)):
    role_check(u, "student")
    with connection() as c:
        rows = c.execute(
            "SELECT id, consent_type, granted, recorded_at FROM consent_history "
            "WHERE tenant_id=? AND user_id=? ORDER BY id DESC LIMIT 100",
            (u["tenant_id"], u["id"]),
        ).fetchall()
    return {
        "github_consent": bool(u["github_consent"]),
        "share_with_recruiters": bool(u["share_with_recruiters"]),
        "notice_version": PRIVACY_NOTICE_VERSION,
        "history": [as_dict(r) for r in rows],
    }


@app.get("/api/me/data-export")
def data_export(u=Depends(principal)):
    role_check(u, "student")
    with connection() as c:
        skills, evidences = get_profile(c, u["id"], u["tenant_id"])
        apps = [
            {**as_dict(r), "rule_snapshot": json.loads(r["rule_snapshot"])}
            for r in c.execute(
                "SELECT id, job_id, status, reason, rule_snapshot, applied_at FROM applications WHERE user_id=? AND tenant_id=?",
                (u["id"], u["tenant_id"]),
            )
        ]
        appeals_rows = [
            as_dict(r)
            for r in c.execute(
                "SELECT id, job_id, reason, state, created_at, review_note FROM appeals WHERE user_id=? AND tenant_id=?",
                (u["id"], u["tenant_id"]),
            )
        ]
        progress_rows = [
            as_dict(r)
            for r in c.execute(
                "SELECT skill, task_title, status, evidence_id, notes, updated_at FROM learning_progress WHERE user_id=? AND tenant_id=?",
                (u["id"], u["tenant_id"]),
            )
        ]
        action_rows = [
            {**as_dict(r), "reference_resources": json.loads(r["reference_resources"] or "[]")}
            for r in c.execute(
                "SELECT id, job_id, skill, objective, description, suggested_activity, reference_resources, target_date, status, completion_notes, mentor_feedback, mentor_feedback_at, created_at, updated_at "
                "FROM learning_actions WHERE user_id=? AND tenant_id=? ORDER BY id ASC",
                (u["id"], u["tenant_id"]),
            )
        ]
        decision_rows = [
            _decode_decision_row(r)
            for r in c.execute(
                "SELECT id, job_id, trigger_event, trigger_ref_id, actor_id, rule_version, previous_status, new_status, eligible, "
                "changed_criteria_json, evidence_refs_json, application_status_note, explanation, created_at "
                "FROM eligibility_decisions WHERE user_id=? AND tenant_id=? ORDER BY id ASC",
                (u["id"], u["tenant_id"]),
            )
        ]
        stage_transition_rows = [
            as_dict(r)
            for r in c.execute(
                "SELECT t.id, t.application_id, t.from_stage, t.to_stage, t.actor_role, t.student_visible_note, t.created_at "
                "FROM application_stage_transitions t "
                "JOIN applications a ON a.id=t.application_id AND a.tenant_id=t.tenant_id "
                "WHERE t.tenant_id=? AND a.user_id=? ORDER BY t.id ASC",
                (u["tenant_id"], u["id"]),
            )
        ]
        schedule_rows = [
            as_dict(r)
            for r in c.execute(
                "SELECT id, application_id, job_id, stage_type, scheduled_at, location_or_link, notification_status, completion_status, interview_outcome, outcome_note, cancellation_reason, reschedule_count, notes, created_at, updated_at "
                "FROM placement_schedules WHERE tenant_id=? AND user_id=? ORDER BY scheduled_at ASC",
                (u["tenant_id"], u["id"]),
            )
        ]
        offer_rows = [
            as_dict(r)
            for r in c.execute(
                "SELECT id, application_id, job_id, opportunity_kind, offer_status, issue_date, response_deadline, compensation_summary, student_responded_at, student_response_note, officer_verified_at, outcome_status, correction_reason, created_at, updated_at "
                "FROM placement_offers WHERE tenant_id=? AND user_id=? ORDER BY id ASC",
                (u["tenant_id"], u["id"]),
            )
        ]
        mocks_rows = [
            {**as_dict(r), "weak_topics": json.loads(r["weak_topics"])}
            for r in c.execute(
                "SELECT id, role, aptitude_score, coding_score, interview_status, weak_topics, created_at FROM mocks WHERE user_id=? AND tenant_id=?",
                (u["id"], u["tenant_id"]),
            )
        ]
        consent_rows = [
            as_dict(r)
            for r in c.execute(
                "SELECT consent_type, granted, recorded_at FROM consent_history WHERE user_id=? AND tenant_id=? ORDER BY id ASC",
                (u["id"], u["tenant_id"]),
            )
        ]
        experience_rows = [
            _format_experience(r)
            for r in c.execute(
                "SELECT id, kind, title, organization, role_title, start_date, end_date, summary, skills_used_json, project_url, created_at, updated_at "
                "FROM student_experiences WHERE tenant_id=? AND user_id=? ORDER BY id ASC",
                (u["tenant_id"], u["id"]),
            )
        ]
        recommendation_decision_rows = [
            as_dict(r)
            for r in c.execute(
                "SELECT id, recommendation_key, skill, job_id, decision, learning_action_id, reason, engine_version, decided_at, updated_at "
                "FROM learning_recommendation_decisions WHERE tenant_id=? AND user_id=? ORDER BY id ASC",
                (u["tenant_id"], u["id"]),
            )
        ]
        details = _get_student_profile_details(c, u["id"], u["tenant_id"])
        log_event(c, u["tenant_id"], u["id"], "privacy.data_export", {})
    return {
        "exported_at": utc_now(),
        "account": _public_user(u),
        "profile_details": details,
        "skills": skills,
        "evidence": evidences,
        "experiences": experience_rows,
        "applications": apps,
        "stage_transitions": stage_transition_rows,
        "schedules": schedule_rows,
        "offers": offer_rows,
        "appeals": appeals_rows,
        "learning_progress": progress_rows,
        "learning_actions": action_rows,
        "recommendation_decisions": recommendation_decision_rows,
        "eligibility_decisions": decision_rows,
        "mocks": mocks_rows,
        "consent_history": consent_rows,
    }


@app.post("/api/me/erasure")
def erase_my_account(body: ErasureInput, response: Response, u=Depends(principal)):
    role_check(u, "student")
    now = utc_now()
    storage = get_storage_backend()
    keys_to_remove: list[str] = []
    with connection() as c:
        row = c.execute("SELECT password_hash FROM users WHERE id=?", (u["id"],)).fetchone()
        if not row or not pw_check(body.password, row["password_hash"]):
            raise HTTPException(401, "Password confirmation failed")

        att_rows = c.execute(
            "SELECT storage_relpath FROM evidence_attachments WHERE tenant_id=? AND evidence_id IN "
            "(SELECT id FROM evidence WHERE user_id=? AND tenant_id=?)",
            (u["tenant_id"], u["id"], u["tenant_id"]),
        ).fetchall()
        for att in att_rows:
            keys_to_remove.append(assert_tenant_key_ownership(att["storage_relpath"], u["tenant_id"]))

        c.execute(
            "DELETE FROM evidence_attachments WHERE tenant_id=? AND evidence_id IN "
            "(SELECT id FROM evidence WHERE user_id=? AND tenant_id=?)",
            (u["tenant_id"], u["id"], u["tenant_id"]),
        )
        c.execute(
            "DELETE FROM learning_action_evidence WHERE tenant_id=? AND action_id IN "
            "(SELECT id FROM learning_actions WHERE user_id=? AND tenant_id=?)",
            (u["tenant_id"], u["id"], u["tenant_id"]),
        )
        c.execute(
            "UPDATE learning_actions SET completion_notes='[erased]', mentor_feedback='', mentor_feedback_by=NULL, mentor_feedback_at=NULL WHERE user_id=? AND tenant_id=?",
            (u["id"], u["tenant_id"]),
        )
        c.execute("DELETE FROM learning_recommendation_decisions WHERE user_id=? AND tenant_id=?", (u["id"], u["tenant_id"]))
        c.execute("DELETE FROM learning_actions WHERE user_id=? AND tenant_id=?", (u["id"], u["tenant_id"]))
        c.execute("DELETE FROM learning_progress WHERE user_id=? AND tenant_id=?", (u["id"], u["tenant_id"]))
        c.execute("DELETE FROM student_experiences WHERE user_id=? AND tenant_id=?", (u["id"], u["tenant_id"]))
        c.execute(
            "UPDATE mentor_assignments SET status='ended', note='[erased]', updated_at=? WHERE student_id=? AND tenant_id=?",
            (now, u["id"], u["tenant_id"]),
        )
        c.execute("DELETE FROM student_profiles WHERE user_id=? AND tenant_id=?", (u["id"], u["tenant_id"]))
        c.execute("DELETE FROM claims WHERE user_id=? AND tenant_id=?", (u["id"], u["tenant_id"]))
        c.execute(
            "DELETE FROM evidence WHERE user_id=? AND tenant_id=? AND kind='github'",
            (u["id"], u["tenant_id"]),
        )
        c.execute(
            "UPDATE evidence SET source_url='', details='[erased per user request]', title='[erased]', "
            "review_note='[erased per user request]' WHERE user_id=? AND tenant_id=?",
            (u["id"], u["tenant_id"]),
        )
        c.execute(
            "UPDATE applications SET reason='[erased per user request]', internal_notes='[erased per user request]' WHERE user_id=? AND tenant_id=?",
            (u["id"], u["tenant_id"]),
        )
        # Scrub PII (branch, cgpa, backlogs, graduation_year, criteria actuals) inside stored application snapshots
        erased_apps = c.execute(
            "SELECT id, rule_snapshot FROM applications WHERE user_id=? AND tenant_id=?",
            (u["id"], u["tenant_id"]),
        ).fetchall()
        for ea in erased_apps:
            rs = _parse_json_safe(ea["rule_snapshot"], {})
            sanitized_rule = {
                "erased": True,
                "rule_version": rs.get("rule_version", 1),
                "cgpa_rule": rs.get("cgpa_rule"),
                "backlog_rule": rs.get("backlog_rule"),
                "required_skills": rs.get("required_skills", []),
            }
            c.execute(
                "UPDATE applications SET rule_snapshot=?, student_competency_snapshot=? WHERE id=? AND tenant_id=?",
                (
                    json.dumps(sanitized_rule, sort_keys=True),
                    json.dumps({"erased": True, "erased_at": now}, sort_keys=True),
                    ea["id"],
                    u["tenant_id"],
                ),
            )
        c.execute(
            "UPDATE mocks SET role='[erased]', weak_topics='[]' WHERE user_id=? AND tenant_id=?",
            (u["id"], u["tenant_id"]),
        )
        c.execute(
            "UPDATE placement_schedules SET notes='[erased per user request]', location_or_link='[erased]', outcome_note='[erased per user request]' WHERE user_id=? AND tenant_id=?",
            (u["id"], u["tenant_id"]),
        )
        c.execute(
            "UPDATE workflow_escalations SET summary='[erased per user request]', "
            "resolution_note=CASE WHEN resolution_note='' THEN '' ELSE '[erased per user request]' END, "
            "updated_at=? WHERE tenant_id=? AND target_type='student' AND target_id=?",
            (now, u["tenant_id"], u["id"]),
        )
        c.execute(
            "UPDATE placement_offers SET student_response_note='[erased per user request]', compensation_summary='[erased]' WHERE user_id=? AND tenant_id=?",
            (u["id"], u["tenant_id"]),
        )
        c.execute(
            "UPDATE appeals SET reason='[erased per user request]', review_note='[erased per user request]' "
            "WHERE user_id=? AND tenant_id=?",
            (u["id"], u["tenant_id"]),
        )
        c.execute(
            "UPDATE mock_reviews SET feedback='[erased per user request]' "
            "WHERE tenant_id=? AND mock_id IN (SELECT id FROM mocks WHERE user_id=? AND tenant_id=?)",
            (u["tenant_id"], u["id"], u["tenant_id"]),
        )
        erased_email = f"erased-{u['id']}-{secrets.token_hex(6)}@erased.invalid"
        c.execute(
            """
            UPDATE users
            SET name=?, email=?, password_hash=?, branch=NULL, cgpa=NULL, backlogs=NULL,
                academic_verified=FALSE, academic_verified_by=NULL, academic_verified_at=NULL,
                github_consent=FALSE, share_with_recruiters=FALSE, is_active=FALSE, erased_at=?, updated_at=?
            WHERE id=? AND tenant_id=?
            """,
            (f"Erased Student #{u['id']}", erased_email, pw_hash(secrets.token_urlsafe(32)), now, now, u["id"], u["tenant_id"]),
        )
        c.execute("UPDATE sessions SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL", (now, u["id"]))
        log_event(c, u["tenant_id"], u["id"], "privacy.account_erased", {"files_removed": len(keys_to_remove)})

    failed_object_deletes = 0
    for key in keys_to_remove:
        try:
            storage.delete_object(key, tenant_id=u["tenant_id"])
        except StorageBackendError as exc:
            failed_object_deletes += 1
            log_structured(
                "warning",
                "privacy.erasure_storage_cleanup_deferred",
                tenant_id=u["tenant_id"],
                user_id=u["id"],
                error_type=type(exc).__name__,
            )

    response.delete_cookie(SESSION_COOKIE, path="/")
    return {"erased": True, "files_removed": len(keys_to_remove), "erased_at": now}


@app.post("/api/github/public-repo")
def github_public_repo(body: GithubInput, u=Depends(principal)):
    role_check(u, "student")
    if not u["github_consent"]:
        raise HTTPException(403, "GitHub read-only consent required")
    match = re.fullmatch(
        r"https://github\.com/([A-Za-z0-9-]{1,39})/([A-Za-z0-9_.-]{1,100})(?:/)?",
        body.url.strip(),
    )
    if not match:
        raise HTTPException(400, "Only a public GitHub repository URL is accepted")
    owner, repo = match.groups()
    req = urllib.request.Request(
        f"https://api.github.com/repos/{owner}/{repo}",
        headers={"User-Agent": "SkillGraph/0.2", "Accept": "application/vnd.github+json"},
    )
    try:
        opener = urllib.request.build_opener(_NoRedirectHandler())
        with opener.open(req, timeout=5) as response:
            info = json.loads(response.read(180000))
    except (urllib.error.URLError, TimeoutError, ValueError) as e:
        raise HTTPException(
            502,
            "Could not verify repository metadata through GitHub. Retry later; no evidence was imported.",
        ) from e
    if info.get("private") or not info.get("html_url", "").startswith("https://github.com/"):
        raise HTTPException(400, "Only public repositories supported")
    language = info.get("language") or "Unclassified repository"
    item = EvidenceInput(
        skill=language,
        kind="github",
        title=info.get("full_name", f"{owner}/{repo}"),
        source_url=info["html_url"],
        details=(
            f"Public repository metadata only. Stars: {info.get('stargazers_count', 0)}. "
            "This is NOT proof of individual authorship or proficiency."
        ),
    )
    return add_evidence(item, idempotency_key=None, u=u)


# ---------- Jobs, Eligibility, Learning Progress & Placement ----------

@app.get("/api/jobs")
def jobs(
    opportunity_kind: str = "",
    state: str = "",
    skill: str = "",
    u=Depends(principal),
):
    role_check(u, "student", "reviewer", "officer", "college_admin", "recruiter")
    with connection() as c:
        out = [
            get_job(c, u, r["id"])
            for r in c.execute("SELECT id FROM jobs WHERE tenant_id=? ORDER BY date_text", (u["tenant_id"],))
        ]
    ok_f = opportunity_kind.strip().lower()
    st_f = state.strip().lower()
    sk_f = skill.strip().casefold()
    if ok_f:
        out = [j for j in out if (j.get("opportunity_kind") or "full_time").lower() == ok_f]
    if st_f:
        out = [j for j in out if (j.get("state") or "upcoming").lower() == st_f]
    if sk_f:
        out = [j for j in out if any(sk_f in s.casefold() for s in j["required_skills"])]
    return out


@app.get("/api/jobs/{job_id}")
def get_job_detail(job_id: int, response: Response, u=Depends(principal)):
    role_check(u, "student", "reviewer", "officer", "college_admin", "recruiter")
    with connection() as c:
        job = get_job(c, u, job_id)
    _set_etag(response, int(job.get("rule_version") or 1))
    return job


def _validate_drive_dates_and_restrictions(
    date_text: str,
    open_date: str | None,
    close_date: str | None,
    branches: list[str],
    grad_years: list[int],
    skills: list[str],
    skill_levels: dict[str, str],
) -> tuple[str, str | None, str | None, list[str], list[int], dict[str, str]]:
    try:
        drive_d = datetime.strptime(date_text, "%Y-%m-%d").date()
    except ValueError:
        raise HTTPException(422, "Invalid drive date")
    open_d = None
    close_d = None
    if open_date:
        try:
            open_d = datetime.strptime(open_date, "%Y-%m-%d").date()
        except ValueError:
            raise HTTPException(422, "Invalid application_open_date")
    if close_date:
        try:
            close_d = datetime.strptime(close_date, "%Y-%m-%d").date()
        except ValueError:
            raise HTTPException(422, "Invalid application_close_date")
    if open_d and close_d and open_d > close_d:
        raise HTTPException(422, "application_open_date must be on or before application_close_date")
    if close_d and close_d > drive_d:
        raise HTTPException(422, "application_close_date must be on or before drive date")
    if open_d and open_d > drive_d:
        raise HTTPException(422, "application_open_date must be on or before drive date")

    clean_branches = list(dict.fromkeys(b.strip()[:100] for b in branches if b and b.strip()))
    clean_years = sorted({int(y) for y in grad_years})
    for y in clean_years:
        if y < 2020 or y > 2040:
            raise HTTPException(422, "Graduation year restrictions must be between 2020 and 2040")
    skill_keys = {s.casefold(): s for s in skills}
    clean_levels = {}
    for k, v in (skill_levels or {}).items():
        canon = skill_keys.get(k.strip().casefold(), k.strip())
        clean_levels[canon] = v
    return (
        drive_d.isoformat(),
        open_d.isoformat() if open_d else None,
        close_d.isoformat() if close_d else None,
        clean_branches,
        clean_years,
        clean_levels,
    )


def _validate_iso_datetime(val: str) -> str:
    s = (val or "").strip()
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        raise HTTPException(422, "Invalid scheduled_at ISO-8601 datetime")
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds")


def _validate_location_or_link(val: str) -> str:
    s = (val or "").strip()
    if len(s) < 2:
        raise HTTPException(422, "location_or_link must be at least 2 characters")
    if s.lower().startswith("http://") or s.lower().startswith("https://"):
        try:
            return validate_https_url(s)
        except ValueError as exc:
            raise HTTPException(400, str(exc))
    return s


_PIPELINE_STAGES: tuple[str, ...] = (
    "application_submitted",
    "officer_screening",
    "shortlisted",
    "assessment",
    "interview",
    "final_selection",
    "offer_issued",
    "offer_accepted",
    "offer_declined",
    "rejected",
    "withdrawn",
)

_PIPELINE_TRANSITIONS: dict[str, set[str]] = {
    "application_submitted": {"officer_screening", "shortlisted", "rejected", "withdrawn"},
    "officer_screening": {"shortlisted", "assessment", "rejected", "withdrawn"},
    "shortlisted": {"assessment", "interview", "final_selection", "rejected", "withdrawn"},
    "assessment": {"interview", "final_selection", "rejected", "withdrawn"},
    "interview": {"final_selection", "rejected", "withdrawn"},
    "final_selection": {"offer_issued", "rejected", "withdrawn"},
    "offer_issued": {"offer_accepted", "offer_declined", "rejected", "withdrawn"},
    "offer_accepted": set(),
    "offer_declined": set(),
    "rejected": set(),
    "withdrawn": set(),
}


def _record_stage_transition(
    c,
    tenant_id: int,
    application_id: int,
    from_stage: str | None,
    to_stage: str,
    actor_id: int,
    actor_role: str,
    student_visible_note: str = "",
    internal_note: str = "",
    created_at: str | None = None,
) -> None:
    c.execute(
        """
        INSERT INTO application_stage_transitions(
            tenant_id, application_id, from_stage, to_stage, actor_id, actor_role,
            student_visible_note, internal_note, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            tenant_id,
            application_id,
            from_stage,
            to_stage,
            actor_id,
            actor_role,
            student_visible_note.strip(),
            internal_note.strip(),
            created_at or utc_now(),
        ),
    )


def _strip_private_app_fields(d: dict, role: str) -> dict:
    if role == "student":
        d.pop("internal_notes", None)
    return d


@app.post("/api/jobs")
def create_job(body: JobInput, u=Depends(principal)):
    role_check(u, "officer", "college_admin")
    skills = list(dict.fromkeys(_normalize_skill(x) for x in body.required_skills if x.strip()))
    if not skills:
        raise HTTPException(422, "At least one required skill is needed")
    date_val, open_val, close_val, clean_branches, clean_years, clean_levels = _validate_drive_dates_and_restrictions(
        body.date_text,
        body.application_open_date,
        body.application_close_date,
        body.allowed_branches,
        body.allowed_graduation_years,
        skills,
        body.required_skill_levels,
    )
    with connection() as c:
        cur = c.execute(
            "INSERT INTO jobs("
            "tenant_id, company, title, role_type, min_cgpa, max_backlogs, required_skills, date_text, rule_version, "
            "opportunity_kind, location, description, allowed_branches, allowed_graduation_years, required_skill_levels, "
            "application_open_date, application_close_date, owner_officer_id"
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                u["tenant_id"],
                body.company.strip(),
                body.title.strip(),
                body.role_type.strip(),
                body.min_cgpa,
                body.max_backlogs,
                json.dumps(skills),
                date_val,
                body.opportunity_kind,
                body.location.strip(),
                body.description.strip(),
                json.dumps(clean_branches),
                json.dumps(clean_years),
                json.dumps(clean_levels),
                open_val,
                close_val,
                u["id"],
            ),
        )
        log_event(
            c,
            u["tenant_id"],
            u["id"],
            "drive.created",
            {
                "job_id": cur.lastrowid,
                "required_skills": skills,
                "opportunity_kind": body.opportunity_kind,
                "application_open_date": open_val,
                "application_close_date": close_val,
            },
        )
        return {
            "id": cur.lastrowid,
            "state": "upcoming",
            "rule_version": 1,
            "opportunity_kind": body.opportunity_kind,
            "allowed_branches": clean_branches,
            "allowed_graduation_years": clean_years,
            "application_open_date": open_val,
            "application_close_date": close_val,
            "owner_officer_id": u["id"],
        }


_DRIVE_STATE_TRANSITIONS: dict[str, set[str]] = {
    "upcoming": {"open", "closed"},
    "open": {"closed", "completed"},
    "closed": {"open", "completed"},
    "completed": set(),
}


@app.patch("/api/jobs/{job_id}/state")
def update_job_state(
    job_id: int,
    body: JobStateInput,
    response: Response,
    if_match: str | None = Header(default=None, alias="If-Match"),
    u=Depends(principal),
):
    role_check(u, "officer", "college_admin")
    op = f"PATCH:/api/jobs/{job_id}/state"
    expected_ver = _resolve_expected_version(if_match, body.expected_version, operation=op, u=u)
    try:
        with connection(immediate=True) as c:
            job = get_job(c, u, job_id)
            current_ver = int(job.get("row_version") or 1)
            _enforce_version_match(
                expected_ver=expected_ver,
                current_ver=current_ver,
                resource_type="job",
                resource_id=job_id,
                operation=op,
                u=u,
            )
            current_state = job["state"]
            if body.state == current_state:
                _set_etag(response, current_ver)
                return {"id": job_id, "state": current_state, "unchanged": True, "row_version": current_ver}
            allowed = _DRIVE_STATE_TRANSITIONS.get(current_state, set())
            if body.state not in allowed:
                raise HTTPException(
                    409,
                    f"Invalid drive state transition from '{current_state}' to '{body.state}'",
                )
            upd = c.execute(
                "UPDATE jobs SET state=?, row_version=row_version+1 WHERE id=? AND tenant_id=? AND state=? AND row_version=?",
                (body.state, job_id, u["tenant_id"], current_state, current_ver),
            )
            _assert_atomic_update(
                upd,
                precondition_supplied=expected_ver is not None,
                resource_type="job",
                resource_id=job_id,
            )
            new_ver = current_ver + 1
            log_event(
                c, u["tenant_id"], u["id"], "drive.state_changed",
                {"job_id": job_id, "previous_state": current_state, "state": body.state, "row_version": new_ver},
            )
    except _ConcurrencyConflict as exc:
        _record_concurrency_conflict(
            u=u,
            operation=op,
            status_code=exc.status_code,
            failure_code=exc.failure_code,
            detail=exc.detail,
            resource_type=exc.resource_type,
            resource_id=exc.resource_id,
            expected_version=expected_ver,
        )
        raise HTTPException(exc.status_code, exc.detail)
    _set_etag(response, new_ver)
    return {"id": job_id, "state": body.state, "row_version": new_ver}


TASKS = {
    "Python": ["Build a Python API endpoint with tests", "Explain and refactor a project function under review"],
    "SQL": ["Solve two JOIN and aggregation exercises", "Build a database-backed API and document its queries"],
    "REST APIs": ["Implement and test pagination and error codes", "Document a versioned API contract"],
    "C++": ["Explain memory ownership in a sample firmware routine", "Modify a C++ sensor parser and run unit tests"],
    "Embedded Systems": ["Implement a sensor interface in a simulator", "Demonstrate an error-recovery strategy"],
    "PCB Design": ["Explain a power-path schematic", "Validate a board netlist against interface requirements"],
    "Git": ["Create a reviewed pull request demonstrating a clear change"],
    "JavaScript": ["Build and test a client-side data form"],
}


def eligibility(c, u, student_id: int, job: dict):
    student = c.execute(
        "SELECT branch, cgpa, backlogs, academic_verified, academic_verified_at "
        "FROM users WHERE id=? AND tenant_id=? AND role='student' AND is_active=TRUE AND erased_at IS NULL",
        (student_id, u["tenant_id"]),
    ).fetchone()
    if not student:
        raise HTTPException(404, "Student not found")

    skills, _ = get_profile(c, student_id, u["tenant_id"])
    prof = None
    if job.get("allowed_graduation_years"):
        pr = c.execute(
            "SELECT graduation_year FROM student_profiles WHERE user_id=? AND tenant_id=?",
            (student_id, u["tenant_id"]),
        ).fetchone()
        prof = as_dict(pr) if pr else None
    return intel.evaluate_eligibility_core(as_dict(student), prof, skills, job)


@app.get("/api/me/skill-gaps")
def my_skill_gaps(job_id: int | None = None, u=Depends(principal)):
    role_check(u, "student")
    now = utc_now()
    with connection() as c:
        if job_id is not None:
            jobs_list = [get_job(c, u, job_id)]
        else:
            jobs_list = [
                get_job(c, u, r["id"])
                for r in c.execute("SELECT id FROM jobs WHERE tenant_id=? ORDER BY date_text", (u["tenant_id"],))
            ]
        skills, evidences = get_profile(c, u["id"], u["tenant_id"])
        skill_by_key = {s["name"].strip().casefold(): s for s in skills}
        ev_by_skill: dict[str, list[dict]] = {}
        for ev in evidences:
            ev_by_skill.setdefault(ev["skill"].strip().casefold(), []).append(ev)

        actions_raw = c.execute(
            "SELECT * FROM learning_actions WHERE tenant_id=? AND user_id=? ORDER BY id DESC",
            (u["tenant_id"], u["id"]),
        ).fetchall()
        links_raw = c.execute(
            "SELECT lae.action_id, e.id AS evidence_id, e.skill, e.kind, e.title, e.status, e.expires_at, e.verified_at, e.rubric_code "
            "FROM learning_action_evidence lae JOIN evidence e ON e.id=lae.evidence_id AND e.tenant_id=lae.tenant_id "
            "WHERE lae.tenant_id=? AND e.user_id=? ORDER BY e.id DESC",
            (u["tenant_id"], u["id"]),
        ).fetchall()
        links_by_action: dict[int, list[dict]] = {}
        for lr in links_raw:
            links_by_action.setdefault(lr["action_id"], []).append(as_dict(lr))
        actions_by_skill: dict[str, list[dict]] = {}
        for ar in actions_raw:
            ad = as_dict(ar)
            try:
                ad["reference_resources"] = json.loads(ad["reference_resources"] or "[]")
            except json.JSONDecodeError:
                ad["reference_resources"] = []
            ad["linked_evidence"] = links_by_action.get(ad["id"], [])
            actions_by_skill.setdefault(ad["skill"].strip().casefold(), []).append(ad)

        app_rows = c.execute(
            "SELECT id, job_id, status, reason, applied_at, reviewed_at, rule_snapshot "
            "FROM applications WHERE tenant_id=? AND user_id=?",
            (u["tenant_id"], u["id"]),
        ).fetchall()
        app_by_job = {r["job_id"]: {**as_dict(r), "rule_snapshot": json.loads(r["rule_snapshot"])} for r in app_rows}

        opportunities = []
        total_gaps = 0
        open_actions = sum(1 for ar in actions_raw if ar["status"] != "completed")
        expired_count = 0
        pending_review_ev = sum(1 for ev in evidences if ev["status"] == "submitted")

        for j in jobs_list:
            e = eligibility(c, u, u["id"], j)
            latest_dec_row = c.execute(
                "SELECT d.*, j2.company, j2.title AS job_title FROM eligibility_decisions d "
                "JOIN jobs j2 ON j2.id=d.job_id AND j2.tenant_id=d.tenant_id "
                "WHERE d.tenant_id=? AND d.user_id=? AND d.job_id=? ORDER BY d.id DESC LIMIT 1",
                (u["tenant_id"], u["id"], j["id"]),
            ).fetchone()
            latest_decision = _decode_decision_row(latest_dec_row) if latest_dec_row else None

            gap_items = []
            for req_skill in j["required_skills"]:
                sk_key = req_skill.strip().casefold()
                prof_entry = skill_by_key.get(sk_key)
                state = prof_entry["state"] if prof_entry else "missing"
                sk_ev = ev_by_skill.get(sk_key, [])
                if state == "verified":
                    reason = "Verified and unexpired; satisfies this competency requirement."
                elif state == "evidence-linked":
                    reason = "Submitted evidence exists but awaits independent human verification; does not yet count as verified."
                    total_gaps += 1
                elif state == "claimed":
                    reason = "Self-claimed only with no submitted evidence; unverified claims never satisfy eligibility."
                    total_gaps += 1
                elif state == "expired":
                    reason = "Prior verification expired; re-verification with updated evidence is required."
                    total_gaps += 1
                    expired_count += 1
                else:
                    reason = "Missing competency; not claimed or evidenced yet."
                    total_gaps += 1
                res = _local_resources_for_skill(req_skill)
                resubmittable_ev = [
                    {"id": ev["id"], "title": ev["title"], "status": ev["status"], "expires_at": ev["expires_at"]}
                    for ev in sk_ev
                    if ev["status"] == "rejected" or (ev["status"] == "verified" and ev["expires_at"] and ev["expires_at"] <= now)
                ]
                gap_items.append({
                    "skill": req_skill,
                    "state": state,
                    "is_verified": state == "verified",
                    "verified_fact": state == "verified",
                    "affects_eligibility": state != "verified",
                    "reason": reason,
                    "suggested_activity": res["suggested_activity"],
                    "reference_resources": res["reference_resources"],
                    "evidence_items": sk_ev,
                    "resubmittable_evidence": resubmittable_ev,
                    "learning_actions": actions_by_skill.get(sk_key, []),
                })
            opportunities.append({
                "job": j,
                "eligibility": e,
                "gap_items": gap_items,
                "latest_decision": latest_decision,
                "application": app_by_job.get(j["id"]),
            })

    return {
        "summary": {
            "opportunities": len(opportunities),
            "total_gap_entries": total_gaps,
            "open_learning_actions": open_actions,
            "evidence_awaiting_review": pending_review_ev,
            "expired_competencies": expired_count,
        },
        "opportunities": opportunities,
        "notice": "Completing a learning action does NOT verify a competency. Only independent human review verifies skills.",
    }


@app.get("/api/learning/actions")
def list_learning_actions(
    skill: str = "",
    status: str = "",
    job_id: int | None = None,
    u=Depends(principal),
):
    role_check(u, "student")
    where = ["tenant_id=?", "user_id=?"]
    params: list = [u["tenant_id"], u["id"]]
    if skill.strip():
        where.append("LOWER(skill)=LOWER(?)")
        params.append(skill.strip())
    if status.strip():
        where.append("status=?")
        params.append(status.strip())
    if job_id is not None:
        where.append("job_id=?")
        params.append(job_id)
    with connection() as c:
        rows = c.execute(
            f"SELECT * FROM learning_actions WHERE {' AND '.join(where)} ORDER BY id DESC",
            params,
        ).fetchall()
        links = c.execute(
            "SELECT lae.action_id, e.id AS evidence_id, e.skill, e.kind, e.title, e.status, e.expires_at, e.verified_at, e.rubric_code, e.review_note, e.supersedes_evidence_id "
            "FROM learning_action_evidence lae JOIN evidence e ON e.id=lae.evidence_id AND e.tenant_id=lae.tenant_id "
            "WHERE lae.tenant_id=? AND e.user_id=? ORDER BY e.id DESC",
            (u["tenant_id"], u["id"]),
        ).fetchall()
        links_map: dict[int, list[dict]] = {}
        for lr in links:
            links_map.setdefault(lr["action_id"], []).append(as_dict(lr))
        out = []
        for r in rows:
            d = as_dict(r)
            try:
                d["reference_resources"] = json.loads(d["reference_resources"] or "[]")
            except json.JSONDecodeError:
                d["reference_resources"] = []
            d["linked_evidence"] = links_map.get(d["id"], [])
            out.append(d)
    return {
        "actions": out,
        "notice": "Learning actions track preparation only; they never self-verify competencies or modify eligibility directly.",
    }


@app.post("/api/learning/actions", status_code=201)
def create_learning_action(body: LearningActionCreateInput, u=Depends(principal)):
    role_check(u, "student")
    skill = _normalize_skill(body.skill)
    if len(skill) < 2:
        raise HTTPException(422, "Skill name must be at least 2 characters")
    if body.target_date:
        try:
            datetime.strptime(body.target_date, "%Y-%m-%d")
        except ValueError:
            raise HTTPException(422, "Invalid target_date format (expected YYYY-MM-DD)")
    local_res = _local_resources_for_skill(skill)
    suggested = body.suggested_activity.strip() or local_res["suggested_activity"]
    resources = [r.strip()[:250] for r in body.reference_resources if r.strip()][:6] or local_res["reference_resources"]
    now = utc_now()
    with connection() as c:
        if body.job_id is not None:
            get_job(c, u, body.job_id)
        cur = c.execute(
            """
            INSERT INTO learning_actions(
                tenant_id, user_id, job_id, skill, objective, description,
                suggested_activity, reference_resources, target_date, status,
                completion_notes, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                u["tenant_id"],
                u["id"],
                body.job_id,
                skill,
                body.objective.strip(),
                body.description.strip(),
                suggested,
                json.dumps(resources),
                body.target_date,
                body.status,
                body.completion_notes.strip(),
                now,
                now,
            ),
        )
        aid = cur.lastrowid
        log_event(
            c,
            u["tenant_id"],
            u["id"],
            "learning_action.created",
            {"action_id": aid, "skill": skill, "job_id": body.job_id, "status": body.status},
        )
        row = c.execute("SELECT * FROM learning_actions WHERE id=?", (aid,)).fetchone()
        out = as_dict(row)
        out["reference_resources"] = json.loads(out["reference_resources"] or "[]")
        out["linked_evidence"] = []
    return {
        **out,
        "notice": "Action created. Completing this action does not verify the competency.",
    }


@app.patch("/api/learning/actions/{action_id}")
def update_learning_action(action_id: int, body: LearningActionUpdateInput, u=Depends(principal)):
    role_check(u, "student")
    now = utc_now()
    with connection() as c:
        row = c.execute(
            "SELECT * FROM learning_actions WHERE id=? AND tenant_id=? AND user_id=?",
            (action_id, u["tenant_id"], u["id"]),
        ).fetchone()
        if not row:
            raise HTTPException(404, "Learning action not found")
        new_obj = body.objective.strip() if body.objective is not None else row["objective"]
        new_desc = body.description.strip() if body.description is not None else row["description"]
        new_act = body.suggested_activity.strip() if body.suggested_activity is not None else row["suggested_activity"]
        if body.target_date is None:
            new_date = row["target_date"]
        elif body.target_date.strip() == "":
            new_date = None
        else:
            try:
                datetime.strptime(body.target_date.strip(), "%Y-%m-%d")
            except ValueError:
                raise HTTPException(422, "Invalid target_date format (expected YYYY-MM-DD)")
            new_date = body.target_date.strip()
        new_status = body.status if body.status is not None else row["status"]
        new_notes = body.completion_notes.strip() if body.completion_notes is not None else row["completion_notes"]
        c.execute(
            """
            UPDATE learning_actions
            SET objective=?, description=?, suggested_activity=?, target_date=?,
                status=?, completion_notes=?, updated_at=?
            WHERE id=? AND tenant_id=? AND user_id=?
            """,
            (new_obj, new_desc, new_act, new_date, new_status, new_notes, now, action_id, u["tenant_id"], u["id"]),
        )
        log_event(
            c,
            u["tenant_id"],
            u["id"],
            "learning_action.updated",
            {"action_id": action_id, "previous_status": row["status"], "status": new_status},
        )
        updated = as_dict(c.execute("SELECT * FROM learning_actions WHERE id=?", (action_id,)).fetchone())
        updated["reference_resources"] = json.loads(updated["reference_resources"] or "[]")
    return {
        **updated,
        "notice": "Action updated. Completing a learning action never verifies a competency automatically.",
    }


@app.post("/api/learning/actions/{action_id}/link-evidence")
def link_action_evidence(action_id: int, body: LinkActionEvidenceInput, u=Depends(principal)):
    role_check(u, "student")
    now = utc_now()
    with connection() as c:
        action = c.execute(
            "SELECT * FROM learning_actions WHERE id=? AND tenant_id=? AND user_id=?",
            (action_id, u["tenant_id"], u["id"]),
        ).fetchone()
        if not action:
            raise HTTPException(404, "Learning action not found")
        ev = c.execute(
            "SELECT id, user_id, skill, status FROM evidence WHERE id=? AND tenant_id=?",
            (body.evidence_id, u["tenant_id"]),
        ).fetchone()
        if not ev or ev["user_id"] != u["id"]:
            raise HTTPException(404, "Evidence not found")
        if ev["skill"].strip().casefold() != action["skill"].strip().casefold():
            raise HTTPException(400, "Evidence competency must match the learning action competency")
        c.execute(
            "INSERT OR IGNORE INTO learning_action_evidence(action_id, evidence_id, tenant_id, linked_at) "
            "VALUES (?, ?, ?, ?)",
            (action_id, ev["id"], u["tenant_id"], now),
        )
        new_status = action["status"]
        if action["status"] in ("planned", "in_progress"):
            new_status = "evidence_submitted"
            c.execute(
                "UPDATE learning_actions SET status='evidence_submitted', updated_at=? WHERE id=? AND tenant_id=? AND user_id=?",
                (now, action_id, u["tenant_id"], u["id"]),
            )
        log_event(
            c,
            u["tenant_id"],
            u["id"],
            "learning_action.evidence_linked",
            {"action_id": action_id, "evidence_id": ev["id"]},
        )
    return {
        "action_id": action_id,
        "evidence_id": ev["id"],
        "action_status": new_status,
        "evidence_status": ev["status"],
    }


@app.post("/api/learning/actions/{action_id}/submit-evidence", status_code=201)
def submit_action_evidence(action_id: int, body: ActionEvidenceSubmitInput, u=Depends(principal)):
    role_check(u, "student")
    if body.kind == "github" and not u["github_consent"]:
        raise HTTPException(400, "Enable GitHub consent first")
    try:
        clean_url = validate_https_url(body.source_url)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    now = utc_now()
    with connection() as c:
        action = c.execute(
            "SELECT * FROM learning_actions WHERE id=? AND tenant_id=? AND user_id=?",
            (action_id, u["tenant_id"], u["id"]),
        ).fetchone()
        if not action:
            raise HTTPException(404, "Learning action not found")
        _validate_supersedes_evidence(c, u["tenant_id"], u["id"], action["skill"], body.supersedes_evidence_id)
        canonical = _upsert_claim(c, u["tenant_id"], u["id"], action["skill"])
        cur = c.execute(
            "INSERT INTO evidence(tenant_id, user_id, skill, kind, title, source_url, details, status, supersedes_evidence_id, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, 'submitted', ?, ?)",
            (
                u["tenant_id"],
                u["id"],
                canonical,
                body.kind,
                body.title.strip(),
                clean_url,
                body.details.strip(),
                body.supersedes_evidence_id,
                now,
            ),
        )
        eid = cur.lastrowid
        c.execute(
            "INSERT INTO learning_action_evidence(action_id, evidence_id, tenant_id, linked_at) VALUES (?, ?, ?, ?)",
            (action_id, eid, u["tenant_id"], now),
        )
        c.execute(
            "UPDATE learning_actions SET status='evidence_submitted', updated_at=? WHERE id=? AND tenant_id=? AND user_id=?",
            (now, action_id, u["tenant_id"], u["id"]),
        )
        log_event(
            c,
            u["tenant_id"],
            u["id"],
            "evidence.submitted",
            {"evidence_id": eid, "kind": body.kind, "action_id": action_id, "supersedes_evidence_id": body.supersedes_evidence_id},
        )
        log_event(
            c,
            u["tenant_id"],
            u["id"],
            "learning_action.evidence_linked",
            {"action_id": action_id, "evidence_id": eid},
        )
    return {
        "evidence_id": eid,
        "action_id": action_id,
        "skill": canonical,
        "status": "submitted",
        "action_status": "evidence_submitted",
        "supersedes_evidence_id": body.supersedes_evidence_id,
        "message": "Evidence submitted and linked for independent human review, not verified",
    }


@app.post("/api/me/eligibility/recalculate")
def recalculate_my_eligibility(body: RecalculateEligibilityInput | None = None, u=Depends(principal)):
    role_check(u, "student")
    job_id_f = body.job_id if body else None
    now = utc_now()
    with connection() as c:
        if job_id_f is not None:
            get_job(c, u, job_id_f)
        expired_rows = c.execute(
            "SELECT id, skill, expires_at FROM evidence "
            "WHERE tenant_id=? AND user_id=? AND status='verified' AND expires_at IS NOT NULL AND expires_at <= ?",
            (u["tenant_id"], u["id"], now),
        ).fetchall()
        expired_skills = sorted({r["skill"] for r in expired_rows})
        for er in expired_rows:
            log_event(
                c,
                u["tenant_id"],
                u["id"],
                "competency.expired",
                {"evidence_id": er["id"], "skill": er["skill"], "expired_at": er["expires_at"]},
            )
        trigger = "competency_expired" if expired_rows else "manual_recheck"
        decisions = _recalculate_for_student(
            c,
            u["tenant_id"],
            u["id"],
            u["id"],
            trigger_event=trigger,
            trigger_ref_id=expired_rows[0]["id"] if expired_rows else None,
            job_id_filter=job_id_f,
            record_unchanged=True,
        )
    return {
        "trigger_event": trigger,
        "expired_skills": expired_skills,
        "decisions": decisions,
    }


@app.get("/api/me/decision-history")
def my_decision_history(job_id: int | None = None, u=Depends(principal)):
    role_check(u, "student")
    where = ["d.tenant_id=?", "d.user_id=?"]
    params: list = [u["tenant_id"], u["id"]]
    if job_id is not None:
        where.append("d.job_id=?")
        params.append(job_id)
    with connection() as c:
        rows = c.execute(
            f"""
            SELECT d.*, j.company, j.title AS job_title, actor.name AS actor_name
            FROM eligibility_decisions d
            JOIN jobs j ON j.id=d.job_id AND j.tenant_id=d.tenant_id
            JOIN users actor ON actor.id=d.actor_id AND actor.tenant_id=d.tenant_id
            WHERE {' AND '.join(where)}
            ORDER BY d.id DESC
            """,
            params,
        ).fetchall()
        decisions = [_decode_decision_row(r) for r in rows]

        timeline: list[dict] = []
        for d in decisions:
            timeline.append({
                "kind": f"eligibility_{d['trigger_event']}",
                "timestamp": d["created_at"],
                "title": f"{d['company']} · {d['job_title']} → {d['new_status']}",
                "detail": d["application_status_note"],
                "rule_version": d["rule_version"],
            })
        for la in c.execute(
            "SELECT id, skill, objective, status, updated_at FROM learning_actions WHERE tenant_id=? AND user_id=?",
            (u["tenant_id"], u["id"]),
        ):
            timeline.append({
                "kind": "learning_action",
                "timestamp": la["updated_at"],
                "title": f"Action #{la['id']} ({la['skill']}): {la['status']}",
                "detail": la["objective"],
                "rule_version": None,
            })
        for ev in c.execute(
            "SELECT id, skill, title, status, created_at, verified_at, expires_at FROM evidence WHERE tenant_id=? AND user_id=?",
            (u["tenant_id"], u["id"]),
        ):
            timeline.append({
                "kind": f"evidence_{ev['status']}",
                "timestamp": ev["verified_at"] or ev["created_at"],
                "title": f"Evidence #{ev['id']} ({ev['skill']}): {ev['status']}",
                "detail": ev["title"],
                "rule_version": None,
            })
        timeline.sort(key=lambda x: x["timestamp"] or "", reverse=True)
    return {"decisions": decisions, "timeline": timeline}


@app.get("/api/officer/students/{student_id}/decision-history")
def officer_student_decision_history(student_id: int, u=Depends(principal)):
    role_check(u, "officer", "college_admin")
    with connection() as c:
        st = c.execute(
            "SELECT id, name, branch, academic_verified FROM users "
            "WHERE id=? AND tenant_id=? AND role='student' AND erased_at IS NULL",
            (student_id, u["tenant_id"]),
        ).fetchone()
        if not st:
            raise HTTPException(404, "Student not found")
        rows = c.execute(
            """
            SELECT d.*, j.company, j.title AS job_title, actor.name AS actor_name
            FROM eligibility_decisions d
            JOIN jobs j ON j.id=d.job_id AND j.tenant_id=d.tenant_id
            JOIN users actor ON actor.id=d.actor_id AND actor.tenant_id=d.tenant_id
            WHERE d.tenant_id=? AND d.user_id=?
            ORDER BY d.id DESC
            """,
            (u["tenant_id"], student_id),
        ).fetchall()
        decisions = [_decode_decision_row(r) for r in rows]
    return {"student": as_dict(st), "decisions": decisions}


@app.get("/api/me/opportunity-matches")
def my_opportunity_matches(
    opportunity_kind: str = "",
    state: str = "",
    skill: str = "",
    eligibility_status: str = "",
    u=Depends(principal),
):
    role_check(u, "student")
    ok_f = opportunity_kind.strip().lower()
    st_f = state.strip().lower()
    sk_f = skill.strip().casefold()
    es_f = eligibility_status.strip().lower()

    with connection() as c:
        jobs_list = [
            get_job(c, u, r["id"])
            for r in c.execute("SELECT id FROM jobs WHERE tenant_id=? ORDER BY date_text", (u["tenant_id"],))
        ]
        progress_rows = c.execute(
            "SELECT skill, task_title, status FROM learning_progress WHERE tenant_id=? AND user_id=?",
            (u["tenant_id"], u["id"]),
        ).fetchall()
        prog_map = {(r["skill"], r["task_title"]): r["status"] for r in progress_rows}

        app_rows = c.execute(
            "SELECT id, job_id, status, reason, applied_at, withdrawn_at, reviewed_at, rule_snapshot "
            "FROM applications WHERE tenant_id=? AND user_id=?",
            (u["tenant_id"], u["id"]),
        ).fetchall()
        app_by_job = {
            r["job_id"]: {**as_dict(r), "rule_snapshot": json.loads(r["rule_snapshot"])}
            for r in app_rows
        }

        appeal_rows = c.execute(
            "SELECT id, job_id, reason, state, created_at, reviewed_at, review_note "
            "FROM appeals WHERE tenant_id=? AND user_id=? ORDER BY id DESC",
            (u["tenant_id"], u["id"]),
        ).fetchall()
        appeal_by_job: dict[int, dict] = {}
        for r in appeal_rows:
            appeal_by_job.setdefault(r["job_id"], as_dict(r))

        items = []
        counts = {
            "total": 0,
            "eligible": 0,
            "ineligible": 0,
            "unknown_pending_verification": 0,
            "applied": 0,
        }
        for j in jobs_list:
            if ok_f and (j.get("opportunity_kind") or "full_time").lower() != ok_f:
                continue
            if st_f and (j.get("state") or "upcoming").lower() != st_f:
                continue
            if sk_f and not any(sk_f in s.casefold() for s in j["required_skills"]):
                continue
            e = eligibility(c, u, u["id"], j)
            if es_f and e["status"] != es_f:
                continue

            learning_path = []
            for ms in e["missing_skills"]:
                tasks = TASKS.get(ms, [f"Complete a reviewed practical project demonstrating {ms}"])
                learning_path.append({
                    "skill": ms,
                    "tasks": [
                        {"title": t, "status": prog_map.get((ms, t), "not_started")}
                        for t in tasks
                    ],
                })
            app_obj = app_by_job.get(j["id"])
            counts["total"] += 1
            counts[e["status"]] = counts.get(e["status"], 0) + 1
            if app_obj and app_obj["status"] != "withdrawn":
                counts["applied"] += 1
            items.append({
                "job": j,
                "eligibility": e,
                "learning_path": learning_path,
                "application": app_obj,
                "latest_appeal": appeal_by_job.get(j["id"]),
            })
    return {"summary": counts, "items": items}


@app.get("/api/me/placement-timeline")
def my_placement_timeline(u=Depends(principal)):
    role_check(u, "student")
    events: list[dict] = []
    with connection() as c:
        apps = c.execute(
            "SELECT a.id, a.job_id, a.status, a.reason, a.rule_snapshot, a.applied_at, a.withdrawn_at, a.reviewed_at, "
            "j.company, j.title "
            "FROM applications a JOIN jobs j ON j.id=a.job_id AND j.tenant_id=a.tenant_id "
            "WHERE a.tenant_id=? AND a.user_id=?",
            (u["tenant_id"], u["id"]),
        ).fetchall()
        for a in apps:
            snap = json.loads(a["rule_snapshot"])
            rv = snap.get("rule_version")
            events.append({
                "kind": "application_submitted",
                "timestamp": a["applied_at"],
                "job_id": a["job_id"],
                "company": a["company"],
                "job_title": a["title"],
                "status": "submitted",
                "rule_version": rv,
                "detail": f"Application #{a['id']} submitted under rule v{rv}.",
            })
            if a["withdrawn_at"]:
                events.append({
                    "kind": "application_withdrawn",
                    "timestamp": a["withdrawn_at"],
                    "job_id": a["job_id"],
                    "company": a["company"],
                    "job_title": a["title"],
                    "status": "withdrawn",
                    "rule_version": rv,
                    "detail": f"Application #{a['id']} withdrawn by student.",
                })
            if a["reviewed_at"] and a["status"] in ("approved", "rejected"):
                events.append({
                    "kind": f"application_{a['status']}",
                    "timestamp": a["reviewed_at"],
                    "job_id": a["job_id"],
                    "company": a["company"],
                    "job_title": a["title"],
                    "status": a["status"],
                    "rule_version": rv,
                    "detail": a["reason"] or f"Officer marked application {a['status']}.",
                })

        aps = c.execute(
            "SELECT ap.id, ap.job_id, ap.reason, ap.state, ap.created_at, ap.reviewed_at, ap.review_note, "
            "j.company, j.title "
            "FROM appeals ap JOIN jobs j ON j.id=ap.job_id AND j.tenant_id=ap.tenant_id "
            "WHERE ap.tenant_id=? AND ap.user_id=?",
            (u["tenant_id"], u["id"]),
        ).fetchall()
        for ap in aps:
            events.append({
                "kind": "appeal_opened",
                "timestamp": ap["created_at"],
                "job_id": ap["job_id"],
                "company": ap["company"],
                "job_title": ap["title"],
                "status": "open",
                "rule_version": None,
                "detail": ap["reason"],
            })
            if ap["reviewed_at"] and ap["state"] in ("resolved", "rejected"):
                events.append({
                    "kind": f"appeal_{ap['state']}",
                    "timestamp": ap["reviewed_at"],
                    "job_id": ap["job_id"],
                    "company": ap["company"],
                    "job_title": ap["title"],
                    "status": ap["state"],
                    "rule_version": None,
                    "detail": ap["review_note"] or f"Appeal {ap['state']}.",
                })

    events.sort(key=lambda x: x["timestamp"] or "", reverse=True)
    return {"events": events}


@app.get("/api/jobs/{job_id}/match")
def job_match(job_id: int, u=Depends(principal)):
    role_check(u, "student")
    with connection() as c:
        j = get_job(c, u, job_id)
        e = eligibility(c, u, u["id"], j)
    return {
        "job": j,
        "eligibility": e,
        "learning_path": [
            {"skill": s, "tasks": TASKS.get(s, [f"Complete a reviewed practical project demonstrating {s}"])}
            for s in e["missing_skills"]
        ],
    }


@app.get("/api/learning/progress")
def get_learning_progress(u=Depends(principal)):
    role_check(u, "student")
    with connection() as c:
        rows = c.execute(
            "SELECT id, skill, task_title, status, evidence_id, notes, updated_at "
            "FROM learning_progress WHERE tenant_id=? AND user_id=? ORDER BY updated_at DESC",
            (u["tenant_id"], u["id"]),
        ).fetchall()
    return [as_dict(r) for r in rows]


@app.post("/api/learning/progress")
def upsert_learning_progress(body: LearningProgressInput, u=Depends(principal)):
    role_check(u, "student")
    skill = body.skill.strip()
    task_title = body.task_title.strip()
    now = utc_now()
    with connection() as c:
        if body.evidence_id is not None:
            ev = c.execute(
                "SELECT id FROM evidence WHERE id=? AND user_id=? AND tenant_id=?",
                (body.evidence_id, u["id"], u["tenant_id"]),
            ).fetchone()
            if not ev:
                raise HTTPException(404, "Referenced evidence not found")
        c.execute(
            """
            INSERT INTO learning_progress(tenant_id, user_id, skill, task_title, status, evidence_id, notes, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(tenant_id, user_id, skill, task_title) DO UPDATE SET
                status=excluded.status,
                evidence_id=excluded.evidence_id,
                notes=excluded.notes,
                updated_at=excluded.updated_at
            """,
            (u["tenant_id"], u["id"], skill, task_title, body.status, body.evidence_id, body.notes.strip(), now),
        )
        log_event(c, u["tenant_id"], u["id"], "learning.progress_updated", {"skill": skill, "status": body.status})
    return {"skill": skill, "task_title": task_title, "status": body.status, "updated_at": now}


@app.put("/api/jobs/{job_id}/rules")
def update_rules(
    job_id: int,
    body: RuleInput,
    response: Response,
    if_match: str | None = Header(default=None, alias="If-Match"),
    u=Depends(principal),
):
    role_check(u, "officer", "college_admin")
    op = f"PUT:/api/jobs/{job_id}/rules"
    if body.expected_rule_version is not None and body.expected_version is not None and body.expected_rule_version != body.expected_version:
        raise HTTPException(400, "Conflicting expected_version and expected_rule_version values")
    body_ver = body.expected_rule_version if body.expected_rule_version is not None else body.expected_version
    expected_ver = _resolve_expected_version(if_match, body_ver, operation=op, u=u)
    skills = list(dict.fromkeys(_normalize_skill(x) for x in body.required_skills if x.strip()))
    if not skills:
        raise HTTPException(422, "At least one required skill is needed")
    try:
        with connection(immediate=True) as c:
            job = get_job(c, u, job_id)
            current_rule_ver = int(job["rule_version"] or 1)
            _enforce_version_match(
                expected_ver=expected_ver,
                current_ver=current_rule_ver,
                resource_type="job_rules",
                resource_id=job_id,
                operation=op,
                u=u,
            )
            if job["state"] in ("closed", "completed"):
                raise HTTPException(409, "Cannot modify eligibility rules on a closed or completed drive")
            # M5-DEF-03: Preserve omitted fields while allowing explicit empty lists/dicts/strings to clear restrictions.
            if body.application_open_date is None:
                open_in = job.get("application_open_date")
            elif body.application_open_date.strip() == "":
                open_in = None
            else:
                open_in = body.application_open_date.strip()
            if body.application_close_date is None:
                close_in = job.get("application_close_date")
            elif body.application_close_date.strip() == "":
                close_in = None
            else:
                close_in = body.application_close_date.strip()

            _, open_val, close_val, clean_branches, clean_years, clean_levels = _validate_drive_dates_and_restrictions(
                job["date_text"],
                open_in,
                close_in,
                body.allowed_branches if body.allowed_branches is not None else job.get("allowed_branches", []),
                body.allowed_graduation_years if body.allowed_graduation_years is not None else job.get("allowed_graduation_years", []),
                skills,
                body.required_skill_levels if body.required_skill_levels is not None else job.get("required_skill_levels", {}),
            )
            upd = c.execute(
                "UPDATE jobs SET min_cgpa=?, max_backlogs=?, required_skills=?, "
                "allowed_branches=?, allowed_graduation_years=?, required_skill_levels=?, "
                "application_open_date=?, application_close_date=?, rule_version=rule_version+1, row_version=row_version+1 "
                "WHERE id=? AND tenant_id=? AND state NOT IN ('closed','completed') AND rule_version=?",
                (
                    body.min_cgpa,
                    body.max_backlogs,
                    json.dumps(skills),
                    json.dumps(clean_branches),
                    json.dumps(clean_years),
                    json.dumps(clean_levels),
                    open_val,
                    close_val,
                    job_id,
                    u["tenant_id"],
                    current_rule_ver,
                ),
            )
            _assert_atomic_update(
                upd,
                precondition_supplied=expected_ver is not None,
                resource_type="job_rules",
                resource_id=job_id,
            )
            new_rule_ver = current_rule_ver + 1
            log_event(
                c,
                u["tenant_id"],
                u["id"],
                "drive.rules_updated",
                {"job_id": job_id, "previous_rule_version": current_rule_ver, "new_rule_version": new_rule_ver},
            )
    except _ConcurrencyConflict as exc:
        _record_concurrency_conflict(
            u=u,
            operation=op,
            status_code=exc.status_code,
            failure_code=exc.failure_code,
            detail=exc.detail,
            resource_type=exc.resource_type,
            resource_id=exc.resource_id,
            expected_version=expected_ver,
        )
        raise HTTPException(exc.status_code, exc.detail)
    _set_etag(response, new_rule_ver)
    return {"success": True, "rule_version": new_rule_ver, "row_version": int(job.get("row_version") or 1) + 1}


def _build_competency_snapshot(c, tenant_id: int, student_id: int) -> dict:
    st = c.execute(
        "SELECT branch, cgpa, backlogs, academic_verified, academic_verified_at "
        "FROM users WHERE id=? AND tenant_id=?",
        (student_id, tenant_id),
    ).fetchone()
    sp = c.execute(
        "SELECT graduation_year FROM student_profiles WHERE user_id=? AND tenant_id=?",
        (student_id, tenant_id),
    ).fetchone()
    skills, evidences = get_profile(c, student_id, tenant_id)
    now = utc_now()
    verified_ev_ids = [
        ev["id"] for ev in evidences
        if ev["status"] == "verified" and ev["expires_at"] and ev["expires_at"] > now
    ]
    return {
        "captured_at": now,
        "branch": st["branch"] if st else None,
        "graduation_year": sp["graduation_year"] if sp else None,
        "academic_verified": bool(st["academic_verified"]) if st else False,
        "academic_verified_at": st["academic_verified_at"] if st else None,
        "cgpa": st["cgpa"] if st else None,
        "backlogs": st["backlogs"] if st else None,
        "skills": [{"name": s["name"], "state": s["state"], "expires_at": s["expires_at"]} for s in skills],
        "verified_evidence_ids": verified_ev_ids,
    }


@app.post("/api/jobs/{job_id}/apply")
def apply(
    job_id: int,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    u=Depends(principal),
):
    role_check(u, "student")
    now = utc_now()
    today_utc = datetime.now(timezone.utc).date().isoformat()
    with connection() as c:
        idem_clean, idem_hash, cached = _check_idempotency(
            c, u["tenant_id"], u["id"], f"POST:/api/jobs/{job_id}/apply", idempotency_key,
            {"job_id": job_id},
        )
        if cached is not None:
            return cached
        j = get_job(c, u, job_id)
        if j["state"] in ("closed", "completed"):
            raise HTTPException(409, "This drive is closed and no longer accepts submissions")
        open_d = j.get("application_open_date")
        close_d = j.get("application_close_date")
        if (open_d and today_utc < open_d) or (close_d and today_utc > close_d):
            raise HTTPException(409, "Applications are outside the configured open/close window for this drive")
        e = eligibility(c, u, u["id"], j)
        if not e["eligible"]:
            return {"status": "not_eligible", "decision": e, "next_step": "You may submit an eligibility appeal"}
        comp_snap = _build_competency_snapshot(c, u["tenant_id"], u["id"])
        prior = c.execute(
            "SELECT id, status, pipeline_stage FROM applications WHERE tenant_id=? AND user_id=? AND job_id=?",
            (u["tenant_id"], u["id"], job_id),
        ).fetchone()
        if prior:
            if prior["status"] == "withdrawn":
                c.execute(
                    """
                    UPDATE applications
                    SET status='pending_officer_review', pipeline_stage='application_submitted',
                        reason='', rule_snapshot=?, student_competency_snapshot=?,
                        snapshot_immutable_at=?, applied_at=?,
                        withdrawn_at=NULL, reviewed_by=NULL, reviewed_at=NULL
                    WHERE id=? AND tenant_id=? AND user_id=?
                    """,
                    (
                        json.dumps(e, sort_keys=True),
                        json.dumps(comp_snap, sort_keys=True),
                        now,
                        now,
                        prior["id"],
                        u["tenant_id"],
                        u["id"],
                    ),
                )
                _record_stage_transition(
                    c, u["tenant_id"], prior["id"], "withdrawn", "application_submitted",
                    u["id"], u["role"], "Re-submitted application for officer screening.", "", now,
                )
                log_event(
                    c,
                    u["tenant_id"],
                    u["id"],
                    "application.reapplied",
                    {"application_id": prior["id"], "job_id": job_id, "rule_version": j["rule_version"]},
                )
                _recalculate_for_student(
                    c, u["tenant_id"], u["id"], u["id"],
                    trigger_event="application_submitted", trigger_ref_id=prior["id"],
                    job_id_filter=job_id, record_unchanged=True,
                )
                return {"status": "pending_officer_review", "pipeline_stage": "application_submitted", "application_id": prior["id"], "reapplied": True}
            return {"status": prior["status"], "pipeline_stage": prior["pipeline_stage"], "application_id": prior["id"], "existing": True}
        cur = c.execute(
            "INSERT INTO applications("
            "tenant_id, user_id, job_id, status, pipeline_stage, rule_snapshot, "
            "student_competency_snapshot, snapshot_immutable_at, applied_at"
            ") VALUES (?, ?, ?, 'pending_officer_review', 'application_submitted', ?, ?, ?, ?)",
            (
                u["tenant_id"],
                u["id"],
                job_id,
                json.dumps(e, sort_keys=True),
                json.dumps(comp_snap, sort_keys=True),
                now,
                now,
            ),
        )
        app_id = cur.lastrowid
        _record_stage_transition(
            c, u["tenant_id"], app_id, None, "application_submitted",
            u["id"], u["role"], "Application submitted with immutable rule and competency snapshot.", "", now,
        )
        log_event(
            c,
            u["tenant_id"],
            u["id"],
            "application.created",
            {"application_id": app_id, "job_id": job_id, "rule_version": j["rule_version"]},
        )
        _recalculate_for_student(
            c, u["tenant_id"], u["id"], u["id"],
            trigger_event="application_submitted", trigger_ref_id=app_id,
            job_id_filter=job_id, record_unchanged=True,
        )
        resp_body = {"status": "pending_officer_review", "pipeline_stage": "application_submitted", "application_id": app_id}
        _save_idempotency(c, u["tenant_id"], u["id"], f"POST:/api/jobs/{job_id}/apply", idem_clean, idem_hash, 200, resp_body)
        return resp_body


@app.post("/api/jobs/{job_id}/appeal")
def appeal(job_id: int, body: AppealInput, u=Depends(principal)):
    role_check(u, "student")
    with connection() as c:
        j = get_job(c, u, job_id)
        if j["state"] in ("closed", "completed"):
            raise HTTPException(409, "This drive is closed and no longer accepts submissions")
        decision = eligibility(c, u, u["id"], j)
        if decision["eligible"]:
            raise HTTPException(400, "You satisfy the current eligibility rules; submit an application instead")
        existing_open = c.execute(
            "SELECT id FROM appeals WHERE tenant_id=? AND user_id=? AND job_id=? AND state='open'",
            (u["tenant_id"], u["id"], job_id),
        ).fetchone()
        if existing_open:
            raise HTTPException(409, "An open appeal already exists for this drive")
        cur = c.execute(
            "INSERT INTO appeals(tenant_id, user_id, job_id, reason, created_at) VALUES (?, ?, ?, ?, ?)",
            (u["tenant_id"], u["id"], job_id, body.reason.strip(), utc_now()),
        )
        log_event(c, u["tenant_id"], u["id"], "eligibility.appealed", {"appeal_id": cur.lastrowid, "job_id": job_id})
    return {"appeal_id": cur.lastrowid, "state": "open"}


@app.get("/api/applications")
def applications(u=Depends(principal)):
    role_check(u, "officer", "college_admin", "student")
    with connection() as c:
        q = (
            "SELECT a.*, j.company, j.title, us.name AS student_name "
            "FROM applications a "
            "JOIN jobs j ON j.id=a.job_id AND j.tenant_id=a.tenant_id "
            "JOIN users us ON us.id=a.user_id AND us.tenant_id=a.tenant_id "
            "WHERE a.tenant_id=?"
        )
        params: list = [u["tenant_id"]]
        if u["role"] == "student":
            q += " AND a.user_id=?"
            params.append(u["id"])
        q += " ORDER BY a.id DESC"
        rows = []
        for r in c.execute(q, params):
            d = as_dict(r)
            d["rule_snapshot"] = _parse_json_safe(d.get("rule_snapshot"), {})
            d["student_competency_snapshot"] = _parse_json_safe(d.get("student_competency_snapshot"), {})
            rows.append(_strip_private_app_fields(d, u["role"]))
        return rows


def _cancel_open_schedules_for_application(
    c, tenant_id: int, application_id: int, actor_id: int, reason: str, now: str
) -> int:
    """M5-DEF-02: Auto-cancel open/rescheduled schedules when an application is withdrawn or rejected."""
    open_scheds = c.execute(
        "SELECT id, scheduled_at FROM placement_schedules "
        "WHERE tenant_id=? AND application_id=? AND completion_status IN ('scheduled','rescheduled')",
        (tenant_id, application_id),
    ).fetchall()
    for sr in open_scheds:
        c.execute(
            "UPDATE placement_schedules SET completion_status='cancelled', cancellation_reason=?, updated_at=?, row_version=row_version+1 "
            "WHERE id=? AND tenant_id=?",
            (reason, now, sr["id"], tenant_id),
        )
        c.execute(
            "INSERT INTO schedule_history(tenant_id, schedule_id, event_type, previous_scheduled_at, new_scheduled_at, reason, actor_id, created_at) "
            "VALUES (?, ?, 'cancelled', ?, ?, ?, ?, ?)",
            (tenant_id, sr["id"], sr["scheduled_at"], sr["scheduled_at"], reason, actor_id, now),
        )
        log_event(
            c, tenant_id, actor_id, "schedule.auto_cancelled",
            {"schedule_id": sr["id"], "application_id": application_id},
        )
    return len(open_scheds)


@app.post("/api/applications/{application_id}/decision")
def app_decision(
    application_id: int,
    body: DecisionInput,
    response: Response,
    if_match: str | None = Header(default=None, alias="If-Match"),
    u=Depends(principal),
):
    role_check(u, "officer", "college_admin")
    op = f"POST:/api/applications/{application_id}/decision"
    expected_ver = _resolve_expected_version(if_match, body.expected_version, operation=op, u=u)
    now = utc_now()
    try:
        with connection(immediate=True) as c:
            application = c.execute(
                "SELECT * FROM applications WHERE id=? AND tenant_id=?",
                (application_id, u["tenant_id"]),
            ).fetchone()
            if not application:
                raise HTTPException(404, "Application not found")
            current_ver = int(application["row_version"] or 1)
            _enforce_version_match(
                expected_ver=expected_ver,
                current_ver=current_ver,
                resource_type="application",
                resource_id=application_id,
                operation=op,
                u=u,
            )
            if application["status"] != "pending_officer_review":
                raise HTTPException(409, "Already reviewed")
            note_clean = body.note.strip()
            note_sha256 = hashlib.sha256(note_clean.encode("utf-8")).hexdigest()
            if body.decision == "approved":
                snap = _parse_json_safe(application["rule_snapshot"], {})
                snap_job = {
                    "required_skills": snap["required_skills"],
                    "min_cgpa": snap["cgpa_rule"],
                    "max_backlogs": snap["backlog_rule"],
                    "rule_version": snap["rule_version"],
                    "allowed_branches": snap.get("allowed_branches", []),
                    "allowed_graduation_years": snap.get("allowed_graduation_years", []),
                    "required_skill_levels": snap.get("required_skill_levels", {}),
                }
                st_row = c.execute(
                    "SELECT id FROM users WHERE id=? AND tenant_id=? AND role='student' AND is_active=TRUE AND erased_at IS NULL",
                    (application["user_id"], u["tenant_id"]),
                ).fetchone()
                live_check = eligibility(c, u, application["user_id"], snap_job) if st_row else {"eligible": False, "reasons": ["Student inactive or erased"]}
                if not live_check["eligible"]:
                    log_event(
                        c,
                        u["tenant_id"],
                        u["id"],
                        "application.approval_blocked_stale_eligibility",
                        {"application_id": application_id, "reasons": live_check["reasons"]},
                    )
                    c.commit()
                    raise HTTPException(
                        409,
                        "Cannot approve application: student no longer satisfies snapshotted eligibility (skill expired or revoked)",
                    )
            new_stage = "shortlisted" if body.decision == "approved" else "rejected"
            upd = c.execute(
                "UPDATE applications SET status=?, pipeline_stage=?, reviewed_by=?, reviewed_at=?, reason=?, row_version=row_version+1 "
                "WHERE id=? AND tenant_id=? AND status='pending_officer_review' AND row_version=?",
                (body.decision, new_stage, u["id"], now, note_clean, application_id, u["tenant_id"], current_ver),
            )
            _assert_atomic_update(
                upd,
                precondition_supplied=expected_ver is not None,
                resource_type="application",
                resource_id=application_id,
            )
            new_ver = current_ver + 1
            _record_stage_transition(
                c, u["tenant_id"], application_id, application["pipeline_stage"], new_stage,
                u["id"], u["role"], note_clean, "", now,
            )
            if body.decision == "rejected":
                _cancel_open_schedules_for_application(
                    c, u["tenant_id"], application_id, u["id"], "Application rejected by placement officer", now
                )
            log_event(
                c,
                u["tenant_id"],
                u["id"],
                "application.review",
                {
                    "application_id": application_id,
                    "decision": body.decision,
                    "pipeline_stage": new_stage,
                    "row_version": new_ver,
                    "note_sha256": note_sha256,
                    "note_len": len(note_clean),
                },
            )
    except _ConcurrencyConflict as exc:
        _record_concurrency_conflict(
            u=u,
            operation=op,
            status_code=exc.status_code,
            failure_code=exc.failure_code,
            detail=exc.detail,
            resource_type=exc.resource_type,
            resource_id=exc.resource_id,
            expected_version=expected_ver,
        )
        raise HTTPException(exc.status_code, exc.detail)
    _set_etag(response, new_ver)
    return {"status": body.decision, "pipeline_stage": new_stage, "row_version": new_ver}


@app.post("/api/applications/{application_id}/stage")
def advance_application_stage(
    application_id: int,
    body: StageTransitionInput,
    response: Response,
    if_match: str | None = Header(default=None, alias="If-Match"),
    u=Depends(principal),
):
    role_check(u, "officer", "college_admin")
    op = f"POST:/api/applications/{application_id}/stage"
    expected_ver = _resolve_expected_version(if_match, body.expected_version, operation=op, u=u)
    now = utc_now()
    try:
        with connection(immediate=True) as c:
            application = c.execute(
                "SELECT * FROM applications WHERE id=? AND tenant_id=?",
                (application_id, u["tenant_id"]),
            ).fetchone()
            if not application:
                raise HTTPException(404, "Application not found")
            current_ver = int(application["row_version"] or 1)
            _enforce_version_match(
                expected_ver=expected_ver,
                current_ver=current_ver,
                resource_type="application",
                resource_id=application_id,
                operation=op,
                u=u,
            )
            cur_stage = application["pipeline_stage"] or "application_submitted"
            allowed = _PIPELINE_TRANSITIONS.get(cur_stage, set())
            if body.to_stage not in allowed:
                raise HTTPException(409, f"Invalid pipeline stage transition from '{cur_stage}' to '{body.to_stage}'")
            if body.to_stage in ("shortlisted", "assessment", "interview", "final_selection") and cur_stage in ("application_submitted", "officer_screening"):
                stu_row = c.execute(
                    "SELECT is_active, erased_at FROM users WHERE id=? AND tenant_id=?",
                    (application["user_id"], u["tenant_id"]),
                ).fetchone()
                if not stu_row or not stu_row["is_active"] or stu_row["erased_at"] is not None:
                    raise HTTPException(409, "Cannot advance application: student account is inactive or erased")
                snap = _parse_json_safe(application["rule_snapshot"], {})
                snap_job = {
                    "required_skills": snap["required_skills"],
                    "min_cgpa": snap["cgpa_rule"],
                    "max_backlogs": snap["backlog_rule"],
                    "rule_version": snap["rule_version"],
                    "allowed_branches": snap.get("allowed_branches", []),
                    "allowed_graduation_years": snap.get("allowed_graduation_years", []),
                    "required_skill_levels": snap.get("required_skill_levels", {}),
                }
                live_check = eligibility(c, u, application["user_id"], snap_job)
                if not live_check["eligible"]:
                    raise HTTPException(409, f"Cannot advance to {body.to_stage}: student no longer satisfies snapshotted eligibility")

            vis_note = body.student_visible_note.strip()
            int_note = body.internal_note.strip()
            new_status = application["status"]
            if body.to_stage == "rejected":
                new_status = "rejected"
            elif application["status"] == "pending_officer_review" and body.to_stage in ("shortlisted", "assessment", "interview", "final_selection"):
                new_status = "approved"
            combined_internal = (
                ((application["internal_notes"] or "") + f"\n[{now} · {body.to_stage}] {int_note}").strip()
                if int_note
                else (application["internal_notes"] or "")
            )
            upd = c.execute(
                "UPDATE applications SET status=?, pipeline_stage=?, reason=?, internal_notes=?, reviewed_by=?, reviewed_at=?, row_version=row_version+1 "
                "WHERE id=? AND tenant_id=? AND pipeline_stage=? AND row_version=?",
                (new_status, body.to_stage, vis_note, combined_internal, u["id"], now, application_id, u["tenant_id"], cur_stage, current_ver),
            )
            _assert_atomic_update(
                upd,
                precondition_supplied=expected_ver is not None,
                resource_type="application",
                resource_id=application_id,
            )
            new_ver = current_ver + 1
            _record_stage_transition(
                c, u["tenant_id"], application_id, cur_stage, body.to_stage,
                u["id"], u["role"], vis_note, int_note, now,
            )
            if body.to_stage == "rejected":
                _cancel_open_schedules_for_application(
                    c, u["tenant_id"], application_id, u["id"], "Application rejected by placement officer", now
                )
            log_event(
                c,
                u["tenant_id"],
                u["id"],
                "application.stage_changed",
                {
                    "application_id": application_id,
                    "from_stage": cur_stage,
                    "to_stage": body.to_stage,
                    "row_version": new_ver,
                    "note_sha256": hashlib.sha256(vis_note.encode("utf-8")).hexdigest(),
                    "has_internal_note": bool(int_note),
                },
            )
    except _ConcurrencyConflict as exc:
        _record_concurrency_conflict(
            u=u,
            operation=op,
            status_code=exc.status_code,
            failure_code=exc.failure_code,
            detail=exc.detail,
            resource_type=exc.resource_type,
            resource_id=exc.resource_id,
            expected_version=expected_ver,
        )
        raise HTTPException(exc.status_code, exc.detail)
    _set_etag(response, new_ver)
    return {
        "application_id": application_id,
        "from_stage": cur_stage,
        "pipeline_stage": body.to_stage,
        "status": new_status,
        "row_version": new_ver,
    }


@app.get("/api/applications/{application_id}/history")
def application_history(application_id: int, u=Depends(principal)):
    role_check(u, "student", "officer", "college_admin")
    with connection() as c:
        app_row = c.execute(
            "SELECT id, user_id, pipeline_stage, status FROM applications WHERE id=? AND tenant_id=?",
            (application_id, u["tenant_id"]),
        ).fetchone()
        if not app_row or (u["role"] == "student" and app_row["user_id"] != u["id"]):
            raise HTTPException(404, "Application not found")
        rows = c.execute(
            "SELECT t.*, a.name AS actor_name FROM application_stage_transitions t "
            "JOIN users a ON a.id=t.actor_id AND a.tenant_id=t.tenant_id "
            "WHERE t.tenant_id=? AND t.application_id=? ORDER BY t.id ASC",
            (u["tenant_id"], application_id),
        ).fetchall()
        out = []
        for r in rows:
            d = as_dict(r)
            if u["role"] == "student":
                d.pop("internal_note", None)
            out.append(d)
    return {"application_id": application_id, "pipeline_stage": app_row["pipeline_stage"], "transitions": out}


@app.post("/api/applications/{application_id}/withdraw")
def withdraw_application(application_id: int, u=Depends(principal)):
    role_check(u, "student")
    now = utc_now()
    with connection(immediate=True) as c:
        application = c.execute(
            "SELECT id, status, pipeline_stage, row_version FROM applications WHERE id=? AND tenant_id=? AND user_id=?",
            (application_id, u["tenant_id"], u["id"]),
        ).fetchone()
        if not application:
            raise HTTPException(404, "Application not found")
        if application["status"] != "pending_officer_review":
            raise HTTPException(409, "Only pending applications can be withdrawn")
        current_ver = int(application["row_version"] or 1)
        upd = c.execute(
            "UPDATE applications SET status='withdrawn', pipeline_stage='withdrawn', withdrawn_at=?, row_version=row_version+1 "
            "WHERE id=? AND tenant_id=? AND user_id=? AND status='pending_officer_review' AND row_version=?",
            (now, application_id, u["tenant_id"], u["id"], current_ver),
        )
        if upd.rowcount != 1:
            raise HTTPException(409, "Concurrent modification detected on application; reload and retry")
        _record_stage_transition(
            c, u["tenant_id"], application_id, application["pipeline_stage"], "withdrawn",
            u["id"], u["role"], "Application withdrawn by student.", "", now,
        )
        _cancel_open_schedules_for_application(
            c, u["tenant_id"], application_id, u["id"], "Application withdrawn by student", now
        )
        log_event(c, u["tenant_id"], u["id"], "application.withdrawn", {"application_id": application_id, "row_version": current_ver + 1})
    return {"id": application_id, "status": "withdrawn", "pipeline_stage": "withdrawn", "withdrawn_at": now, "row_version": current_ver + 1}


# ---------- Interview & Assessment Coordination ----------

@app.post("/api/applications/{application_id}/schedules", status_code=201)
def create_schedule(application_id: int, body: ScheduleCreateInput, u=Depends(principal)):
    role_check(u, "officer", "college_admin")
    sched_at = _validate_iso_datetime(body.scheduled_at)
    loc = _validate_location_or_link(body.location_or_link)
    now = utc_now()
    with connection() as c:
        app_row = c.execute(
            "SELECT id, user_id, job_id, pipeline_stage FROM applications WHERE id=? AND tenant_id=?",
            (application_id, u["tenant_id"]),
        ).fetchone()
        if not app_row:
            raise HTTPException(404, "Application not found")
        if app_row["pipeline_stage"] in ("rejected", "withdrawn", "offer_declined"):
            raise HTTPException(409, "Cannot schedule interviews or assessments on a closed application")
        cur = c.execute(
            """
            INSERT INTO placement_schedules(
                tenant_id, application_id, job_id, user_id, stage_type, scheduled_at,
                location_or_link, officer_id, notification_status, completion_status,
                notes, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'notified', 'scheduled', ?, ?, ?)
            """,
            (
                u["tenant_id"], application_id, app_row["job_id"], app_row["user_id"],
                body.stage_type, sched_at, loc, u["id"], body.notes.strip(), now, now,
            ),
        )
        sid = cur.lastrowid
        c.execute(
            "INSERT INTO schedule_history(tenant_id, schedule_id, event_type, previous_scheduled_at, new_scheduled_at, reason, actor_id, created_at) "
            "VALUES (?, ?, 'scheduled', NULL, ?, ?, ?, ?)",
            (u["tenant_id"], sid, sched_at, body.notes.strip() or "Initial schedule created", u["id"], now),
        )
        log_event(c, u["tenant_id"], u["id"], "schedule.created", {"schedule_id": sid, "application_id": application_id, "stage_type": body.stage_type})
    return {"id": sid, "application_id": application_id, "stage_type": body.stage_type, "scheduled_at": sched_at, "location_or_link": loc, "completion_status": "scheduled", "notification_status": "notified"}


@app.patch("/api/schedules/{schedule_id}")
def update_schedule(
    schedule_id: int,
    body: ScheduleUpdateInput,
    response: Response,
    if_match: str | None = Header(default=None, alias="If-Match"),
    u=Depends(principal),
):
    role_check(u, "officer", "college_admin")
    op = f"PATCH:/api/schedules/{schedule_id}"
    expected_ver = _resolve_expected_version(if_match, body.expected_version, operation=op, u=u)
    now = utc_now()
    try:
        with connection(immediate=True) as c:
            row = c.execute("SELECT * FROM placement_schedules WHERE id=? AND tenant_id=?", (schedule_id, u["tenant_id"])).fetchone()
            if not row:
                raise HTTPException(404, "Schedule not found")
            current_ver = int(row["row_version"] or 1)
            _enforce_version_match(
                expected_ver=expected_ver,
                current_ver=current_ver,
                resource_type="schedule",
                resource_id=schedule_id,
                operation=op,
                u=u,
            )
            if row["completion_status"] in ("completed", "cancelled"):
                raise HTTPException(409, f"Cannot modify a '{row['completion_status']}' schedule")

            reason_clean = body.reason.strip()
            prev_at = row["scheduled_at"]
            prev_status = row["completion_status"]
            new_at = prev_at
            new_loc = row["location_or_link"]
            new_notif = row["notification_status"]
            new_status = prev_status
            new_resched = int(row["reschedule_count"] or 0)
            cancel_reason = row["cancellation_reason"]

            new_outcome = row["interview_outcome"] or "pending"
            new_outcome_note = row["outcome_note"] or ""
            if body.action == "reschedule":
                if not body.scheduled_at or len(reason_clean) < 6:
                    raise HTTPException(422, "Rescheduling requires scheduled_at and a reason of at least 6 characters")
                new_at = _validate_iso_datetime(body.scheduled_at)
                if body.location_or_link:
                    new_loc = _validate_location_or_link(body.location_or_link)
                new_status = "rescheduled"
                new_notif = "notified"
                new_resched += 1
                ev_type = "rescheduled"
            elif body.action == "cancel":
                if len(reason_clean) < 6:
                    raise HTTPException(422, "Cancellation requires a reason of at least 6 characters")
                new_status = "cancelled"
                cancel_reason = reason_clean
                ev_type = "cancelled"
            else:
                new_status = "completed"
                ev_type = "completed"
                if body.interview_outcome is not None:
                    new_outcome = body.interview_outcome
                if body.outcome_note is not None:
                    new_outcome_note = body.outcome_note.strip()[:500]

            upd = c.execute(
                """
                UPDATE placement_schedules
                SET scheduled_at=?, location_or_link=?, notification_status=?, completion_status=?,
                    cancellation_reason=?, reschedule_count=?, interview_outcome=?, outcome_note=?,
                    updated_at=?, row_version=row_version+1
                WHERE id=? AND tenant_id=? AND completion_status=? AND row_version=?
                """,
                (
                    new_at, new_loc, new_notif, new_status, cancel_reason, new_resched,
                    new_outcome, new_outcome_note, now,
                    schedule_id, u["tenant_id"], prev_status, current_ver,
                ),
            )
            _assert_atomic_update(
                upd,
                precondition_supplied=expected_ver is not None,
                resource_type="schedule",
                resource_id=schedule_id,
            )
            new_ver = current_ver + 1
            hist_reason = reason_clean or (f"{ev_type} (outcome: {new_outcome})" if ev_type == "completed" and new_outcome != "pending" else ev_type)
            c.execute(
                "INSERT INTO schedule_history(tenant_id, schedule_id, event_type, previous_scheduled_at, new_scheduled_at, reason, actor_id, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (u["tenant_id"], schedule_id, ev_type, prev_at, new_at, hist_reason, u["id"], now),
            )
            log_event(
                c, u["tenant_id"], u["id"], "schedule.updated",
                {"schedule_id": schedule_id, "action": body.action, "completion_status": new_status, "interview_outcome": new_outcome, "row_version": new_ver},
            )
    except _ConcurrencyConflict as exc:
        _record_concurrency_conflict(
            u=u,
            operation=op,
            status_code=exc.status_code,
            failure_code=exc.failure_code,
            detail=exc.detail,
            resource_type=exc.resource_type,
            resource_id=exc.resource_id,
            expected_version=expected_ver,
        )
        raise HTTPException(exc.status_code, exc.detail)
    _set_etag(response, new_ver)
    return {
        "id": schedule_id,
        "completion_status": new_status,
        "scheduled_at": new_at,
        "reschedule_count": new_resched,
        "notification_status": new_notif,
        "interview_outcome": new_outcome,
        "outcome_note": new_outcome_note,
        "row_version": new_ver,
    }


@app.post("/api/schedules/{schedule_id}/acknowledge")
def acknowledge_schedule(schedule_id: int, u=Depends(principal)):
    role_check(u, "student")
    now = utc_now()
    with connection(immediate=True) as c:
        row = c.execute(
            "SELECT * FROM placement_schedules WHERE id=? AND tenant_id=? AND user_id=?",
            (schedule_id, u["tenant_id"], u["id"]),
        ).fetchone()
        if not row:
            raise HTTPException(404, "Schedule not found")
        current_ver = int(row["row_version"] or 1)
        upd = c.execute(
            "UPDATE placement_schedules SET notification_status='acknowledged', updated_at=?, row_version=row_version+1 "
            "WHERE id=? AND tenant_id=? AND row_version=?",
            (now, schedule_id, u["tenant_id"], current_ver),
        )
        if upd.rowcount != 1:
            raise HTTPException(409, "Concurrent schedule update detected; reload and retry")
        c.execute(
            "INSERT INTO schedule_history(tenant_id, schedule_id, event_type, previous_scheduled_at, new_scheduled_at, reason, actor_id, created_at) "
            "VALUES (?, ?, 'acknowledged', ?, ?, 'Student acknowledged schedule', ?, ?)",
            (u["tenant_id"], schedule_id, row["scheduled_at"], row["scheduled_at"], u["id"], now),
        )
        log_event(c, u["tenant_id"], u["id"], "schedule.acknowledged", {"schedule_id": schedule_id, "row_version": current_ver + 1})
    return {"id": schedule_id, "notification_status": "acknowledged", "row_version": current_ver + 1}


@app.get("/api/schedules")
def list_schedules(
    application_id: int | None = None,
    job_id: int | None = None,
    completion_status: str = "",
    u=Depends(principal),
):
    role_check(u, "student", "officer", "college_admin")
    where = ["s.tenant_id=?"]
    params: list = [u["tenant_id"]]
    if u["role"] == "student":
        where.append("s.user_id=?")
        params.append(u["id"])
    if application_id is not None:
        where.append("s.application_id=?")
        params.append(application_id)
    if job_id is not None:
        where.append("s.job_id=?")
        params.append(job_id)
    if completion_status.strip():
        where.append("s.completion_status=?")
        params.append(completion_status.strip().lower())
    with connection() as c:
        rows = [
            as_dict(r)
            for r in c.execute(
                f"SELECT s.*, j.company, j.title AS job_title, st.name AS student_name, off.name AS officer_name "
                f"FROM placement_schedules s "
                f"JOIN jobs j ON j.id=s.job_id AND j.tenant_id=s.tenant_id "
                f"JOIN users st ON st.id=s.user_id AND st.tenant_id=s.tenant_id "
                f"JOIN users off ON off.id=s.officer_id AND off.tenant_id=s.tenant_id "
                f"WHERE {' AND '.join(where)} ORDER BY s.scheduled_at ASC",
                params,
            )
        ]
        hist_map: dict[int, list[dict]] = {}
        if rows:
            sids = [r["id"] for r in rows]
            ph = ",".join("?" for _ in sids)
            for h in c.execute(
                f"SELECT * FROM schedule_history WHERE tenant_id=? AND schedule_id IN ({ph}) ORDER BY id ASC",
                [u["tenant_id"], *sids],
            ):
                hist_map.setdefault(h["schedule_id"], []).append(as_dict(h))
        for r in rows:
            r["history"] = hist_map.get(r["id"], [])
    return {"schedules": rows}


# ---------- Offer & Outcome Management ----------

@app.post("/api/applications/{application_id}/offer", status_code=201)
def issue_offer(
    application_id: int,
    body: OfferCreateInput,
    response: Response,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    u=Depends(principal),
):
    role_check(u, "officer", "college_admin")
    op = f"POST:/api/applications/{application_id}/offer"
    try:
        iss_d = datetime.strptime(body.issue_date, "%Y-%m-%d").date()
        dl_d = datetime.strptime(body.response_deadline, "%Y-%m-%d").date()
    except ValueError:
        raise HTTPException(422, "Invalid issue_date or response_deadline")
    if iss_d > dl_d:
        raise HTTPException(422, "issue_date must be on or before response_deadline")
    now = utc_now()
    with connection(immediate=True) as c:
        idem_clean, idem_hash, cached = _check_idempotency(
            c, u["tenant_id"], u["id"], op, idempotency_key,
            body.model_dump(),
        )
        if cached is not None:
            return cached
        app_row = c.execute(
            "SELECT a.*, j.opportunity_kind FROM applications a "
            "JOIN jobs j ON j.id=a.job_id AND j.tenant_id=a.tenant_id "
            "WHERE a.id=? AND a.tenant_id=?",
            (application_id, u["tenant_id"]),
        ).fetchone()
        if not app_row:
            raise HTTPException(404, "Application not found")
        if app_row["pipeline_stage"] not in ("shortlisted", "assessment", "interview", "final_selection"):
            raise HTTPException(409, f"Cannot issue an offer from stage '{app_row['pipeline_stage']}'")
        if c.execute("SELECT id FROM placement_offers WHERE tenant_id=? AND application_id=?", (u["tenant_id"], application_id)).fetchone():
            raise HTTPException(409, "An offer already exists for this application")
        opp_kind = app_row["opportunity_kind"] or "full_time"
        cur = c.execute(
            """
            INSERT INTO placement_offers(
                tenant_id, application_id, job_id, user_id, opportunity_kind,
                offer_status, issue_date, response_deadline, compensation_summary,
                outcome_status, created_at, updated_at, row_version
            ) VALUES (?, ?, ?, ?, ?, 'issued', ?, ?, ?, 'pending_response', ?, ?, 1)
            """,
            (
                u["tenant_id"], application_id, app_row["job_id"], app_row["user_id"], opp_kind,
                iss_d.isoformat(), dl_d.isoformat(), body.compensation_summary.strip(), now, now,
            ),
        )
        oid = cur.lastrowid
        c.execute(
            "UPDATE applications SET pipeline_stage='offer_issued', status='approved', reviewed_by=?, reviewed_at=?, row_version=row_version+1 WHERE id=? AND tenant_id=?",
            (u["id"], now, application_id, u["tenant_id"]),
        )
        _record_stage_transition(
            c, u["tenant_id"], application_id, app_row["pipeline_stage"], "offer_issued",
            u["id"], u["role"], "Official offer issued; awaiting student response.", "", now,
        )
        c.execute(
            "INSERT INTO offer_outcomes_audit(tenant_id, offer_id, event_type, previous_status, new_status, actor_id, reason, created_at) "
            "VALUES (?, ?, 'offer_issued', NULL, 'issued', ?, ?, ?)",
            (u["tenant_id"], oid, u["id"], f"Offer issued ({opp_kind}); deadline {dl_d.isoformat()}", now),
        )
        # Never store compensation_summary inside audit_events
        log_event(
            c, u["tenant_id"], u["id"], "offer.issued",
            {"offer_id": oid, "application_id": application_id, "opportunity_kind": opp_kind, "response_deadline": dl_d.isoformat()},
        )
        resp_body = {
            "id": oid,
            "application_id": application_id,
            "opportunity_kind": opp_kind,
            "offer_status": "issued",
            "outcome_status": "pending_response",
            "pipeline_stage": "offer_issued",
            "row_version": 1,
        }
        _save_idempotency(
            c, u["tenant_id"], u["id"], op,
            idem_clean, idem_hash, 201, resp_body,
        )
    _set_etag(response, 1)
    return resp_body


@app.post("/api/offers/{offer_id}/respond")
def respond_to_offer(
    offer_id: int,
    body: OfferRespondInput,
    response: Response,
    if_match: str | None = Header(default=None, alias="If-Match"),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    u=Depends(principal),
):
    role_check(u, "student")
    op = f"POST:/api/offers/{offer_id}/respond"
    expected_ver = _resolve_expected_version(if_match, body.expected_version, operation=op, u=u)
    now = utc_now()
    try:
        with connection(immediate=True) as c:
            idem_clean, idem_hash, cached = _check_idempotency(
                c, u["tenant_id"], u["id"], op, idempotency_key,
                body.model_dump(),
            )
            if cached is not None:
                return cached
            offer = c.execute(
                "SELECT * FROM placement_offers WHERE id=? AND tenant_id=? AND user_id=?",
                (offer_id, u["tenant_id"], u["id"]),
            ).fetchone()
            if not offer:
                raise HTTPException(404, "Offer not found")
            current_ver = int(offer["row_version"] or 1)
            _enforce_version_match(
                expected_ver=expected_ver,
                current_ver=current_ver,
                resource_type="offer",
                resource_id=offer_id,
                operation=op,
                u=u,
            )
            if offer["offer_status"] != "issued":
                raise HTTPException(409, f"Cannot respond to an offer in status '{offer['offer_status']}'")
            if body.decision == "accept":
                # M5-DEF-04: Reject acceptance after the configured response deadline.
                today_utc = datetime.now(timezone.utc).date().isoformat()
                if offer["response_deadline"] and today_utc > offer["response_deadline"]:
                    raise HTTPException(409, "Offer response deadline has passed")
                dup = c.execute(
                    "SELECT id FROM placement_offers WHERE tenant_id=? AND user_id=? AND opportunity_kind=? AND outcome_status='confirmed_placed'",
                    (u["tenant_id"], u["id"], offer["opportunity_kind"]),
                ).fetchone()
                if dup:
                    raise HTTPException(409, f"A confirmed '{offer['opportunity_kind']}' placement outcome already exists")
                new_offer_st = "accepted"
                new_outcome_st = "pending_officer_verification"
                new_stage = "offer_accepted"
                audit_ev = "student_accepted"
            else:
                new_offer_st = "declined"
                new_outcome_st = "declined"
                new_stage = "offer_declined"
                audit_ev = "student_declined"
            note_clean = body.note.strip()
            upd = c.execute(
                """
                UPDATE placement_offers
                SET offer_status=?, outcome_status=?, student_responded_at=?, student_response_note=?, updated_at=?, row_version=row_version+1
                WHERE id=? AND tenant_id=? AND user_id=? AND offer_status='issued' AND row_version=?
                """,
                (new_offer_st, new_outcome_st, now, note_clean, now, offer_id, u["tenant_id"], u["id"], current_ver),
            )
            _assert_atomic_update(
                upd,
                precondition_supplied=expected_ver is not None,
                resource_type="offer",
                resource_id=offer_id,
            )
            new_ver = current_ver + 1
            c.execute(
                "UPDATE applications SET pipeline_stage=?, row_version=row_version+1 WHERE id=? AND tenant_id=?",
                (new_stage, offer["application_id"], u["tenant_id"]),
            )
            _record_stage_transition(
                c, u["tenant_id"], offer["application_id"], "offer_issued", new_stage,
                u["id"], u["role"], f"Student {new_offer_st} offer.", "", now,
            )
            c.execute(
                "INSERT INTO offer_outcomes_audit(tenant_id, offer_id, event_type, previous_status, new_status, actor_id, reason, created_at) "
                "VALUES (?, ?, ?, 'issued', ?, ?, ?, ?)",
                (u["tenant_id"], offer_id, audit_ev, new_offer_st, u["id"], note_clean or audit_ev, now),
            )
            log_event(
                c, u["tenant_id"], u["id"], "offer.student_responded",
                {"offer_id": offer_id, "decision": body.decision, "row_version": new_ver},
            )
            resp_body = {
                "id": offer_id,
                "offer_status": new_offer_st,
                "outcome_status": new_outcome_st,
                "pipeline_stage": new_stage,
                "row_version": new_ver,
            }
            _save_idempotency(c, u["tenant_id"], u["id"], op, idem_clean, idem_hash, 200, resp_body)
    except _ConcurrencyConflict as exc:
        _record_concurrency_conflict(
            u=u,
            operation=op,
            status_code=exc.status_code,
            failure_code=exc.failure_code,
            detail=exc.detail,
            resource_type=exc.resource_type,
            resource_id=exc.resource_id,
            expected_version=expected_ver,
            current_version=exc.current_version,
        )
        raise HTTPException(exc.status_code, exc.detail)
    _set_etag(response, new_ver)
    return resp_body


@app.post("/api/offers/{offer_id}/verify-outcome")
def verify_offer_outcome(
    offer_id: int,
    body: OfferVerifyOutcomeInput,
    response: Response,
    if_match: str | None = Header(default=None, alias="If-Match"),
    u=Depends(principal),
):
    role_check(u, "officer", "college_admin")
    op = f"POST:/api/offers/{offer_id}/verify-outcome"
    expected_ver = _resolve_expected_version(if_match, body.expected_version, operation=op, u=u)
    now = utc_now()
    try:
        with connection(immediate=True) as c:
            offer = c.execute("SELECT * FROM placement_offers WHERE id=? AND tenant_id=?", (offer_id, u["tenant_id"])).fetchone()
            if not offer:
                raise HTTPException(404, "Offer not found")
            current_ver = int(offer["row_version"] or 1)
            _enforce_version_match(
                expected_ver=expected_ver,
                current_ver=current_ver,
                resource_type="offer",
                resource_id=offer_id,
                operation=op,
                u=u,
            )
            if offer["offer_status"] != "accepted" or offer["outcome_status"] != "pending_officer_verification":
                raise HTTPException(409, "Only accepted offers pending officer verification can be confirmed")
            dup = c.execute(
                "SELECT id FROM placement_offers WHERE tenant_id=? AND user_id=? AND opportunity_kind=? AND outcome_status='confirmed_placed' AND id<>?",
                (u["tenant_id"], offer["user_id"], offer["opportunity_kind"], offer_id),
            ).fetchone()
            if dup:
                raise HTTPException(409, f"Duplicate confirmed '{offer['opportunity_kind']}' placement outcome is prohibited")
            upd = c.execute(
                """
                UPDATE placement_offers
                SET outcome_status='confirmed_placed', officer_verified_by=?, officer_verified_at=?, updated_at=?, row_version=row_version+1
                WHERE id=? AND tenant_id=? AND offer_status='accepted' AND outcome_status='pending_officer_verification' AND row_version=?
                """,
                (u["id"], now, now, offer_id, u["tenant_id"], current_ver),
            )
            _assert_atomic_update(
                upd,
                precondition_supplied=expected_ver is not None,
                resource_type="offer",
                resource_id=offer_id,
            )
            new_ver = current_ver + 1
            c.execute(
                "INSERT INTO offer_outcomes_audit(tenant_id, offer_id, event_type, previous_status, new_status, actor_id, reason, created_at) "
                "VALUES (?, ?, 'officer_verified_outcome', 'pending_officer_verification', 'confirmed_placed', ?, ?, ?)",
                (u["tenant_id"], offer_id, u["id"], body.note.strip(), now),
            )
            log_event(
                c, u["tenant_id"], u["id"], "offer.outcome_verified",
                {"offer_id": offer_id, "opportunity_kind": offer["opportunity_kind"], "outcome_status": "confirmed_placed", "row_version": new_ver},
            )
    except _ConcurrencyConflict as exc:
        _record_concurrency_conflict(
            u=u,
            operation=op,
            status_code=exc.status_code,
            failure_code=exc.failure_code,
            detail=exc.detail,
            resource_type=exc.resource_type,
            resource_id=exc.resource_id,
            expected_version=expected_ver,
        )
        raise HTTPException(exc.status_code, exc.detail)
    _set_etag(response, new_ver)
    return {
        "id": offer_id,
        "outcome_status": "confirmed_placed",
        "officer_verified_by": u["id"],
        "officer_verified_at": now,
        "row_version": new_ver,
    }


@app.post("/api/offers/{offer_id}/correct")
def correct_offer(
    offer_id: int,
    body: OfferCorrectionInput,
    response: Response,
    if_match: str | None = Header(default=None, alias="If-Match"),
    u=Depends(principal),
):
    role_check(u, "officer", "college_admin")
    op = f"POST:/api/offers/{offer_id}/correct"
    expected_ver = _resolve_expected_version(if_match, body.expected_version, operation=op, u=u)
    now = utc_now()
    reason_clean = body.reason.strip()
    reason_sha256 = hashlib.sha256(reason_clean.encode("utf-8")).hexdigest()
    try:
        with connection(immediate=True) as c:
            offer = c.execute("SELECT * FROM placement_offers WHERE id=? AND tenant_id=?", (offer_id, u["tenant_id"])).fetchone()
            if not offer:
                raise HTTPException(404, "Offer not found")
            current_ver = int(offer["row_version"] or 1)
            _enforce_version_match(
                expected_ver=expected_ver,
                current_ver=current_ver,
                resource_type="offer",
                resource_id=offer_id,
                operation=op,
                u=u,
            )
            if offer["offer_status"] in ("withdrawn_by_officer", "superseded"):
                raise HTTPException(409, f"Offer is already in corrected state '{offer['offer_status']}'")
            prev_st = offer["offer_status"]
            upd = c.execute(
                "UPDATE placement_offers SET offer_status=?, outcome_status='cancelled', correction_reason=?, updated_at=?, row_version=row_version+1 "
                "WHERE id=? AND tenant_id=? AND offer_status=? AND row_version=?",
                (body.new_offer_status, reason_clean, now, offer_id, u["tenant_id"], prev_st, current_ver),
            )
            _assert_atomic_update(
                upd,
                precondition_supplied=expected_ver is not None,
                resource_type="offer",
                resource_id=offer_id,
            )
            new_ver = current_ver + 1
            c.execute(
                "INSERT INTO offer_outcomes_audit(tenant_id, offer_id, event_type, previous_status, new_status, actor_id, reason, created_at) "
                "VALUES (?, ?, 'officer_corrected', ?, ?, ?, ?, ?)",
                (u["tenant_id"], offer_id, prev_st, body.new_offer_status, u["id"], reason_clean, now),
            )
            # M5-DEF-04 / Batch 6: Keep application pipeline state synchronized when an officer withdraws or supersedes an offer.
            if body.new_offer_status in ("withdrawn_by_officer", "superseded"):
                app_row = c.execute(
                    "SELECT pipeline_stage FROM applications WHERE id=? AND tenant_id=?",
                    (offer["application_id"], u["tenant_id"]),
                ).fetchone()
                if app_row and app_row["pipeline_stage"] not in ("rejected", "withdrawn"):
                    if body.new_offer_status == "withdrawn_by_officer":
                        c.execute(
                            "UPDATE applications SET status='rejected', pipeline_stage='rejected', reviewed_by=?, reviewed_at=?, row_version=row_version+1 "
                            "WHERE id=? AND tenant_id=?",
                            (u["id"], now, offer["application_id"], u["tenant_id"]),
                        )
                        _record_stage_transition(
                            c, u["tenant_id"], offer["application_id"], app_row["pipeline_stage"], "rejected",
                            u["id"], u["role"], "Offer withdrawn by placement officer.", "", now,
                        )
                    else:
                        c.execute(
                            "UPDATE applications SET status='approved', pipeline_stage='final_selection', reviewed_by=?, reviewed_at=?, row_version=row_version+1 "
                            "WHERE id=? AND tenant_id=?",
                            (u["id"], now, offer["application_id"], u["tenant_id"]),
                        )
                        _record_stage_transition(
                            c, u["tenant_id"], offer["application_id"], app_row["pipeline_stage"], "final_selection",
                            u["id"], u["role"], "Prior offer superseded by placement officer; application returned to final selection.", "", now,
                        )
            log_event(
                c, u["tenant_id"], u["id"], "offer.corrected",
                {
                    "offer_id": offer_id,
                    "previous_status": prev_st,
                    "new_offer_status": body.new_offer_status,
                    "row_version": new_ver,
                    "reason_sha256": reason_sha256,
                },
            )
    except _ConcurrencyConflict as exc:
        _record_concurrency_conflict(
            u=u,
            operation=op,
            status_code=exc.status_code,
            failure_code=exc.failure_code,
            detail=exc.detail,
            resource_type=exc.resource_type,
            resource_id=exc.resource_id,
            expected_version=expected_ver,
        )
        raise HTTPException(exc.status_code, exc.detail)
    _set_etag(response, new_ver)
    return {
        "id": offer_id,
        "offer_status": body.new_offer_status,
        "outcome_status": "cancelled",
        "row_version": new_ver,
    }


@app.get("/api/offers")
def list_offers(u=Depends(principal)):
    role_check(u, "student", "officer", "college_admin")
    where = ["o.tenant_id=?"]
    params: list = [u["tenant_id"]]
    if u["role"] == "student":
        where.append("o.user_id=?")
        params.append(u["id"])
    with connection() as c:
        rows = [
            as_dict(r)
            for r in c.execute(
                f"SELECT o.*, j.company, j.title AS job_title, st.name AS student_name "
                f"FROM placement_offers o "
                f"JOIN jobs j ON j.id=o.job_id AND j.tenant_id=o.tenant_id "
                f"JOIN users st ON st.id=o.user_id AND st.tenant_id=o.tenant_id "
                f"WHERE {' AND '.join(where)} ORDER BY o.id DESC",
                params,
            )
        ]
        aud_map: dict[int, list[dict]] = {}
        if rows:
            oids = [r["id"] for r in rows]
            ph = ",".join("?" for _ in oids)
            for a in c.execute(
                f"SELECT * FROM offer_outcomes_audit WHERE tenant_id=? AND offer_id IN ({ph}) ORDER BY id ASC",
                [u["tenant_id"], *oids],
            ):
                aud_map.setdefault(a["offer_id"], []).append(as_dict(a))
        for r in rows:
            r["audit_history"] = aud_map.get(r["id"], [])
    return {"offers": rows}


@app.get("/api/officer/operations")
def officer_operations_dashboard(u=Depends(principal)):
    role_check(u, "officer", "college_admin")
    today_utc = datetime.now(timezone.utc).date().isoformat()
    with connection() as c:
        active_drives = c.execute(
            "SELECT COUNT(*) AS n FROM jobs WHERE tenant_id=? AND state IN ('upcoming','open')",
            (u["tenant_id"],),
        ).fetchone()["n"]
        upcoming_deadlines = [
            as_dict(r)
            for r in c.execute(
                "SELECT id, company, title, state, date_text, application_close_date "
                "FROM jobs WHERE tenant_id=? AND state IN ('upcoming','open') AND date_text >= ? "
                "ORDER BY COALESCE(application_close_date, date_text) ASC LIMIT 6",
                (u["tenant_id"], today_utc),
            )
        ]
        stage_counts = {st: 0 for st in _PIPELINE_STAGES}
        app_rows = c.execute(
            "SELECT a.id, a.user_id, a.status, a.pipeline_stage, a.rule_snapshot, "
            "us.is_active, us.erased_at "
            "FROM applications a JOIN users us ON us.id=a.user_id AND us.tenant_id=a.tenant_id "
            "WHERE a.tenant_id=?",
            (u["tenant_id"],),
        ).fetchall()
        drift_count = 0
        awaiting_action = 0
        for r in app_rows:
            st = r["pipeline_stage"] or "application_submitted"
            stage_counts[st] = stage_counts.get(st, 0) + 1
            if st in ("application_submitted", "officer_screening"):
                awaiting_action += 1
            # M5-DEF-05: Check live eligibility drift across all active pre-outcome stages.
            if r["status"] not in ("rejected", "withdrawn") and st not in ("offer_accepted", "offer_declined", "rejected", "withdrawn"):
                snap = _parse_json_safe(r["rule_snapshot"], {})
                snap_job = {
                    "required_skills": snap.get("required_skills", []),
                    "min_cgpa": snap.get("cgpa_rule", 0),
                    "max_backlogs": snap.get("backlog_rule", 0),
                    "rule_version": snap.get("rule_version", 1),
                    "allowed_branches": snap.get("allowed_branches", []),
                    "allowed_graduation_years": snap.get("allowed_graduation_years", []),
                    "required_skill_levels": snap.get("required_skill_levels", {}),
                }
                if r["is_active"] and r["erased_at"] is None:
                    if not eligibility(c, u, r["user_id"], snap_job)["eligible"]:
                        drift_count += 1
                else:
                    drift_count += 1

        schedules_coord = c.execute(
            "SELECT COUNT(*) AS n FROM placement_schedules WHERE tenant_id=? AND completion_status IN ('scheduled','rescheduled')",
            (u["tenant_id"],),
        ).fetchone()["n"]
        offers_awaiting_resp = c.execute(
            "SELECT COUNT(*) AS n FROM placement_offers WHERE tenant_id=? AND offer_status='issued'",
            (u["tenant_id"],),
        ).fetchone()["n"]
        offers_pending_ver = c.execute(
            "SELECT COUNT(*) AS n FROM placement_offers WHERE tenant_id=? AND outcome_status='pending_officer_verification'",
            (u["tenant_id"],),
        ).fetchone()["n"]
        confirmed_ft = c.execute(
            "SELECT COUNT(*) AS n FROM placement_offers WHERE tenant_id=? AND outcome_status='confirmed_placed' AND opportunity_kind='full_time'",
            (u["tenant_id"],),
        ).fetchone()["n"]
        confirmed_int = c.execute(
            "SELECT COUNT(*) AS n FROM placement_offers WHERE tenant_id=? AND outcome_status='confirmed_placed' AND opportunity_kind='internship'",
            (u["tenant_id"],),
        ).fetchone()["n"]
        unverified_acad = c.execute(
            "SELECT COUNT(*) AS n FROM users WHERE tenant_id=? AND role='student' AND is_active=TRUE AND erased_at IS NULL AND academic_verified=FALSE",
            (u["tenant_id"],),
        ).fetchone()["n"]
        open_appeals = c.execute(
            "SELECT COUNT(*) AS n FROM appeals WHERE tenant_id=? AND state='open'",
            (u["tenant_id"],),
        ).fetchone()["n"]

    return {
        "active_drives": active_drives,
        "upcoming_deadlines": upcoming_deadlines,
        "stage_counts": stage_counts,
        "students_awaiting_action": awaiting_action,
        "open_appeals": open_appeals,
        "schedules_requiring_coordination": schedules_coord,
        "offers_awaiting_response": offers_awaiting_resp,
        "offers_pending_verification": offers_pending_ver,
        "confirmed_outcomes": {
            "total": confirmed_ft + confirmed_int,
            "full_time": confirmed_ft,
            "internship": confirmed_int,
        },
        "eligibility_drift_count": drift_count,
        "unverified_academics_count": unverified_acad,
    }


@app.get("/api/me/placement-dashboard")
def my_placement_dashboard(u=Depends(principal)):
    role_check(u, "student")
    with connection() as c:
        apps_raw = c.execute(
            "SELECT a.*, j.company, j.title, j.state AS job_state, j.opportunity_kind, j.rule_version AS current_rule_version "
            "FROM applications a JOIN jobs j ON j.id=a.job_id AND j.tenant_id=a.tenant_id "
            "WHERE a.tenant_id=? AND a.user_id=? ORDER BY a.id DESC",
            (u["tenant_id"], u["id"]),
        ).fetchall()
        apps_out = []
        for r in apps_raw:
            d = _strip_private_app_fields(as_dict(r), "student")
            d["rule_snapshot"] = _parse_json_safe(d.get("rule_snapshot"), {})
            d["student_competency_snapshot"] = _parse_json_safe(d.get("student_competency_snapshot"), {})
            live_job = get_job(c, u, r["job_id"])
            live_e = eligibility(c, u, u["id"], live_job)
            d["current_eligibility"] = live_e
            d["drift_detected"] = (d["rule_snapshot"].get("eligible") is True) and (not live_e["eligible"])
            hist_rows = c.execute(
                "SELECT id, from_stage, to_stage, actor_role, student_visible_note, created_at "
                "FROM application_stage_transitions WHERE tenant_id=? AND application_id=? ORDER BY id ASC",
                (u["tenant_id"], r["id"]),
            ).fetchall()
            d["stage_history"] = [as_dict(hr) for hr in hist_rows]
            apps_out.append(d)

        scheds = list_schedules(u=u)["schedules"]
        offers = list_offers(u=u)["offers"]
        timeline = my_placement_timeline(u=u)["events"]

    return {
        "applications": apps_out,
        "schedules": scheds,
        "offers": offers,
        "timeline": timeline,
    }


@app.get("/api/appeals")
def appeals(u=Depends(principal)):
    role_check(u, "officer", "college_admin", "student")
    with connection() as c:
        q = (
            "SELECT a.*, j.company, j.title AS job_title, us.name AS student_name "
            "FROM appeals a "
            "JOIN jobs j ON j.id=a.job_id AND j.tenant_id=a.tenant_id "
            "JOIN users us ON us.id=a.user_id AND us.tenant_id=a.tenant_id "
            "WHERE a.tenant_id=?"
        )
        params: list = [u["tenant_id"]]
        if u["role"] == "student":
            q += " AND a.user_id=?"
            params.append(u["id"])
        q += " ORDER BY a.id DESC"
        return [as_dict(r) for r in c.execute(q, params)]


@app.post("/api/appeals/{appeal_id}/decision")
def appeal_decision(
    appeal_id: int,
    body: AppealDecisionInput,
    response: Response,
    if_match: str | None = Header(default=None, alias="If-Match"),
    u=Depends(principal),
):
    role_check(u, "officer", "college_admin")
    op = f"POST:/api/appeals/{appeal_id}/decision"
    expected_ver = _resolve_expected_version(if_match, body.expected_version, operation=op, u=u)
    now = utc_now()
    try:
        with connection(immediate=True) as c:
            ap = c.execute("SELECT * FROM appeals WHERE id=? AND tenant_id=?", (appeal_id, u["tenant_id"])).fetchone()
            if not ap:
                raise HTTPException(404, "Appeal not found")
            current_ver = int(ap["row_version"] or 1)
            _enforce_version_match(
                expected_ver=expected_ver,
                current_ver=current_ver,
                resource_type="appeal",
                resource_id=appeal_id,
                operation=op,
                u=u,
            )
            if ap["state"] != "open":
                raise HTTPException(409, "Appeal already reviewed")
            note_clean = body.note.strip()
            note_sha256 = hashlib.sha256(note_clean.encode("utf-8")).hexdigest()
            upd = c.execute(
                "UPDATE appeals SET state=?, reviewed_by=?, reviewed_at=?, review_note=?, row_version=row_version+1 "
                "WHERE id=? AND tenant_id=? AND state='open' AND row_version=?",
                (body.state, u["id"], now, note_clean, appeal_id, u["tenant_id"], current_ver),
            )
            _assert_atomic_update(
                upd,
                precondition_supplied=expected_ver is not None,
                resource_type="appeal",
                resource_id=appeal_id,
            )
            new_ver = current_ver + 1
            log_event(
                c,
                u["tenant_id"],
                u["id"],
                "appeal.review",
                {
                    "appeal_id": appeal_id,
                    "decision": body.state,
                    "row_version": new_ver,
                    "note_sha256": note_sha256,
                    "note_len": len(note_clean),
                },
            )
    except _ConcurrencyConflict as exc:
        _record_concurrency_conflict(
            u=u,
            operation=op,
            status_code=exc.status_code,
            failure_code=exc.failure_code,
            detail=exc.detail,
            resource_type=exc.resource_type,
            resource_id=exc.resource_id,
            expected_version=expected_ver,
        )
        raise HTTPException(exc.status_code, exc.detail)
    _set_etag(response, new_ver)
    return {
        "status": body.state,
        "row_version": new_ver,
        "notice": "Appeal handling does not automatically override eligibility or approve an application",
    }


# ---------- Recruiter ----------

@app.get("/api/recruiter/candidates")
def candidates(
    skill: str = "",
    branch: str = "",
    graduation_year: int | None = None,
    u=Depends(principal),
):
    role_check(u, "recruiter")
    req_skills = [s.strip().casefold() for s in skill.split(",") if s.strip()]
    br_filter = branch.strip().casefold()
    with connection() as c:
        out = []
        for r in c.execute(
            "SELECT id, name, branch FROM users "
            "WHERE tenant_id=? AND role='student' AND share_with_recruiters=TRUE AND is_active=TRUE AND erased_at IS NULL "
            "ORDER BY name",
            (u["tenant_id"],),
        ):
            if br_filter and br_filter not in (r["branch"] or "").casefold():
                continue
            details = _get_student_profile_details(c, r["id"], u["tenant_id"])
            if graduation_year is not None and details["graduation_year"] != graduation_year:
                continue
            skills, evidences = get_profile(c, r["id"], u["tenant_id"])
            ev_by_id = {e["id"]: e for e in evidences}
            verified = []
            for s in skills:
                if s["state"] != "verified":
                    continue
                methods = sorted({
                    ev_by_id[eid]["verification_method"]
                    for eid in s["evidence_ids"]
                    if eid in ev_by_id and ev_by_id[eid]["status"] == "verified" and ev_by_id[eid]["verification_method"]
                })
                verified.append({
                "name": s["name"],
                "state": "verified",
                "expires_at": s["expires_at"],
                "verification_methods": methods,
                "evidence_count": len([
                    eid for eid in s["evidence_ids"]
                    if eid in ev_by_id and ev_by_id[eid]["status"] == "verified"
                ]),
            })
            verified_names = {s["name"].strip().casefold() for s in verified}
            if req_skills and not all(rs in verified_names for rs in req_skills):
                continue
            out.append(
                {
                    "id": r["id"],
                    "name": r["name"],
                    "branch": r["branch"],
                    "graduation_year": details["graduation_year"],
                    "headline": details["headline"],
                    "portfolio_url": details["portfolio_url"],
                    "verified_skills": verified,
                    "why_matched": "Only independently reviewed, unexpired skills are presented; no inferred ranking.",
                }
            )
    return out


@app.get("/api/recruiter/candidates/{student_id}")
def candidate_dossier(student_id: int, u=Depends(principal)):
    role_check(u, "recruiter")
    with connection() as c:
        r = c.execute(
            "SELECT id, name, branch FROM users "
            "WHERE id=? AND tenant_id=? AND role='student' AND share_with_recruiters=TRUE AND is_active=TRUE AND erased_at IS NULL",
            (student_id, u["tenant_id"]),
        ).fetchone()
        if not r:
            raise HTTPException(404, "Candidate not found")
        details = _get_student_profile_details(c, r["id"], u["tenant_id"])
        skills, evidences = get_profile(c, r["id"], u["tenant_id"])
        ev_by_id = {e["id"]: e for e in evidences}
        verified = []
        for s in skills:
            if s["state"] != "verified":
                continue
            methods = sorted({
                ev_by_id[eid]["verification_method"]
                for eid in s["evidence_ids"]
                if eid in ev_by_id and ev_by_id[eid]["status"] == "verified" and ev_by_id[eid]["verification_method"]
            })
            verified.append({
                "name": s["name"],
                "state": "verified",
                "expires_at": s["expires_at"],
                "verification_methods": methods,
                "evidence_count": len([eid for eid in s["evidence_ids"] if eid in ev_by_id and ev_by_id[eid]["status"] == "verified"]),
            })
    return {
        "id": r["id"],
        "name": r["name"],
        "branch": r["branch"],
        "graduation_year": details["graduation_year"],
        "headline": details["headline"],
        "bio": details["bio"],
        "portfolio_url": details["portfolio_url"],
        "target_roles": details["target_roles"],
        "verified_skills": verified,
        "disclaimer": "Consent-gated verified profile only. Private academic metrics (CGPA/backlogs), email, unverified claims, and expired skills are excluded.",
    }


# ---------- College Admin User Provisioning ----------

@app.get("/api/college/users")
def list_college_users(u=Depends(principal)):
    role_check(u, "college_admin")
    with connection() as c:
        rows = c.execute(
            "SELECT id, tenant_id, name, email, role, branch, cgpa, backlogs, academic_verified, academic_verified_at, is_active, created_at, erased_at "
            "FROM users WHERE tenant_id=? ORDER BY role, name",
            (u["tenant_id"],),
        ).fetchall()
    return [as_dict(r) for r in rows]


@app.post("/api/college/users", status_code=201)
def provision_college_user(body: ProvisionUserInput, u=Depends(principal)):
    role_check(u, "college_admin")
    email = body.email.strip().lower()
    if not _EMAIL_RE.match(email):
        raise HTTPException(422, "Invalid email address")
    pw_errors = validate_password_strength(body.password)
    if pw_errors:
        raise HTTPException(422, " ".join(pw_errors))
    now = utc_now()
    if body.role == "student":
        cgpa_val = body.cgpa
        backlogs_val = body.backlogs
        acad_ver = bool(body.academic_verified is True or (body.academic_verified is None and cgpa_val is not None and backlogs_val is not None))
        acad_ver_by = u["id"] if acad_ver else None
        acad_ver_at = now if acad_ver else None
    else:
        cgpa_val = 0
        backlogs_val = 0
        acad_ver = False
        acad_ver_by = None
        acad_ver_at = None
    cfg = load_settings()
    with connection() as c:
        if is_postgres(cfg):
            exists_flag = bool(c.execute("SELECT skillgraph.check_email_exists(?) AS f", (email,)).fetchone()["f"])
        else:
            exists_flag = bool(c.execute("SELECT id FROM users WHERE email=?", (email,)).fetchone())
        if exists_flag:
            raise HTTPException(409, "An account with this email already exists")
        cur = c.execute(
            """
            INSERT INTO users(
                tenant_id, name, email, password_hash, role, branch, cgpa, backlogs,
                academic_verified, academic_verified_by, academic_verified_at,
                github_consent, share_with_recruiters, is_active, created_at, updated_at, password_changed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, FALSE, FALSE, TRUE, ?, ?, ?)
            """,
            (
                u["tenant_id"],
                body.name.strip(),
                email,
                pw_hash(body.password),
                body.role,
                body.branch.strip(),
                cgpa_val,
                backlogs_val,
                acad_ver,
                acad_ver_by,
                acad_ver_at,
                now,
                now,
                now,
            ),
        )
        log_event(c, u["tenant_id"], u["id"], "college.user_provisioned", {"new_user_id": cur.lastrowid, "role": body.role, "academic_verified": bool(acad_ver)})
    return {"id": cur.lastrowid, "email": email, "role": body.role, "tenant_id": u["tenant_id"], "academic_verified": bool(acad_ver)}


@app.post("/api/college/students/{student_id}/verify-academics")
def verify_student_academics(student_id: int, body: VerifyAcademicsInput, u=Depends(principal)):
    role_check(u, "officer", "college_admin")
    now = utc_now()
    note_clean = body.note.strip()
    note_sha256 = hashlib.sha256(note_clean.encode("utf-8")).hexdigest()
    with connection() as c:
        target = c.execute(
            "SELECT id, name FROM users WHERE id=? AND tenant_id=? AND role='student' AND is_active=TRUE AND erased_at IS NULL",
            (student_id, u["tenant_id"]),
        ).fetchone()
        if not target:
            raise HTTPException(404, "Student not found")
        c.execute(
            """
            UPDATE users
            SET branch=?, cgpa=?, backlogs=?, academic_verified=TRUE,
                academic_verified_by=?, academic_verified_at=?, updated_at=?
            WHERE id=? AND tenant_id=?
            """,
            (body.branch.strip(), body.cgpa, body.backlogs, u["id"], now, now, student_id, u["tenant_id"]),
        )
        log_event(
            c,
            u["tenant_id"],
            u["id"],
            "student.academics_verified",
            {
                "student_id": student_id,
                "cgpa": body.cgpa,
                "backlogs": body.backlogs,
                "note_sha256": note_sha256,
                "note_len": len(note_clean),
            },
        )
        eligibility_updates = _recalculate_for_student(
            c,
            u["tenant_id"],
            student_id,
            u["id"],
            trigger_event="academics_verified",
            trigger_ref_id=student_id,
            record_unchanged=True,
        )
    return {
        "id": student_id,
        "name": target["name"],
        "branch": body.branch.strip(),
        "cgpa": body.cgpa,
        "backlogs": body.backlogs,
        "academic_verified": True,
        "academic_verified_by": u["id"],
        "academic_verified_at": now,
        "eligibility_updates": eligibility_updates,
    }


@app.get("/api/officer/applications/overview")
def officer_applications_overview(
    job_id: int | None = None,
    status: str = "",
    u=Depends(principal),
):
    role_check(u, "officer", "college_admin")
    status_f = status.strip().lower()
    with connection() as c:
        drives = [
            as_dict(r)
            for r in c.execute(
                "SELECT id, company, title, state, rule_version FROM jobs WHERE tenant_id=? ORDER BY date_text",
                (u["tenant_id"],),
            )
        ]

        all_app_rows = c.execute(
            "SELECT a.*, j.company, j.title, j.state AS job_state, j.rule_version AS current_rule_version, "
            "us.name AS student_name, us.academic_verified, us.is_active AS student_active, us.erased_at AS student_erased_at "
            "FROM applications a "
            "JOIN jobs j ON j.id=a.job_id AND j.tenant_id=a.tenant_id "
            "JOIN users us ON us.id=a.user_id AND us.tenant_id=a.tenant_id "
            "WHERE a.tenant_id=? ORDER BY a.id DESC",
            (u["tenant_id"],),
        ).fetchall()

        summary = {
            "pending_applications": 0,
            "approved_applications": 0,
            "rejected_applications": 0,
            "withdrawn_applications": 0,
            "open_appeals": 0,
            "unverified_students": 0,
        }
        apps_out = []
        for r in all_app_rows:
            st = r["status"]
            if st == "pending_officer_review":
                summary["pending_applications"] += 1
            elif st == "approved":
                summary["approved_applications"] += 1
            elif st == "rejected":
                summary["rejected_applications"] += 1
            elif st == "withdrawn":
                summary["withdrawn_applications"] += 1

            if job_id is not None and r["job_id"] != job_id:
                continue
            if status_f and st != status_f:
                continue

            snap = _parse_json_safe(r["rule_snapshot"], {})
            snap_job = {
                "required_skills": snap.get("required_skills", []),
                "min_cgpa": snap.get("cgpa_rule", 0),
                "max_backlogs": snap.get("backlog_rule", 0),
                "rule_version": snap.get("rule_version", 1),
                "allowed_branches": snap.get("allowed_branches", []),
                "allowed_graduation_years": snap.get("allowed_graduation_years", []),
                "required_skill_levels": snap.get("required_skill_levels", {}),
            }
            if r["student_active"] and r["student_erased_at"] is None:
                live = eligibility(c, u, r["user_id"], snap_job)
                live_eligible = live["eligible"]
                live_status = live["status"]
                drift_reasons = live["reasons"]
            else:
                live_eligible = False
                live_status = "ineligible"
                drift_reasons = ["Student account inactive or erased"]

            scheds_for_app = [
                as_dict(sr)
                for sr in c.execute(
                    "SELECT * FROM placement_schedules WHERE tenant_id=? AND application_id=? ORDER BY scheduled_at ASC",
                    (u["tenant_id"], r["id"]),
                )
            ]
            offer_row = c.execute(
                "SELECT * FROM placement_offers WHERE tenant_id=? AND application_id=?",
                (u["tenant_id"], r["id"]),
            ).fetchone()
            stage_hist_rows = [
                as_dict(hr)
                for hr in c.execute(
                    "SELECT t.*, a2.name AS actor_name FROM application_stage_transitions t "
                    "JOIN users a2 ON a2.id=t.actor_id AND a2.tenant_id=t.tenant_id "
                    "WHERE t.tenant_id=? AND t.application_id=? ORDER BY t.id ASC",
                    (u["tenant_id"], r["id"]),
                )
            ]

            apps_out.append({
                "id": r["id"],
                "user_id": r["user_id"],
                "student_name": r["student_name"],
                "job_id": r["job_id"],
                "company": r["company"],
                "title": r["title"],
                "job_state": r["job_state"],
                "status": st,
                "pipeline_stage": r["pipeline_stage"] or "application_submitted",
                "row_version": int(r["row_version"] or 1),
                "internal_notes": r["internal_notes"] or "",
                "reason": r["reason"],
                "applied_at": r["applied_at"],
                "snapshot_immutable_at": r["snapshot_immutable_at"],
                "withdrawn_at": r["withdrawn_at"],
                "reviewed_at": r["reviewed_at"],
                "rule_snapshot": snap,
                "student_competency_snapshot": _parse_json_safe(r["student_competency_snapshot"], {}),
                "snapshot_rule_version": snap.get("rule_version", 1),
                "current_rule_version": r["current_rule_version"],
                "academic_verified": bool(r["academic_verified"]),
                "live_eligible": live_eligible,
                "live_status": live_status,
                "eligibility_drift": (
                    st not in ("rejected", "withdrawn")
                    and (r["pipeline_stage"] or "application_submitted") not in ("offer_accepted", "offer_declined", "rejected", "withdrawn")
                    and (not live_eligible)
                ),
                "drift_reasons": drift_reasons if not live_eligible else [],
                "schedules": scheds_for_app,
                "offer": as_dict(offer_row) if offer_row else None,
                "stage_history": stage_hist_rows,
            })

        appeal_rows = c.execute(
            "SELECT a.*, j.company, j.title AS job_title, j.state AS job_state, "
            "us.name AS student_name, us.academic_verified "
            "FROM appeals a "
            "JOIN jobs j ON j.id=a.job_id AND j.tenant_id=a.tenant_id "
            "JOIN users us ON us.id=a.user_id AND us.tenant_id=a.tenant_id "
            "WHERE a.tenant_id=? ORDER BY a.id DESC",
            (u["tenant_id"],),
        ).fetchall()
        appeals_out = []
        for a in appeal_rows:
            if a["state"] == "open":
                summary["open_appeals"] += 1
            if job_id is not None and a["job_id"] != job_id:
                continue
            d = as_dict(a)
            d["academic_verified"] = bool(a["academic_verified"])
            appeals_out.append(d)

        unverified_rows = c.execute(
            "SELECT id, name, email, branch, cgpa, backlogs, created_at "
            "FROM users WHERE tenant_id=? AND role='student' AND is_active=TRUE AND erased_at IS NULL AND academic_verified=FALSE "
            "ORDER BY created_at DESC",
            (u["tenant_id"],),
        ).fetchall()
        summary["unverified_students"] = len(unverified_rows)

    return {
        "summary": summary,
        "drives": drives,
        "applications": apps_out,
        "appeals": appeals_out,
        "unverified_students": [as_dict(r) for r in unverified_rows],
    }


@app.patch("/api/college/users/{user_id}")
def update_college_user(user_id: int, body: UpdateCollegeUserInput, u=Depends(principal)):
    role_check(u, "college_admin")
    now = utc_now()
    with connection() as c:
        target = c.execute(
            "SELECT * FROM users WHERE id=? AND tenant_id=?",
            (user_id, u["tenant_id"]),
        ).fetchone()
        if not target or target["role"] == "platform_admin":
            raise HTTPException(404, "User not found")
        new_active = bool(body.is_active) if body.is_active is not None else bool(target["is_active"])
        new_branch = body.branch.strip() if body.branch is not None else target["branch"]
        new_cgpa = body.cgpa if (body.cgpa is not None and target["role"] == "student") else target["cgpa"]
        new_backlogs = body.backlogs if (body.backlogs is not None and target["role"] == "student") else target["backlogs"]
        acad_ver = bool(target["academic_verified"])
        acad_ver_by = target["academic_verified_by"]
        acad_ver_at = target["academic_verified_at"]
        if (
            target["role"] == "student"
            and (body.cgpa is not None or body.backlogs is not None)
            and new_cgpa is not None
            and new_backlogs is not None
        ):
            acad_ver = True
            acad_ver_by = u["id"]
            acad_ver_at = now
        c.execute(
            "UPDATE users SET is_active=?, branch=?, cgpa=?, backlogs=?, academic_verified=?, academic_verified_by=?, academic_verified_at=?, updated_at=? "
            "WHERE id=? AND tenant_id=?",
            (new_active, new_branch, new_cgpa, new_backlogs, acad_ver, acad_ver_by, acad_ver_at, now, user_id, u["tenant_id"]),
        )
        if body.is_active is False:
            c.execute("UPDATE sessions SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL", (now, user_id))
        if target["role"] == "student" and (body.branch is not None or body.cgpa is not None or body.backlogs is not None):
            _recalculate_for_student(
                c,
                u["tenant_id"],
                user_id,
                actor_id=u["id"],
                trigger_event="academics_verified",
            )
        log_event(
            c,
            u["tenant_id"],
            u["id"],
            "college.user_updated",
            {"target_user_id": user_id, "is_active": bool(new_active), "academic_verified": bool(acad_ver)},
        )
    return {
        "id": user_id,
        "is_active": bool(new_active),
        "branch": new_branch,
        "cgpa": new_cgpa,
        "backlogs": new_backlogs,
        "academic_verified": bool(acad_ver),
    }


# ---------- Analytics & Audit ----------

@app.get("/api/analytics")
def analytics(u=Depends(principal)):
    role_check(u, "officer", "college_admin")
    with connection() as c:
        all_students = [
            as_dict(r)
            for r in c.execute(
                "SELECT id, name, branch FROM users WHERE tenant_id=? AND role='student' AND is_active=TRUE AND erased_at IS NULL",
                (u["tenant_id"],),
            )
        ]
        coverage: dict[str, dict[str, object]] = {}
        verified_count = 0
        for st in all_students:
            s, _ = get_profile(c, st["id"], u["tenant_id"])
            for x in s:
                k = x["name"].strip().casefold()
                item = coverage.setdefault(k, {"skill": x["name"], "claimed_ids": set(), "verified_ids": set()})
                item["claimed_ids"].add(st["id"])
                if x["state"] == "verified":
                    item["verified_ids"].add(st["id"])
                    verified_count += 1
        applications_count = c.execute(
            "SELECT COUNT(*) AS n FROM applications WHERE tenant_id=?", (u["tenant_id"],)
        ).fetchone()["n"]
        approvals = c.execute(
            "SELECT COUNT(*) AS n FROM applications WHERE tenant_id=? AND status='approved'",
            (u["tenant_id"],),
        ).fetchone()["n"]
        return {
            "students": len(all_students),
            "evidence_verified": verified_count,
            "applications": applications_count,
            "approved_applications": approvals,
            "skill_coverage": [
                {
                    "skill": v["skill"],
                    "claimed_or_evidenced": len(v["claimed_ids"]),
                    "verified": len(v["verified_ids"]),
                }
                for _, v in sorted(coverage.items())
            ],
            "limitations": [
                "No job market feed",
                "No predictive placement model",
                "No autonomous AI agent inference active",
                "No demographic fairness inference without representative data",
            ],
        }


@app.get("/api/market/skill-demand")
def college_skill_demand(u=Depends(principal)):
    role_check(u, "officer", "college_admin")
    with connection() as c:
        jobs_list = [get_job(c, u, j["id"]) for j in c.execute("SELECT id FROM jobs WHERE tenant_id=?", (u["tenant_id"],))]
        students_list = [
            r["id"]
            for r in c.execute(
                "SELECT id FROM users WHERE tenant_id=? AND role='student' AND is_active=TRUE AND erased_at IS NULL",
                (u["tenant_id"],),
            )
        ]
        demand: dict[str, dict] = {}
        for j in jobs_list:
            for skill in j["required_skills"]:
                k = skill.strip().casefold()
                demand.setdefault(k, {"skill": skill, "drives": 0, "verified_ids": set()})["drives"] += 1
        for sid in students_list:
            skills, _ = get_profile(c, sid, u["tenant_id"])
            for s in skills:
                k = s["name"].strip().casefold()
                if s["state"] == "verified" and k in demand:
                    demand[k]["verified_ids"].add(sid)
    return {
        "source": "Current college drive requirements only; not live labour-market demand",
        "students": len(students_list),
        "drives": len(jobs_list),
        "items": sorted(
            [
                {"skill": v["skill"], "drives": v["drives"], "verified_students": len(v["verified_ids"])}
                for v in demand.values()
            ],
            key=lambda x: (-x["drives"], x["skill"]),
        ),
    }


@app.get("/api/audit/verify")
def audit_verify(u=Depends(principal)):
    role_check(u, "officer", "college_admin")
    with connection() as c:
        return _verify_tenant_audit(c, u["tenant_id"])


@app.get("/api/audit/checkpoint")
def audit_checkpoint(u=Depends(principal)):
    role_check(u, "officer", "college_admin")
    cfg = load_settings()
    with connection() as c:
        log_event(c, u["tenant_id"], u["id"], "audit.checkpoint_exported", {"scope": "tenant"})
        verify_res = _verify_tenant_audit(c, u["tenant_id"])
        events = [
            as_dict(r)
            for r in c.execute(
                "SELECT id, digest FROM audit_events WHERE tenant_id=? ORDER BY id ASC",
                (u["tenant_id"],),
            )
        ]
        checkpoint = build_audit_checkpoint(
            events,
            scope="tenant",
            integrity=verify_res["integrity"],
            secret_key=cfg.effective_signing_key,
            tenant_id=u["tenant_id"],
        )
    return checkpoint


@app.get("/api/audit")
def audit(u=Depends(principal)):
    role_check(u, "officer", "college_admin")
    with connection() as c:
        return [
            as_dict(r)
            for r in c.execute(
                "SELECT id, actor_id, action, payload, created_at, prev_digest, digest "
                "FROM audit_events WHERE tenant_id=? ORDER BY id DESC LIMIT 40",
                (u["tenant_id"],),
            )
        ]


# ---------- Platform Admin (NO student PII) ----------

@app.get("/api/admin/tenants")
def admin_list_tenants(u=Depends(principal)):
    role_check(u, "platform_admin")
    with connection() as c:
        rows = c.execute(
            "SELECT id, name, slug, status, created_at FROM tenants ORDER BY id ASC"
        ).fetchall()
    return [as_dict(r) for r in rows]


@app.post("/api/admin/tenants", status_code=201)
def admin_create_tenant(body: CreateTenantInput, u=Depends(principal)):
    role_check(u, "platform_admin")
    slug = body.slug.strip().lower()
    if not _SLUG_RE.match(slug):
        raise HTTPException(422, "Slug must be 3-50 lowercase alphanumeric characters or hyphens")
    now = utc_now()
    with connection() as c:
        if c.execute("SELECT id FROM tenants WHERE slug=?", (slug,)).fetchone():
            raise HTTPException(409, "Tenant slug already exists")
        cur = c.execute(
            "INSERT INTO tenants(name, slug, status, created_at) VALUES (?, ?, 'active', ?)",
            (body.name.strip(), slug, now),
        )
        log_platform_event(c, u["id"], "platform.tenant_created", {"new_tenant_id": cur.lastrowid, "slug": slug})
    return {"id": cur.lastrowid, "name": body.name.strip(), "slug": slug, "status": "active", "created_at": now}


@app.patch("/api/admin/tenants/{tenant_id}")
def admin_update_tenant(tenant_id: int, body: UpdateTenantInput, u=Depends(principal)):
    role_check(u, "platform_admin")
    with connection() as c:
        t = c.execute("SELECT id, name, slug, status FROM tenants WHERE id=?", (tenant_id,)).fetchone()
        if not t:
            raise HTTPException(404, "Tenant not found")
        c.execute("UPDATE tenants SET status=? WHERE id=?", (body.status, tenant_id))
        log_platform_event(c, u["id"], "platform.tenant_status_changed", {"tenant_id": tenant_id, "status": body.status})
    return {"id": tenant_id, "name": t["name"], "slug": t["slug"], "status": body.status}


@app.get("/api/admin/audit")
def admin_audit(u=Depends(principal)):
    role_check(u, "platform_admin")
    with connection() as c:
        return [
            as_dict(r)
            for r in c.execute(
                "SELECT id, actor_id, action, payload, created_at, prev_digest, digest "
                "FROM platform_audit_events ORDER BY id DESC LIMIT 40"
            )
        ]


@app.get("/api/admin/audit/verify")
def admin_audit_verify(u=Depends(principal)):
    role_check(u, "platform_admin")
    with connection() as c:
        return verify_platform_audit(c)


@app.get("/api/admin/audit/checkpoint")
def admin_audit_checkpoint(u=Depends(principal)):
    role_check(u, "platform_admin")
    cfg = load_settings()
    with connection() as c:
        log_platform_event(c, u["id"], "platform.audit_checkpoint_exported", {"scope": "platform"})
        verify_res = verify_platform_audit(c)
        events = [
            as_dict(r)
            for r in c.execute(
                "SELECT id, digest FROM platform_audit_events ORDER BY id ASC"
            )
        ]
        checkpoint = build_audit_checkpoint(
            events,
            scope="platform",
            integrity=verify_res["integrity"],
            secret_key=cfg.effective_signing_key,
            tenant_id=None,
        )
    return checkpoint


@app.get("/api/admin/security-failures")
def admin_security_failures(limit: int = 50, u=Depends(principal)):
    role_check(u, "platform_admin")
    clamped = max(1, min(limit, 200))
    with connection() as c:
        rows = [
            as_dict(r)
            for r in c.execute(
                "SELECT id, tenant_id, actor_id, operation, failure_code, http_status, detail, created_at "
                "FROM security_failure_audit ORDER BY id DESC LIMIT ?",
                (clamped,),
            )
        ]
    return {"items": rows, "pii_exposed": False}


@app.get("/api/admin/overview")
def admin_overview(u=Depends(principal)):
    role_check(u, "platform_admin")
    with connection(tenant_id=None) as c:
        tenants = c.execute("SELECT id, name, slug, status FROM tenants ORDER BY id ASC").fetchall()
    summaries = []
    for t in tenants:
        tid = int(t["id"])
        with connection(tenant_id=tid) as ct:
            user_count = ct.execute("SELECT COUNT(*) AS n FROM users WHERE tenant_id=? AND is_active=TRUE", (tid,)).fetchone()["n"]
            student_count = ct.execute("SELECT COUNT(*) AS n FROM users WHERE tenant_id=? AND role='student' AND is_active=TRUE", (tid,)).fetchone()["n"]
            drive_count = ct.execute("SELECT COUNT(*) AS n FROM jobs WHERE tenant_id=?", (tid,)).fetchone()["n"]
            ev_count = ct.execute("SELECT COUNT(*) AS n FROM evidence WHERE tenant_id=?", (tid,)).fetchone()["n"]
            audit_check = _verify_tenant_audit(ct, tid)
        summaries.append(
            {
                "tenant_id": tid,
                "name": t["name"],
                "slug": t["slug"],
                "status": t["status"],
                "active_users": user_count,
                "active_students": student_count,
                "drives": drive_count,
                "evidence_items": ev_count,
                "audit_integrity": audit_check["integrity"],
                "audit_events": audit_check["events_checked"],
            }
        )
    return {
        "tenants": summaries,
        "pii_exposed": False,
        "ai_agents_enabled": False,
    }


@app.get("/api/admin/ops/status")
def admin_ops_status(u=Depends(principal)):
    role_check(u, "platform_admin")
    cfg = load_settings()
    now_dt = datetime.now(timezone.utc)
    since_24h = (now_dt - timedelta(days=1)).isoformat(timespec="seconds")
    try:
        db_info = store.check_db_readiness()
    except Exception as exc:
        db_info = {"backend": cfg.db_backend, "database": f"error:{type(exc).__name__}"}
    try:
        storage_info = get_storage_backend(cfg).health_check()
    except Exception as exc:
        storage_info = {"backend": cfg.storage_backend, "status": f"error:{type(exc).__name__}"}
    rl_info = rate_limiter.status()

    sec_24h: int | None = None
    last_ret = None
    metrics_ok = True
    try:
        with connection(tenant_id=None) as c:
            sec_24h = int(
                c.execute(
                    "SELECT COUNT(*) AS n FROM security_failure_audit WHERE created_at >= ?",
                    (since_24h,),
                ).fetchone()["n"]
            )
            last_ret = c.execute(
                "SELECT created_at, payload FROM platform_audit_events "
                "WHERE action='platform.retention_run' ORDER BY id DESC LIMIT 1"
            ).fetchone()
    except Exception:
        metrics_ok = False
    degraded = (
        db_info.get("database") != "ok"
        or storage_info.get("status") != "ok"
        or rl_info.get("status") == "degraded"
        or not metrics_ok
    )
    body = {
        "service_status": "degraded" if degraded else "ok",
        "environment": cfg.env,
        "uptime_seconds": round(time.monotonic() - _APP_START_MONO, 2),
        "database": db_info,
        "storage": storage_info,
        "rate_limiter": rl_info,
        "security_failures_last_24h": sec_24h,
        "last_retention_run": {
            "at": last_ret["created_at"],
            "detail": _parse_json_safe(last_ret["payload"], {}),
        } if last_ret else None,
        "ai_agents": "disabled_not_implemented",
        "external_anchoring_status": "PENDING_GOVERNANCE_DECISION_HO11",
    }
    if not metrics_ok:
        return JSONResponse(status_code=503, content=body)
    return body


@app.post("/api/admin/retention/run")
def admin_run_retention(body: RetentionRunInput, u=Depends(principal)):
    role_check(u, "platform_admin")
    now = utc_now()
    storage = get_storage_backend()
    with connection(tenant_id=None) as c:
        tenant_ids = [int(r["id"]) for r in c.execute("SELECT id FROM tenants ORDER BY id ASC").fetchall()]

    count = 0
    referenced_relpaths: set[str] = set()
    deleted = 0
    for tid in tenant_ids:
        with connection(tenant_id=tid) as ct:
            count += int(
                ct.execute(
                    "SELECT COUNT(*) AS n FROM sessions WHERE tenant_id=? AND ((revoked_at IS NOT NULL) OR (expires_at <= ?))",
                    (tid, now),
                ).fetchone()["n"]
            )
            for r in ct.execute("SELECT storage_relpath FROM evidence_attachments WHERE tenant_id=?", (tid,)).fetchall():
                referenced_relpaths.add(str(r["storage_relpath"]))
            if not body.dry_run:
                cur = ct.execute(
                    "DELETE FROM sessions WHERE tenant_id=? AND ((revoked_at IS NOT NULL) OR (expires_at <= ?))",
                    (tid, now),
                )
                deleted += int(cur.rowcount or 0)

    try:
        all_keys = storage.list_keys()
    except StorageBackendError:
        raise HTTPException(503, "Storage backend unavailable during retention orphan scan")

    orphan_keys = [k for k in all_keys if k not in referenced_relpaths]
    deleted_orphans = 0
    if not body.dry_run:
        for ok_key in orphan_keys:
            # Re-check DB reference immediately before deletion to avoid racing concurrent uploads
            still_referenced = False
            tid_part = ok_key.split("/", 1)[0]
            if tid_part.isdigit():
                with connection(tenant_id=int(tid_part)) as ck:
                    if ck.execute(
                        "SELECT 1 FROM evidence_attachments WHERE tenant_id=? AND storage_relpath=?",
                        (int(tid_part), ok_key),
                    ).fetchone():
                        still_referenced = True
            if still_referenced:
                continue
            try:
                if storage.delete_orphan_object(ok_key):
                    deleted_orphans += 1
            except StorageBackendError:
                pass
        with connection(tenant_id=None) as ca:
            log_platform_event(
                ca,
                u["id"],
                "platform.retention_run",
                {"deleted_sessions": deleted, "deleted_orphaned_files": deleted_orphans, "storage_backend": storage.backend_name},
            )
    return {
        "dry_run": body.dry_run,
        "eligible_expired_sessions": count,
        "deleted_sessions": deleted,
        "orphaned_upload_files": len(orphan_keys),
        "deleted_orphaned_files": deleted_orphans,
        "storage_backend": storage.backend_name,
    }


@app.post("/api/officer/expiry-sweep")
def officer_expiry_sweep(u=Depends(principal)):
    role_check(u, "officer", "college_admin")
    now = utc_now()
    students_swept = 0
    decisions_recorded = 0
    expired_skill_items: list[dict] = []
    with connection() as c:
        expired_rows = c.execute(
            "SELECT e.id AS evidence_id, e.user_id, e.skill, e.expires_at, us.name AS student_name "
            "FROM evidence e "
            "JOIN users us ON us.id=e.user_id AND us.tenant_id=e.tenant_id "
            "WHERE e.tenant_id=? AND e.status='verified' AND e.expires_at IS NOT NULL AND e.expires_at <= ? "
            "AND us.is_active=TRUE AND us.erased_at IS NULL "
            "ORDER BY e.user_id ASC, e.id DESC",
            (u["tenant_id"], now),
        ).fetchall()
        by_student: dict[int, list] = {}
        for r in expired_rows:
            by_student.setdefault(r["user_id"], []).append(r)
            expired_skill_items.append({
                "evidence_id": r["evidence_id"],
                "student_id": r["user_id"],
                "student_name": r["student_name"],
                "skill": r["skill"],
                "expired_at": r["expires_at"],
            })
        for sid, ev_list in by_student.items():
            # Skip students whose latest competency_expired decision is already newer than latest expiry
            latest_exp = max(str(x["expires_at"]) for x in ev_list)
            already = c.execute(
                "SELECT id FROM eligibility_decisions "
                "WHERE tenant_id=? AND user_id=? AND trigger_event='competency_expired' AND created_at >= ? LIMIT 1",
                (u["tenant_id"], sid, latest_exp),
            ).fetchone()
            if already:
                continue
            students_swept += 1
            for skill_name in sorted({x["skill"] for x in ev_list}):
                updates = _recalculate_for_student(
                    c,
                    u["tenant_id"],
                    sid,
                    u["id"],
                    trigger_event="competency_expired",
                    trigger_ref_id=ev_list[0]["evidence_id"],
                    skill_filter=skill_name,
                    record_unchanged=True,
                )
                decisions_recorded += len(updates)
        log_event(
            c,
            u["tenant_id"],
            u["id"],
            "competency.expiry_sweep",
            {"students_swept": students_swept, "decisions_recorded": decisions_recorded, "expired_evidence_count": len(expired_skill_items)},
        )
    return {
        "students_swept": students_swept,
        "decisions_recorded": decisions_recorded,
        "expired_evidence_count": len(expired_skill_items),
        "expired_items": expired_skill_items[:50],
    }


@app.get("/api/notifications")
def my_notifications(u=Depends(principal)):
    now_dt = datetime.now(timezone.utc)
    now = now_dt.isoformat(timespec="seconds")
    warn_cutoff = (now_dt + timedelta(days=EXPIRY_WARNING_DAYS)).isoformat(timespec="seconds")
    items: list[dict] = []
    with connection() as c:
        if u["role"] == "student":
            if not u["academic_verified"]:
                items.append({
                    "id": "student-academic-unverified",
                    "severity": "warning",
                    "kind": "academic_verification",
                    "title": "College academic verification pending",
                    "detail": "Official CGPA and backlogs remain unknown until verified by your placement office.",
                    "target_view": "profile",
                })
            for sr in c.execute(
                "SELECT ps.id, ps.stage_type, ps.scheduled_at, j.company, j.title "
                "FROM placement_schedules ps JOIN jobs j ON j.id=ps.job_id AND j.tenant_id=ps.tenant_id "
                "WHERE ps.tenant_id=? AND ps.user_id=? AND ps.notification_status='notified' "
                "AND ps.completion_status IN ('scheduled','rescheduled') ORDER BY ps.scheduled_at ASC",
                (u["tenant_id"], u["id"]),
            ):
                items.append({
                    "id": f"schedule-ack-{sr['id']}",
                    "severity": "action",
                    "kind": "schedule_unacknowledged",
                    "title": f"Acknowledge schedule: {sr['company']} ({sr['stage_type'].replace('_', ' ')})",
                    "detail": f"Scheduled at {sr['scheduled_at']} for {sr['title']}.",
                    "target_view": "placement",
                })
            for ofr in c.execute(
                "SELECT o.id, o.response_deadline, j.company, j.title "
                "FROM placement_offers o JOIN jobs j ON j.id=o.job_id AND j.tenant_id=o.tenant_id "
                "WHERE o.tenant_id=? AND o.user_id=? AND o.offer_status='issued' ORDER BY o.response_deadline ASC",
                (u["tenant_id"], u["id"]),
            ):
                items.append({
                    "id": f"offer-pending-{ofr['id']}",
                    "severity": "action",
                    "kind": "offer_response_required",
                    "title": f"Respond to offer from {ofr['company']}",
                    "detail": f"{ofr['title']} — deadline {ofr['response_deadline']}.",
                    "target_view": "placement",
                })
            for ev in c.execute(
                "SELECT id, skill, expires_at FROM evidence "
                "WHERE tenant_id=? AND user_id=? AND status='verified' AND expires_at IS NOT NULL AND expires_at <= ? "
                "ORDER BY expires_at ASC",
                (u["tenant_id"], u["id"], warn_cutoff),
            ):
                expired = ev["expires_at"] <= now
                items.append({
                    "id": f"skill-expiry-{ev['id']}",
                    "severity": "warning" if expired else "info",
                    "kind": "competency_expired" if expired else "competency_expiring_soon",
                    "title": f"{ev['skill']} verification {'expired' if expired else 'expiring soon'}",
                    "detail": f"Evidence #{ev['id']} {'expired' if expired else 'expires'} at {ev['expires_at']}. Resubmit to maintain verified status.",
                    "target_view": "gaps",
                })
        elif u["role"] in ("reviewer", "officer", "college_admin"):
            sub_rows = c.execute(
                "SELECT e.id FROM evidence e JOIN users st ON st.id=e.user_id AND st.tenant_id=e.tenant_id "
                "WHERE e.tenant_id=? AND e.status='submitted' AND st.is_active=TRUE AND st.erased_at IS NULL",
                (u["tenant_id"],),
            ).fetchall()
            sub_cnt = 0
            for sr in sub_rows:
                decls = c.execute(
                    "SELECT reviewer_id, declaration_status, reassigned_to_reviewer_id FROM reviewer_coi_declarations "
                    "WHERE tenant_id=? AND target_type='evidence' AND target_id=? ORDER BY id ASC",
                    (u["tenant_id"], sr["id"]),
                ).fetchall()
                if any(d["declaration_status"] in ("conflict_declared", "review_declined", "reassigned_pending") for d in decls):
                    if u["role"] == "reviewer":
                        continue
                else:
                    re_rows = [d for d in decls if d["declaration_status"] == "reassigned" and d["reassigned_to_reviewer_id"] is not None]
                    if re_rows and int(re_rows[-1]["reassigned_to_reviewer_id"]) != u["id"] and u["role"] == "reviewer":
                        continue
                sub_cnt += 1
            if sub_cnt:
                items.append({
                    "id": "pending-evidence-reviews",
                    "severity": "action",
                    "kind": "evidence_review_queue",
                    "title": f"{sub_cnt} evidence submission(s) awaiting review",
                    "detail": "Complete rubric scoring before skills count toward drive eligibility.",
                    "target_view": "reviews",
                })
            mock_cnt = c.execute(
                "SELECT COUNT(*) AS n FROM mocks m "
                "JOIN users us ON us.id=m.user_id AND us.tenant_id=m.tenant_id "
                "LEFT JOIN mock_reviews mr ON mr.mock_id=m.id "
                "WHERE m.tenant_id=? AND mr.id IS NULL AND us.is_active=TRUE AND us.erased_at IS NULL",
                (u["tenant_id"],),
            ).fetchone()["n"]
            if mock_cnt:
                items.append({
                    "id": "pending-mock-reviews",
                    "severity": "info",
                    "kind": "mock_review_queue",
                    "title": f"{mock_cnt} practice reflection(s) awaiting feedback",
                    "detail": "Formative practice feedback only; does not verify skills.",
                    "target_view": "mock-reviews",
                })
            if u["role"] in ("officer", "college_admin"):
                unver_cnt = c.execute(
                    "SELECT COUNT(*) AS n FROM users WHERE tenant_id=? AND role='student' AND is_active=TRUE AND erased_at IS NULL AND academic_verified=FALSE",
                    (u["tenant_id"],),
                ).fetchone()["n"]
                if unver_cnt:
                    items.append({
                        "id": "unverified-student-academics",
                        "severity": "warning",
                        "kind": "academic_verification_queue",
                        "title": f"{unver_cnt} student(s) awaiting official academic verification",
                        "detail": "Unverified self-registered students remain unknown_pending_verification.",
                        "target_view": "applications",
                    })
                exp_soon_cnt = c.execute(
                    "SELECT COUNT(*) AS n FROM evidence e JOIN users st ON st.id=e.user_id AND st.tenant_id=e.tenant_id "
                    "WHERE e.tenant_id=? AND e.status='verified' AND e.expires_at IS NOT NULL AND e.expires_at <= ? "
                    "AND st.is_active=TRUE AND st.erased_at IS NULL",
                    (u["tenant_id"], now),
                ).fetchone()["n"]
                if exp_soon_cnt:
                    items.append({
                        "id": "expired-evidence-sweep",
                        "severity": "warning",
                        "kind": "competency_expiry_sweep",
                        "title": f"{exp_soon_cnt} verified evidence item(s) have expired",
                        "detail": "Run the expiry sweep in Applications & Appeals to synchronize eligibility decision history.",
                        "target_view": "applications",
                    })
        elif u["role"] == "platform_admin":
            sec_cnt = c.execute(
                "SELECT COUNT(*) AS n FROM security_failure_audit WHERE created_at >= ?",
                ((now_dt - timedelta(days=1)).isoformat(timespec="seconds"),),
            ).fetchone()["n"]
            if sec_cnt:
                items.append({
                    "id": "platform-security-failures",
                    "severity": "warning",
                    "kind": "security_failure_telemetry",
                    "title": f"{sec_cnt} security failure event(s) logged in last 24h",
                    "detail": "Review the non-PII security failure ledger under Platform audit.",
                    "target_view": "platform-audit",
                })
    return {"count": len(items), "items": items}


# ---------- Mock Practice & Human Review ----------

_ROLE_REASONING_BANK: dict[str, list[dict]] = {
    "backend": [
        {"id": "c1", "question": "Which SQL clause groups rows before an aggregate COUNT?", "choices": ["GROUP BY", "ORDER BY", "LIMIT", "DISTINCT"], "correct": "GROUP BY", "topic": "SQL"},
        {"id": "c2", "question": "Which HTTP method conventionally replaces a resource at a known URI idempotently?", "choices": ["POST", "GET", "PUT", "TRACE"], "correct": "PUT", "topic": "REST APIs"},
    ],
    "fullstack": [
        {"id": "c1", "question": "Which HTTP header carries a CSRF defense token from SPA memory alongside an HttpOnly cookie?", "choices": ["X-CSRF-Token", "Accept-Language", "Content-Length", "ETag"], "correct": "X-CSRF-Token", "topic": "Web Security"},
        {"id": "c2", "question": "Which DOM property inserts text without interpreting HTML tags?", "choices": ["textContent", "innerHTML", "outerHTML", "insertAdjacentHTML"], "correct": "textContent", "topic": "JavaScript"},
    ],
    "embedded": [
        {"id": "c1", "question": "Which bus protocol uses SDA and SCL with 7-bit or 10-bit device addressing?", "choices": ["I2C", "UART", "CAN FD only", "USB 3.0"], "correct": "I2C", "topic": "Embedded Systems"},
        {"id": "c2", "question": "In C++, which RAII smart pointer expresses exclusive single ownership with zero reference-count overhead?", "choices": ["std::unique_ptr", "std::shared_ptr", "std::weak_ptr", "void*"], "correct": "std::unique_ptr", "topic": "C++"},
    ],
    "data": [
        {"id": "c1", "question": "Which PostgreSQL command inspects the actual execution plan and row timings of a query?", "choices": ["EXPLAIN ANALYZE", "DESCRIBE TABLE", "SHOW TABLES", "VACUUM FULL"], "correct": "EXPLAIN ANALYZE", "topic": "PostgreSQL"},
        {"id": "c2", "question": "Which constraint enforces multi-tenant parent-child consistency across a composite (tenant_id, id) key?", "choices": ["Composite FOREIGN KEY", "CHECK NOT NULL", "DEFAULT 1", "ORDER BY"], "correct": "Composite FOREIGN KEY", "topic": "SQL"},
    ],
}


def mock_questions(uid: int, role: str = "backend"):
    rng = random.Random(f"practice-{uid}")
    out = []
    for i in range(30):
        x = rng.randint(12, 65)
        y = rng.randint(3, 15)
        if i % 3 == 0:
            right = x + y
            prompt = f"What is {x} + {y}?"
            topic = "Arithmetic"
        elif i % 3 == 1:
            right = x * y
            prompt = f"What is {x} × {y}?"
            topic = "Arithmetic"
        else:
            right = x + 2 * y
            prompt = f"Complete the sequence: {x}, {x+y}, {x+2*y}, ..."
            topic = "Sequences"
        choices = [right, right + y, right - y, right + 2 * y]
        rng.shuffle(choices)
        out.append({"id": f"a{i+1}", "question": prompt, "choices": [str(n) for n in choices], "correct": str(right), "topic": topic})
    bank_key = role.strip().lower() if role.strip().lower() in _ROLE_REASONING_BANK else "backend"
    for item in _ROLE_REASONING_BANK[bank_key]:
        out.append(dict(item))
    return out


@app.get("/api/mock/questions")
def quiz(role: str = "backend", u=Depends(principal)):
    role_check(u, "student")
    bank_key = role.strip().lower() if role.strip().lower() in _ROLE_REASONING_BANK else "backend"
    return {
        "role": bank_key,
        "available_roles": sorted(_ROLE_REASONING_BANK.keys()),
        "rounds": ["Aptitude (30 × 1)", "Coding reasoning (2 × 10)", "Interview reflection (unscored)"],
        "questions": [{k: v for k, v in q.items() if k != "correct"} for q in mock_questions(u["id"], bank_key)],
        "note": "Coding round is a knowledge-check placeholder, not executable code evaluation; interview is self-reflection, not AI grading.",
    }


@app.post("/api/mock/submit")
def grade_mock(body: MockInput, u=Depends(principal)):
    role_check(u, "student")
    questions = mock_questions(u["id"], body.role)
    correct = [q for q in questions if body.answers.get(q["id"]) == q["correct"]]
    apt = sum(q["id"].startswith("a") for q in correct)
    code = 10 * sum(q["id"].startswith("c") for q in correct)
    weak = sorted({q["topic"] for q in questions if body.answers.get(q["id"]) != q["correct"]})
    with connection() as c:
        cur = c.execute(
            "INSERT INTO mocks(tenant_id, user_id, role, aptitude_score, coding_score, interview_status, weak_topics, created_at) "
            "VALUES (?, ?, ?, ?, ?, 'self-reflection submitted; requires human review', ?, ?)",
            (u["tenant_id"], u["id"], body.role.strip(), apt, code, json.dumps(weak), utc_now()),
        )
        log_event(c, u["tenant_id"], u["id"], "mock.completed", {"mock_id": cur.lastrowid, "aptitude": apt, "coding": code})
    return {
        "id": cur.lastrowid,
        "aptitude_score": apt,
        "aptitude_max": 30,
        "coding_score": code,
        "coding_max": 20,
        "interview_status": "Awaiting human evaluation",
        "weak_topics": weak,
        "learning_recommendations": [TASKS.get(k, [f"Practice {k}"]) for k in weak],
        "disclaimer": "Practice result only. Not an independently verified professional competency.",
    }


@app.get("/api/mock/history")
def mock_history(u=Depends(principal)):
    role_check(u, "student")
    with connection() as c:
        rows = c.execute(
            "SELECT m.*, mr.feedback AS reviewer_feedback, mr.readiness_rating, mr.reviewed_at "
            "FROM mocks m LEFT JOIN mock_reviews mr ON mr.mock_id = m.id AND mr.tenant_id = m.tenant_id "
            "WHERE m.tenant_id=? AND m.user_id=? ORDER BY m.id DESC LIMIT 10",
            (u["tenant_id"], u["id"]),
        ).fetchall()
    return [{**as_dict(r), "weak_topics": json.loads(r["weak_topics"])} for r in rows]


@app.get("/api/mocks/pending-reviews")
def pending_mock_reviews(u=Depends(principal)):
    role_check(u, "reviewer", "officer", "college_admin")
    with connection() as c:
        rows = [
            as_dict(r)
            for r in c.execute(
                "SELECT m.id, m.user_id, us.name AS student_name, m.role, m.aptitude_score, m.coding_score, "
                "m.interview_status, m.weak_topics, m.created_at "
                "FROM mocks m "
                "JOIN users us ON us.id = m.user_id AND us.tenant_id = m.tenant_id "
                "LEFT JOIN mock_reviews mr ON mr.mock_id = m.id "
                "WHERE m.tenant_id=? AND mr.id IS NULL AND us.is_active=TRUE AND us.erased_at IS NULL ORDER BY m.id ASC",
                (u["tenant_id"],),
            ).fetchall()
        ]
        mock_ids = [r["id"] for r in rows]
        coi_by_mock: dict[int, list[dict]] = {}
        if mock_ids:
            ph = ",".join("?" for _ in mock_ids)
            for cr in c.execute(
                f"SELECT d.id, d.target_id, d.reviewer_id, d.declaration_status, d.reassigned_to_reviewer_id, "
                f"r2.name AS reassigned_to_name "
                f"FROM reviewer_coi_declarations d "
                f"LEFT JOIN users r2 ON r2.id = d.reassigned_to_reviewer_id AND r2.tenant_id = d.tenant_id "
                f"WHERE d.tenant_id=? AND d.target_type='mock' AND d.target_id IN ({ph}) ORDER BY d.id ASC",
                [u["tenant_id"], *mock_ids],
            ):
                coi_by_mock.setdefault(cr["target_id"], []).append(as_dict(cr))
        out = []
        for r in rows:
            decls = coi_by_mock.get(r["id"], [])
            mine = next((d for d in decls if int(d["reviewer_id"]) == u["id"]), None)
            reassigned = next((d for d in reversed(decls) if d["declaration_status"] == "reassigned"), None)
            pending_re = next((d for d in decls if d["declaration_status"] in ("conflict_declared", "review_declined", "reassigned_pending")), None)
            r["weak_topics"] = json.loads(r["weak_topics"])
            r["my_coi_status"] = mine["declaration_status"] if mine else None
            r["coi_reassignment_status"] = (
                "reassigned" if reassigned
                else "reassigned_pending" if pending_re
                else (mine["declaration_status"] if mine else "unattested")
            )
            r["reassigned_to_reviewer_id"] = reassigned["reassigned_to_reviewer_id"] if reassigned else None
            r["reassigned_to_name"] = reassigned["reassigned_to_name"] if reassigned else None
            out.append(r)
    return out


@app.post("/api/mocks/{mock_id}/review")
def review_mock(mock_id: int, body: MockReviewInput, u=Depends(principal)):
    role_check(u, "reviewer", "officer", "college_admin")
    op = f"POST:/api/mocks/{mock_id}/review"
    now = utc_now()
    try:
        with connection(immediate=True) as c:
            m = c.execute(
                "SELECT id, user_id, interview_status FROM mocks WHERE id=? AND tenant_id=?",
                (mock_id, u["tenant_id"]),
            ).fetchone()
            if not m:
                raise HTTPException(404, "Mock attempt not found")
            coi_meta = _enforce_and_record_reviewer_coi(
                c,
                target_type="mock",
                target_id=mock_id,
                student_id=int(m["user_id"]),
                reviewer_user=u,
                coi_attestation=body.coi_attestation,
                operation=op,
            )
            existing = c.execute("SELECT id FROM mock_reviews WHERE mock_id=?", (mock_id,)).fetchone()
            if existing:
                raise HTTPException(409, "Mock attempt already reviewed")
            c.execute(
                "INSERT INTO mock_reviews(tenant_id, mock_id, reviewer_id, feedback, readiness_rating, reviewed_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (u["tenant_id"], mock_id, u["id"], body.feedback.strip(), body.readiness_rating, now),
            )
            upd = c.execute(
                "UPDATE mocks SET interview_status='human_reviewed_practice' WHERE id=? AND tenant_id=? AND interview_status<>'human_reviewed_practice'",
                (mock_id, u["tenant_id"]),
            )
            if upd.rowcount != 1:
                raise HTTPException(409, "Mock attempt already reviewed")
            log_event(
                c, u["tenant_id"], u["id"], "mock.reviewed",
                {
                    "mock_id": mock_id,
                    "readiness_rating": body.readiness_rating,
                    "coi_status": coi_meta["coi_status"],
                    "coi_policy_version": coi_meta["policy_version"],
                },
            )
    except _CoiViolation as exc:
        log_security_failure(
            tenant_id=u["tenant_id"],
            actor_id=u["id"],
            operation=op,
            failure_code=exc.failure_code,
            http_status=exc.status_code,
            detail=f"{exc.target_type}#{exc.target_id} blocked ({exc.reason_code})",
        )
        with connection() as ac:
            log_event(
                ac,
                u["tenant_id"],
                u["id"],
                "coi.review_blocked",
                {"target_type": exc.target_type, "target_id": exc.target_id, "reason_code": exc.reason_code},
            )
        raise HTTPException(exc.status_code, exc.detail)
    return {
        "mock_id": mock_id,
        "interview_status": "human_reviewed_practice",
        "readiness_rating": body.readiness_rating,
        "coi_status": coi_meta["coi_status"],
        "disclaimer": "Practice feedback only. Does not verify any professional skill.",
    }


# ---------- Reviewer Conflict-of-Interest (COI) Declarations & Reassignment ----------

@app.get("/api/coi/declarations")
def list_coi_declarations(
    target_type: Literal["evidence", "mock"] | None = None,
    target_id: int | None = None,
    status: str = "",
    u=Depends(principal),
):
    role_check(u, "reviewer", "officer", "college_admin")
    where = ["d.tenant_id=?"]
    params: list = [u["tenant_id"]]
    if u["role"] == "reviewer":
        where.append("(d.reviewer_id=? OR d.reassigned_to_reviewer_id=?)")
        params.extend([u["id"], u["id"]])
    if target_type is not None:
        where.append("d.target_type=?")
        params.append(target_type)
    if target_id is not None:
        where.append("d.target_id=?")
        params.append(target_id)
    st_f = status.strip().lower()
    if st_f:
        where.append("d.declaration_status=?")
        params.append(st_f)

    with connection() as c:
        rows = [
            as_dict(r)
            for r in c.execute(
                f"""
                SELECT d.*, rev.name AS reviewer_name, rev.role AS reviewer_role,
                       st.name AS student_name, st.branch AS student_branch,
                       r2.name AS reassigned_to_name, dec.name AS decided_by_name
                FROM reviewer_coi_declarations d
                JOIN users rev ON rev.id = d.reviewer_id AND rev.tenant_id = d.tenant_id
                JOIN users st ON st.id = d.student_id AND st.tenant_id = d.tenant_id
                LEFT JOIN users r2 ON r2.id = d.reassigned_to_reviewer_id AND r2.tenant_id = d.tenant_id
                LEFT JOIN users dec ON dec.id = d.decided_by AND dec.tenant_id = d.tenant_id
                WHERE {' AND '.join(where)}
                ORDER BY d.id DESC
                """,
                params,
            ).fetchall()
        ]
        for r in rows:
            # Confidential COI rationale is strictly hidden except from officers/admins or the declaring reviewer.
            if u["role"] == "reviewer" and int(r["reviewer_id"]) != u["id"]:
                r.pop("rationale", None)
        eligible = []
        if u["role"] in ("officer", "college_admin"):
            eligible = [
                as_dict(r)
                for r in c.execute(
                    "SELECT id, name, role, branch FROM users "
                    "WHERE tenant_id=? AND role IN ('reviewer','officer','college_admin') AND is_active=TRUE AND erased_at IS NULL "
                    "ORDER BY name ASC",
                    (u["tenant_id"],),
                ).fetchall()
            ]
    return {"declarations": rows, "eligible_reviewers": eligible}


@app.post("/api/coi/declarations", status_code=201)
def record_coi_declaration(body: CoiDeclarationInput, response: Response, u=Depends(principal)):
    role_check(u, "reviewer", "officer", "college_admin")
    op = "POST:/api/coi/declarations"
    rationale_clean = body.rationale.strip()
    if body.declaration_status in ("conflict_declared", "review_declined"):
        if body.conflict_reason_code == "none":
            raise HTTPException(422, "Declare a specific conflict_reason_code when declaring a conflict or declining review")
        if len(rationale_clean) < 8:
            raise HTTPException(422, "Provide at least 8 characters explaining the confidential COI rationale")
    elif body.conflict_reason_code == "unresolved_policy":
        raise HTTPException(403, "Unresolved institutional COI policy prohibits clearing this assignment")

    now = utc_now()
    try:
        with connection(immediate=True) as c:
            if body.target_type == "evidence":
                target = c.execute(
                    "SELECT id, user_id, skill, status FROM evidence WHERE id=? AND tenant_id=?",
                    (body.target_id, u["tenant_id"]),
                ).fetchone()
            else:
                target = c.execute(
                    "SELECT id, user_id, role FROM mocks WHERE id=? AND tenant_id=?",
                    (body.target_id, u["tenant_id"]),
                ).fetchone()
            if not target:
                raise HTTPException(404, f"{body.target_type.capitalize()} item not found")
            student_id = int(target["user_id"])
            if student_id == u["id"]:
                raise _CoiViolation(
                    403,
                    "COI_SELF_REVIEW_BLOCKED",
                    "Self-review is prohibited",
                    body.target_type,
                    body.target_id,
                    "self_review",
                )

            existing = c.execute(
                "SELECT * FROM reviewer_coi_declarations WHERE tenant_id=? AND target_type=? AND target_id=? AND reviewer_id=?",
                (u["tenant_id"], body.target_type, body.target_id, u["id"]),
            ).fetchone()
            if existing:
                if existing["declaration_status"] in ("conflict_declared", "review_declined", "reassigned_pending", "reassigned") and body.declaration_status == "no_known_conflict":
                    raise HTTPException(409, "Declared COI or recusal cannot be self-cleared; an officer must reassign")
                if existing["declaration_status"] == "reassigned":
                    raise HTTPException(409, "COI assignment has already been reassigned by an officer")
                new_ver = int(existing["row_version"] or 1) + 1
                c.execute(
                    """
                    UPDATE reviewer_coi_declarations
                    SET declaration_status=?, conflict_reason_code=?, rationale=?, updated_at=?, row_version=?
                    WHERE id=? AND tenant_id=? AND reviewer_id=?
                    """,
                    (
                        body.declaration_status,
                        body.conflict_reason_code,
                        rationale_clean,
                        now,
                        new_ver,
                        existing["id"],
                        u["tenant_id"],
                        u["id"],
                    ),
                )
                decl_id = existing["id"]
            else:
                new_ver = 1
                cur = c.execute(
                    """
                    INSERT INTO reviewer_coi_declarations(
                        tenant_id, target_type, target_id, student_id, reviewer_id,
                        declaration_status, conflict_reason_code, rationale, policy_version,
                        row_version, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'institutional_baseline_v1', 1, ?, ?)
                    """,
                    (
                        u["tenant_id"],
                        body.target_type,
                        body.target_id,
                        student_id,
                        u["id"],
                        body.declaration_status,
                        body.conflict_reason_code,
                        rationale_clean,
                        now,
                        now,
                    ),
                )
                decl_id = cur.lastrowid

            # Never log confidential COI rationale in audit_events; store only hash + length.
            log_event(
                c,
                u["tenant_id"],
                u["id"],
                "coi.declaration_recorded",
                {
                    "declaration_id": decl_id,
                    "target_type": body.target_type,
                    "target_id": body.target_id,
                    "declaration_status": body.declaration_status,
                    "conflict_reason_code": body.conflict_reason_code,
                    "rationale_sha256": hashlib.sha256(rationale_clean.encode("utf-8")).hexdigest(),
                    "rationale_len": len(rationale_clean),
                    "row_version": new_ver,
                },
            )
    except _CoiViolation as exc:
        log_security_failure(
            tenant_id=u["tenant_id"],
            actor_id=u["id"],
            operation=op,
            failure_code=exc.failure_code,
            http_status=exc.status_code,
            detail=f"Self-review blocked on COI declaration for {exc.target_type}#{exc.target_id}",
        )
        raise HTTPException(exc.status_code, exc.detail)
    _set_etag(response, new_ver)
    return {
        "id": decl_id,
        "target_type": body.target_type,
        "target_id": body.target_id,
        "declaration_status": body.declaration_status,
        "conflict_reason_code": body.conflict_reason_code,
        "row_version": new_ver,
    }


@app.post("/api/coi/declarations/{decl_id}/reassign")
def reassign_coi_declaration(
    decl_id: int,
    body: CoiReassignInput,
    response: Response,
    if_match: str | None = Header(default=None, alias="If-Match"),
    u=Depends(principal),
):
    role_check(u, "officer", "college_admin")
    op = f"POST:/api/coi/declarations/{decl_id}/reassign"
    expected_ver = _resolve_expected_version(if_match, body.expected_version, operation=op, u=u)
    now = utc_now()
    note_clean = body.note.strip()
    try:
        with connection(immediate=True) as c:
            decl = c.execute(
                "SELECT * FROM reviewer_coi_declarations WHERE id=? AND tenant_id=?",
                (decl_id, u["tenant_id"]),
            ).fetchone()
            if not decl:
                raise HTTPException(404, "COI declaration not found")
            current_ver = int(decl["row_version"] or 1)
            _enforce_version_match(
                expected_ver=expected_ver,
                current_ver=current_ver,
                resource_type="coi_declaration",
                resource_id=decl_id,
                operation=op,
                u=u,
            )
            if decl["declaration_status"] == "no_known_conflict":
                raise HTTPException(409, "Cannot reassign a declaration without a declared conflict or recusal")

            if body.action == "mark_pending":
                new_status = "reassigned_pending"
                assignee_id = None
                assignee_name = None
            else:
                if body.reassigned_to_reviewer_id is None:
                    raise HTTPException(422, "reassigned_to_reviewer_id is required when action is 'reassign'")
                assignee_id = int(body.reassigned_to_reviewer_id)
                if assignee_id == int(decl["student_id"]):
                    raise HTTPException(409, "Cannot reassign review to the student being assessed")
                if assignee_id == int(decl["reviewer_id"]):
                    raise HTTPException(409, "Cannot reassign review back to the conflicted reviewer")
                assignee = c.execute(
                    "SELECT id, name, role, is_active, erased_at FROM users WHERE id=? AND tenant_id=?",
                    (assignee_id, u["tenant_id"]),
                ).fetchone()
                if not assignee or not assignee["is_active"] or assignee["erased_at"] is not None:
                    raise HTTPException(404, "Target reviewer not found or inactive")
                if assignee["role"] not in ("reviewer", "officer", "college_admin"):
                    raise HTTPException(422, "Target assignee must hold reviewer, officer, or college_admin role")
                assignee_conflict = c.execute(
                    "SELECT declaration_status FROM reviewer_coi_declarations "
                    "WHERE tenant_id=? AND target_type=? AND target_id=? AND reviewer_id=? "
                    "AND declaration_status IN ('conflict_declared','review_declined','reassigned_pending')",
                    (u["tenant_id"], decl["target_type"], decl["target_id"], assignee_id),
                ).fetchone()
                if assignee_conflict:
                    raise HTTPException(409, "Selected assignee also has an active COI block on this item")
                new_status = "reassigned"
                assignee_name = assignee["name"]

            upd = c.execute(
                """
                UPDATE reviewer_coi_declarations
                SET declaration_status=?, reassigned_to_reviewer_id=?, decided_by=?, decided_at=?,
                    updated_at=?, row_version=row_version+1
                WHERE id=? AND tenant_id=? AND row_version=?
                """,
                (new_status, assignee_id, u["id"], now, now, decl_id, u["tenant_id"], current_ver),
            )
            _assert_atomic_update(
                upd,
                precondition_supplied=expected_ver is not None,
                resource_type="coi_declaration",
                resource_id=decl_id,
            )
            if new_status == "reassigned" and decl["target_type"] == "evidence" and assignee_id is not None:
                c.execute(
                    "UPDATE evidence SET assigned_reviewer_id=? WHERE id=? AND tenant_id=? AND status='submitted'",
                    (assignee_id, decl["target_id"], u["tenant_id"]),
                )
            new_ver = current_ver + 1
            log_event(
                c,
                u["tenant_id"],
                u["id"],
                "coi.reassigned",
                {
                    "declaration_id": decl_id,
                    "target_type": decl["target_type"],
                    "target_id": decl["target_id"],
                    "new_status": new_status,
                    "reassigned_to_reviewer_id": assignee_id,
                    "note_sha256": hashlib.sha256(note_clean.encode("utf-8")).hexdigest(),
                    "row_version": new_ver,
                },
            )
    except _ConcurrencyConflict as exc:
        _record_concurrency_conflict(
            u=u,
            operation=op,
            status_code=exc.status_code,
            failure_code=exc.failure_code,
            detail=exc.detail,
            resource_type=exc.resource_type,
            resource_id=exc.resource_id,
            expected_version=expected_ver,
        )
        raise HTTPException(exc.status_code, exc.detail)
    _set_etag(response, new_ver)
    return {
        "id": decl_id,
        "target_type": decl["target_type"],
        "target_id": decl["target_id"],
        "declaration_status": new_status,
        "reassigned_to_reviewer_id": assignee_id,
        "reassigned_to_name": assignee_name,
        "row_version": new_ver,
    }


# ---------- Batch 6: Experiences, Skill Graph, Roster, Mentoring, Escalations & Reports ----------

class StudentExperienceInput(BaseModel):
    kind: Literal["project", "internship", "research", "work", "leadership"]
    title: str = Field(min_length=3, max_length=140)
    organization: str = Field(default="", max_length=120)
    role_title: str = Field(default="", max_length=100)
    start_date: str | None = Field(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$")
    end_date: str | None = Field(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$")
    summary: str = Field(default="", max_length=1000)
    skills_used: list[str] = Field(default_factory=list, max_length=12)
    project_url: str = Field(default="", max_length=400)


class AssignReviewerInput(BaseModel):
    reviewer_id: int = Field(ge=1)
    note: str = Field(default="", max_length=300)


class JobUpdateInput(BaseModel):
    title: str | None = Field(default=None, min_length=3, max_length=100)
    opportunity_kind: Literal["full_time", "internship"] | None = None
    location: str | None = Field(default=None, max_length=120)
    description: str | None = Field(default=None, max_length=1000)
    date_text: str | None = Field(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$")
    expected_version: int | None = Field(default=None, ge=1)


class MentorAssignmentInput(BaseModel):
    mentor_id: int = Field(ge=1)
    student_id: int = Field(ge=1)
    status: Literal["active", "ended"] = "active"
    note: str = Field(default="", max_length=300)


class MentorFeedbackInput(BaseModel):
    feedback: str = Field(min_length=6, max_length=1000)
    override_reason: str = Field(default="", max_length=400)


class EscalationCreateInput(BaseModel):
    target_type: Literal["evidence", "application", "student", "drive", "coi"]
    target_id: int = Field(ge=1)
    category: Literal["stalled_review", "coi_conflict", "academic_discrepancy", "eligibility_policy", "other"]
    summary: str = Field(min_length=8, max_length=600)


class EscalationUpdateInput(BaseModel):
    status: Literal["in_review", "resolved", "dismissed"]
    resolution_note: str = Field(min_length=6, max_length=600)
    expected_version: int | None = Field(default=None, ge=1)


def _format_experience(row) -> dict:
    d = as_dict(row)
    d["skills_used"] = _parse_json_safe(d.pop("skills_used_json", "[]"), [])
    return d


@app.get("/api/students/{student_id}/experiences")
def list_student_experiences(student_id: int, u=Depends(principal)):
    student_scope(u, student_id)
    with connection() as c:
        rows = c.execute(
            "SELECT * FROM student_experiences WHERE tenant_id=? AND user_id=? ORDER BY COALESCE(start_date, created_at) DESC, id DESC",
            (u["tenant_id"], student_id),
        ).fetchall()
    return {"experiences": [_format_experience(r) for r in rows]}


@app.get("/api/me/experiences")
def list_my_experiences(u=Depends(principal)):
    role_check(u, "student")
    return list_student_experiences(u["id"], u)


@app.post("/api/me/experiences", status_code=201)
def create_my_experience(
    body: StudentExperienceInput,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    u=Depends(principal),
):
    role_check(u, "student")
    if body.start_date and body.end_date and body.end_date < body.start_date:
        raise HTTPException(422, "end_date must be on or after start_date")
    try:
        clean_url = validate_https_url(body.project_url)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    skills_clean = list(dict.fromkeys(_normalize_skill(s) for s in body.skills_used if s and s.strip()))[:12]
    now = utc_now()
    op = "POST:/api/me/experiences"
    with connection(immediate=True) as c:
        idem_clean, idem_hash, cached = _check_idempotency(
            c, u["tenant_id"], u["id"], op, idempotency_key, body.model_dump()
        )
        if cached is not None:
            return cached
        cur = c.execute(
            """
            INSERT INTO student_experiences(
                tenant_id, user_id, kind, title, organization, role_title,
                start_date, end_date, summary, skills_used_json, project_url, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                u["tenant_id"], u["id"], body.kind, body.title.strip(),
                body.organization.strip(), body.role_title.strip(),
                body.start_date, body.end_date, body.summary.strip(),
                json.dumps(skills_clean), clean_url, now, now,
            ),
        )
        row = c.execute(
            "SELECT * FROM student_experiences WHERE id=? AND tenant_id=?",
            (cur.lastrowid, u["tenant_id"]),
        ).fetchone()
        log_event(c, u["tenant_id"], u["id"], "profile.experience_added", {"experience_id": cur.lastrowid, "kind": body.kind})
        result = _format_experience(row)
        _save_idempotency(c, u["tenant_id"], u["id"], op, idem_clean, idem_hash, 201, result)
    return result


@app.delete("/api/me/experiences/{exp_id}")
def delete_my_experience(exp_id: int, u=Depends(principal)):
    role_check(u, "student")
    with connection() as c:
        row = c.execute(
            "SELECT id FROM student_experiences WHERE id=? AND tenant_id=? AND user_id=?",
            (exp_id, u["tenant_id"], u["id"]),
        ).fetchone()
        if not row:
            raise HTTPException(404, "Experience entry not found")
        c.execute(
            "DELETE FROM student_experiences WHERE id=? AND tenant_id=? AND user_id=?",
            (exp_id, u["tenant_id"], u["id"]),
        )
        log_event(c, u["tenant_id"], u["id"], "profile.experience_removed", {"experience_id": exp_id})
    return {"deleted": True, "id": exp_id}


@app.post("/api/evidence/{evidence_id}/assign-reviewer")
def assign_evidence_reviewer(evidence_id: int, body: AssignReviewerInput, u=Depends(principal)):
    role_check(u, "officer", "college_admin")
    with connection(immediate=True) as c:
        ev = c.execute(
            "SELECT id, user_id, status, assigned_reviewer_id FROM evidence WHERE id=? AND tenant_id=?",
            (evidence_id, u["tenant_id"]),
        ).fetchone()
        if not ev:
            raise HTTPException(404, "Evidence not found")
        if ev["status"] != "submitted":
            raise HTTPException(409, "Reviewer assignment is only permitted for submitted evidence")
        if body.reviewer_id == int(ev["user_id"]):
            raise HTTPException(409, "Students cannot be assigned to review their own evidence")
        rev = c.execute(
            "SELECT id, name, role, is_active, erased_at FROM users WHERE id=? AND tenant_id=?",
            (body.reviewer_id, u["tenant_id"]),
        ).fetchone()
        if not rev or not rev["is_active"] or rev["erased_at"] is not None or rev["role"] not in ("reviewer", "officer", "college_admin"):
            raise HTTPException(404, "Eligible reviewer not found in this college workspace")
        unresolved_coi = c.execute(
            "SELECT id FROM reviewer_coi_declarations "
            "WHERE tenant_id=? AND target_type='evidence' AND target_id=? "
            "AND declaration_status IN ('conflict_declared','review_declined','reassigned_pending') LIMIT 1",
            (u["tenant_id"], evidence_id),
        ).fetchone()
        if unresolved_coi:
            raise HTTPException(
                409,
                "Active unresolved COI declaration exists on this evidence; use the COI reassignment workflow",
            )
        prior_conflict = c.execute(
            "SELECT declaration_status FROM reviewer_coi_declarations "
            "WHERE tenant_id=? AND target_type='evidence' AND target_id=? AND reviewer_id=? "
            "AND declaration_status <> 'no_known_conflict' LIMIT 1",
            (u["tenant_id"], evidence_id, body.reviewer_id),
        ).fetchone()
        if prior_conflict:
            raise HTTPException(409, "Cannot assign a reviewer with a COI conflict record on this evidence")
        prev_assigned = ev["assigned_reviewer_id"]
        c.execute(
            "UPDATE evidence SET assigned_reviewer_id=? WHERE id=? AND tenant_id=?",
            (body.reviewer_id, evidence_id, u["tenant_id"]),
        )
        log_event(
            c,
            u["tenant_id"],
            u["id"],
            "evidence.reviewer_assigned",
            {
                "evidence_id": evidence_id,
                "previous_assigned_reviewer_id": prev_assigned,
                "assigned_reviewer_id": body.reviewer_id,
            },
        )
    return {
        "evidence_id": evidence_id,
        "assigned_reviewer_id": body.reviewer_id,
        "assigned_reviewer_name": rev["name"],
    }


def _build_skill_graph(c, student_id: int, tenant_id: int, viewer_u: dict) -> dict:
    now_iso = utc_now()
    bundle = intel.load_student_bundle(c, tenant_id, student_id, now_iso)
    if not bundle:
        raise HTTPException(404, "Student not found")
    jobs = intel.load_jobs_for_tenant(c, tenant_id)
    return intel.build_skill_graph_intelligence(bundle, jobs, _skill_domain)


@app.get("/api/students/{student_id}/skill-graph")
def get_student_skill_graph(student_id: int, u=Depends(principal)):
    student_scope(u, student_id)
    with connection() as c:
        return _build_skill_graph(c, student_id, u["tenant_id"], u)


@app.get("/api/me/skill-graph")
def get_my_skill_graph(u=Depends(principal)):
    role_check(u, "student")
    return get_student_skill_graph(u["id"], u)


@app.get("/api/jobs/{job_id}/eligibility-roster")
def job_eligibility_roster(job_id: int, u=Depends(principal)):
    role_check(u, "officer", "college_admin")
    with connection() as c:
        job = get_job(c, u, job_id)
        snap = intel.load_tenant_snapshot(c, u["tenant_id"], utc_now())
        app_map = {
            int(a["user_id"]): {"id": a["id"], "status": a["status"], "pipeline_stage": a["pipeline_stage"]}
            for a in snap["applications"]
            if int(a["job_id"]) == int(job_id)
        }
        students_out = []
        counts = {"eligible": 0, "ineligible": 0, "unknown_pending_verification": 0, "applied": 0}
        for sr in sorted(snap["students"], key=lambda x: str(x["name"]).casefold()):
            sid = int(sr["id"])
            skills = intel.compute_student_skills(
                snap["claims_by_uid"].get(sid, []),
                snap["evidences_by_uid"].get(sid, []),
                snap["now_iso"],
                _skill_domain,
            )
            ev = intel.evaluate_eligibility_core(sr, snap["profiles_by_uid"].get(sid), skills, job)
            st_key = ev["status"]
            if st_key in counts:
                counts[st_key] += 1
            app_obj = app_map.get(sid)
            if app_obj and app_obj["status"] != "withdrawn":
                counts["applied"] += 1
            students_out.append({
                "student_id": sid,
                "name": sr["name"],
                "branch": sr["branch"],
                "academic_verified": bool(sr["academic_verified"]),
                "cgpa": sr["cgpa"] if sr["academic_verified"] else None,
                "backlogs": sr["backlogs"] if sr["academic_verified"] else None,
                "eligibility": ev,
                "application": app_obj,
            })
    return {
        "job": job,
        "summary": {"total_students": len(snap["students"]), **counts},
        "students": students_out,
    }


@app.patch("/api/jobs/{job_id}")
def update_job_metadata(
    job_id: int,
    body: JobUpdateInput,
    response: Response,
    if_match: str | None = Header(default=None, alias="If-Match"),
    u=Depends(principal),
):
    role_check(u, "officer", "college_admin")
    op = f"PATCH:/api/jobs/{job_id}"
    expected_ver = _resolve_expected_version(if_match, body.expected_version, operation=op, u=u)
    try:
        with connection(immediate=True) as c:
            job = get_job(c, u, job_id)
            current_ver = int(job.get("row_version") or 1)
            _enforce_version_match(
                expected_ver=expected_ver,
                current_ver=current_ver,
                resource_type="job",
                resource_id=job_id,
                operation=op,
                u=u,
            )
            if job["state"] in ("closed", "completed"):
                raise HTTPException(409, "Cannot modify metadata on a closed or completed drive")
            new_title = body.title.strip() if body.title is not None else job["title"]
            new_kind = body.opportunity_kind if body.opportunity_kind is not None else (job.get("opportunity_kind") or "full_time")
            new_loc = body.location.strip() if body.location is not None else (job.get("location") or "")
            new_desc = body.description.strip() if body.description is not None else (job.get("description") or "")
            new_date = body.date_text if body.date_text is not None else job["date_text"]
            _validate_drive_dates_and_restrictions(
                new_date,
                job.get("application_open_date"),
                job.get("application_close_date"),
                job.get("allowed_branches") or [],
                job.get("allowed_graduation_years") or [],
                job.get("required_skills") or [],
                job.get("required_skill_levels") or {},
            )
            upd = c.execute(
                "UPDATE jobs SET title=?, opportunity_kind=?, location=?, description=?, date_text=?, row_version=row_version+1 "
                "WHERE id=? AND tenant_id=? AND row_version=?",
                (new_title, new_kind, new_loc, new_desc, new_date, job_id, u["tenant_id"], current_ver),
            )
            _assert_atomic_update(upd, precondition_supplied=expected_ver is not None, resource_type="job", resource_id=job_id)
            new_ver = current_ver + 1
            log_event(c, u["tenant_id"], u["id"], "drive.metadata_updated", {"job_id": job_id, "title": new_title, "row_version": new_ver})
            updated = get_job(c, u, job_id)
    except _ConcurrencyConflict as exc:
        _record_concurrency_conflict(
            u=u, operation=op, status_code=exc.status_code, failure_code=exc.failure_code,
            detail=exc.detail, resource_type=exc.resource_type, resource_id=exc.resource_id, expected_version=expected_ver,
        )
        raise HTTPException(exc.status_code, exc.detail)
    _set_etag(response, new_ver)
    return updated


@app.get("/api/mentor/assignments")
def list_mentor_assignments(u=Depends(principal)):
    role_check(u, "reviewer", "officer", "college_admin")
    with connection() as c:
        if u["role"] == "reviewer":
            rows = c.execute(
                "SELECT ma.*, m.name AS mentor_name, s.name AS student_name, s.branch AS student_branch, s.academic_verified "
                "FROM mentor_assignments ma "
                "JOIN users m ON m.id=ma.mentor_id AND m.tenant_id=ma.tenant_id "
                "JOIN users s ON s.id=ma.student_id AND s.tenant_id=ma.tenant_id "
                "WHERE ma.tenant_id=? AND ma.mentor_id=? AND ma.status='active' AND s.is_active=TRUE AND s.erased_at IS NULL "
                "ORDER BY s.name ASC",
                (u["tenant_id"], u["id"]),
            ).fetchall()
        else:
            rows = c.execute(
                "SELECT ma.*, m.name AS mentor_name, s.name AS student_name, s.branch AS student_branch, s.academic_verified "
                "FROM mentor_assignments ma "
                "JOIN users m ON m.id=ma.mentor_id AND m.tenant_id=ma.tenant_id "
                "JOIN users s ON s.id=ma.student_id AND s.tenant_id=ma.tenant_id "
                "WHERE ma.tenant_id=? AND s.is_active=TRUE AND s.erased_at IS NULL "
                "ORDER BY ma.status ASC, m.name ASC, s.name ASC",
                (u["tenant_id"],),
            ).fetchall()
    return {"assignments": [as_dict(r) for r in rows]}


@app.post("/api/mentor/assignments", status_code=201)
def create_or_update_mentor_assignment(body: MentorAssignmentInput, u=Depends(principal)):
    role_check(u, "officer", "college_admin")
    if body.mentor_id == body.student_id:
        raise HTTPException(409, "A user cannot be assigned as their own mentor")
    now = utc_now()
    with connection() as c:
        mentor = c.execute(
            "SELECT id, name, role, is_active, erased_at FROM users WHERE id=? AND tenant_id=?",
            (body.mentor_id, u["tenant_id"]),
        ).fetchone()
        student = c.execute(
            "SELECT id, name, role, is_active, erased_at FROM users WHERE id=? AND tenant_id=?",
            (body.student_id, u["tenant_id"]),
        ).fetchone()
        if not mentor or not mentor["is_active"] or mentor["erased_at"] is not None or mentor["role"] not in ("reviewer", "officer", "college_admin"):
            raise HTTPException(404, "Eligible mentor/reviewer not found in this college workspace")
        if not student or not student["is_active"] or student["erased_at"] is not None or student["role"] != "student":
            raise HTTPException(404, "Active student not found in this college workspace")
        existing = c.execute(
            "SELECT id FROM mentor_assignments WHERE tenant_id=? AND mentor_id=? AND student_id=?",
            (u["tenant_id"], body.mentor_id, body.student_id),
        ).fetchone()
        if existing:
            c.execute(
                "UPDATE mentor_assignments SET status=?, note=?, assigned_by=?, updated_at=? WHERE id=? AND tenant_id=?",
                (body.status, body.note.strip(), u["id"], now, existing["id"], u["tenant_id"]),
            )
            aid = existing["id"]
        else:
            cur = c.execute(
                "INSERT INTO mentor_assignments(tenant_id, mentor_id, student_id, assigned_by, status, note, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (u["tenant_id"], body.mentor_id, body.student_id, u["id"], body.status, body.note.strip(), now, now),
            )
            aid = cur.lastrowid
        log_event(
            c, u["tenant_id"], u["id"], "mentor.assignment_updated",
            {"assignment_id": aid, "mentor_id": body.mentor_id, "student_id": body.student_id, "status": body.status},
        )
    return {
        "id": aid,
        "mentor_id": body.mentor_id,
        "mentor_name": mentor["name"],
        "student_id": body.student_id,
        "student_name": student["name"],
        "status": body.status,
    }


@app.get("/api/students/{student_id}/learning-actions")
def list_student_learning_actions(student_id: int, u=Depends(principal)):
    role_check(u, "reviewer", "officer", "college_admin")
    student_scope(u, student_id)
    with connection() as c:
        rows = [
            as_dict(r)
            for r in c.execute(
                "SELECT la.*, mb.name AS mentor_feedback_by_name "
                "FROM learning_actions la "
                "LEFT JOIN users mb ON mb.id=la.mentor_feedback_by AND mb.tenant_id=la.tenant_id "
                "WHERE la.tenant_id=? AND la.user_id=? ORDER BY la.id DESC",
                (u["tenant_id"], student_id),
            ).fetchall()
        ]
        for r in rows:
            r["reference_resources"] = _parse_json_safe(r.get("reference_resources"), [])
    return {"student_id": student_id, "actions": rows}


@app.post("/api/learning/actions/{action_id}/feedback")
def add_learning_action_mentor_feedback(action_id: int, body: MentorFeedbackInput, u=Depends(principal)):
    role_check(u, "reviewer", "officer", "college_admin")
    op = f"POST:/api/learning/actions/{action_id}/feedback"
    now = utc_now()
    override_reason = body.override_reason.strip()
    with connection(immediate=True) as c:
        row = c.execute(
            "SELECT id, user_id, skill, mentor_feedback_by FROM learning_actions WHERE id=? AND tenant_id=?",
            (action_id, u["tenant_id"]),
        ).fetchone()
        if not row:
            raise HTTPException(404, "Learning action not found")
        student_id = int(row["user_id"])
        if student_id == int(u["id"]):
            raise HTTPException(403, "Self-feedback is prohibited")

        # Block unresolved COI conflicts and non-mentor conflict declarations (never leak rationale)
        coi_conflict = c.execute(
            "SELECT declaration_status, conflict_reason_code FROM reviewer_coi_declarations "
            "WHERE tenant_id=? AND reviewer_id=? AND student_id=? AND ("
            "  declaration_status IN ('conflict_declared','review_declined','reassigned_pending') "
            "  OR (declaration_status <> 'no_known_conflict' AND conflict_reason_code <> 'mentor_or_supervisor')"
            ") LIMIT 1",
            (u["tenant_id"], u["id"], student_id),
        ).fetchone()
        if coi_conflict:
            log_security_failure(
                tenant_id=u["tenant_id"],
                actor_id=u["id"],
                operation=op,
                failure_code="MENTOR_FEEDBACK_COI_CONFLICT",
                http_status=403,
                detail=f"action#{action_id} student#{student_id} blocked by COI ({coi_conflict['conflict_reason_code']})",
            )
            raise HTTPException(403, "Feedback blocked by active reviewer conflict-of-interest record")

        assignment = c.execute(
            "SELECT id FROM mentor_assignments "
            "WHERE tenant_id=? AND mentor_id=? AND student_id=? AND status='active'",
            (u["tenant_id"], u["id"], student_id),
        ).fetchone()
        has_active_assignment = assignment is not None
        prev_by = row["mentor_feedback_by"]
        is_overwrite_other = prev_by is not None and int(prev_by) != int(u["id"])

        needs_override = (not has_active_assignment) or is_overwrite_other
        if u["role"] == "reviewer":
            if not has_active_assignment:
                log_security_failure(
                    tenant_id=u["tenant_id"],
                    actor_id=u["id"],
                    operation=op,
                    failure_code="MENTOR_ASSIGNMENT_REQUIRED",
                    http_status=403,
                    detail=f"reviewer#{u['id']} has no active assignment for student#{student_id}",
                )
                raise HTTPException(
                    403,
                    "Active mentor assignment is required to provide feedback for this student",
                )
            if is_overwrite_other:
                log_security_failure(
                    tenant_id=u["tenant_id"],
                    actor_id=u["id"],
                    operation=op,
                    failure_code="MENTOR_FEEDBACK_OVERWRITE_DENIED",
                    http_status=403,
                    detail=f"reviewer#{u['id']} denied overwrite of feedback authored by user#{prev_by}",
                )
                raise HTTPException(
                    403,
                    "Cannot overwrite another reviewer's mentor feedback without officer override",
                )
        elif needs_override and len(override_reason) < 6:
            raise HTTPException(
                422,
                "Officer/admin override requires override_reason of at least 6 characters",
            )

        fb = body.feedback.strip()
        c.execute(
            "UPDATE learning_actions SET mentor_feedback=?, mentor_feedback_by=?, mentor_feedback_at=?, updated_at=? "
            "WHERE id=? AND tenant_id=?",
            (fb, u["id"], now, now, action_id, u["tenant_id"]),
        )
        audit_action = "mentor.learning_feedback_override" if needs_override else "mentor.learning_feedback"
        audit_payload = {
            "action_id": action_id,
            "student_id": student_id,
            "skill": row["skill"],
            "previous_feedback_by": prev_by,
            "override": needs_override,
        }
        if needs_override:
            audit_payload["override_reason_sha256"] = hashlib.sha256(override_reason.encode("utf-8")).hexdigest()
            audit_payload["override_reason_len"] = len(override_reason)
        log_event(c, u["tenant_id"], u["id"], audit_action, audit_payload)
    return {
        "action_id": action_id,
        "mentor_feedback": fb,
        "mentor_feedback_by": u["id"],
        "mentor_feedback_by_name": u["name"],
        "mentor_feedback_at": now,
        "override": needs_override,
        "advisory_only": True,
    }


@app.get("/api/mocks/review-history")
def list_mock_review_history(u=Depends(principal)):
    role_check(u, "reviewer", "officer", "college_admin")
    with connection() as c:
        rows = [
            as_dict(r)
            for r in c.execute(
                "SELECT mr.id, mr.mock_id, mr.reviewer_id, rv.name AS reviewer_name, mr.feedback, "
                "mr.readiness_rating, mr.reviewed_at, m.role, m.user_id AS student_id, st.name AS student_name "
                "FROM mock_reviews mr "
                "JOIN mocks m ON m.id=mr.mock_id AND m.tenant_id=mr.tenant_id "
                "JOIN users st ON st.id=m.user_id AND st.tenant_id=m.tenant_id "
                "JOIN users rv ON rv.id=mr.reviewer_id AND rv.tenant_id=mr.tenant_id "
                "WHERE mr.tenant_id=? AND st.is_active=TRUE AND st.erased_at IS NULL "
                "ORDER BY mr.id DESC LIMIT 100",
                (u["tenant_id"],),
            ).fetchall()
        ]
    return {"reviews": rows}


@app.get("/api/escalations")
def list_escalations(u=Depends(principal)):
    role_check(u, "reviewer", "officer", "college_admin")
    with connection() as c:
        if u["role"] == "reviewer":
            rows = c.execute(
                "SELECT e.*, rb.name AS raised_by_name, rs.name AS resolved_by_name "
                "FROM workflow_escalations e "
                "JOIN users rb ON rb.id=e.raised_by AND rb.tenant_id=e.tenant_id "
                "LEFT JOIN users rs ON rs.id=e.resolved_by AND rs.tenant_id=e.tenant_id "
                "WHERE e.tenant_id=? AND e.raised_by=? ORDER BY e.id DESC",
                (u["tenant_id"], u["id"]),
            ).fetchall()
        else:
            rows = c.execute(
                "SELECT e.*, rb.name AS raised_by_name, rs.name AS resolved_by_name "
                "FROM workflow_escalations e "
                "JOIN users rb ON rb.id=e.raised_by AND rb.tenant_id=e.tenant_id "
                "LEFT JOIN users rs ON rs.id=e.resolved_by AND rs.tenant_id=e.tenant_id "
                "WHERE e.tenant_id=? ORDER BY e.id DESC",
                (u["tenant_id"],),
            ).fetchall()
    return {"escalations": [as_dict(r) for r in rows]}


@app.post("/api/escalations", status_code=201)
def create_escalation(body: EscalationCreateInput, u=Depends(principal)):
    role_check(u, "reviewer", "officer", "college_admin")
    now = utc_now()
    with connection() as c:
        tbl_map = {
            "evidence": "evidence",
            "application": "applications",
            "student": "users",
            "drive": "jobs",
            "coi": "reviewer_coi_declarations",
        }
        target_tbl = tbl_map[body.target_type]
        if not c.execute(f"SELECT 1 FROM {target_tbl} WHERE id=? AND tenant_id=?", (body.target_id, u["tenant_id"])).fetchone():
            raise HTTPException(404, f"Escalation target {body.target_type}#{body.target_id} not found")
        cur = c.execute(
            """
            INSERT INTO workflow_escalations(
                tenant_id, raised_by, target_type, target_id, category, summary, status, row_version, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, 'open', 1, ?, ?)
            """,
            (u["tenant_id"], u["id"], body.target_type, body.target_id, body.category, body.summary.strip(), now, now),
        )
        log_event(
            c, u["tenant_id"], u["id"], "workflow.escalation_created",
            {"escalation_id": cur.lastrowid, "target_type": body.target_type, "target_id": body.target_id, "category": body.category},
        )
        row = c.execute("SELECT * FROM workflow_escalations WHERE id=? AND tenant_id=?", (cur.lastrowid, u["tenant_id"])).fetchone()
    return as_dict(row)


@app.patch("/api/escalations/{esc_id}")
def update_escalation(
    esc_id: int,
    body: EscalationUpdateInput,
    response: Response,
    if_match: str | None = Header(default=None, alias="If-Match"),
    u=Depends(principal),
):
    role_check(u, "officer", "college_admin")
    op = f"PATCH:/api/escalations/{esc_id}"
    expected_ver = _resolve_expected_version(if_match, body.expected_version, operation=op, u=u)
    now = utc_now()
    try:
        with connection(immediate=True) as c:
            row = c.execute("SELECT * FROM workflow_escalations WHERE id=? AND tenant_id=?", (esc_id, u["tenant_id"])).fetchone()
            if not row:
                raise HTTPException(404, "Escalation not found")
            current_ver = int(row["row_version"] or 1)
            _enforce_version_match(
                expected_ver=expected_ver, current_ver=current_ver, resource_type="escalation",
                resource_id=esc_id, operation=op, u=u,
            )
            if row["status"] in ("resolved", "dismissed"):
                raise HTTPException(409, f"Escalation is already in terminal state '{row['status']}'")
            resolved_by = u["id"] if body.status in ("resolved", "dismissed") else None
            resolved_at = now if body.status in ("resolved", "dismissed") else None
            upd = c.execute(
                "UPDATE workflow_escalations SET status=?, resolution_note=?, resolved_by=?, resolved_at=?, updated_at=?, row_version=row_version+1 "
                "WHERE id=? AND tenant_id=? AND row_version=?",
                (body.status, body.resolution_note.strip(), resolved_by, resolved_at, now, esc_id, u["tenant_id"], current_ver),
            )
            _assert_atomic_update(upd, precondition_supplied=expected_ver is not None, resource_type="escalation", resource_id=esc_id)
            new_ver = current_ver + 1
            log_event(
                c, u["tenant_id"], u["id"], "workflow.escalation_updated",
                {"escalation_id": esc_id, "status": body.status, "row_version": new_ver},
            )
    except _ConcurrencyConflict as exc:
        _record_concurrency_conflict(
            u=u, operation=op, status_code=exc.status_code, failure_code=exc.failure_code,
            detail=exc.detail, resource_type=exc.resource_type, resource_id=exc.resource_id, expected_version=expected_ver,
        )
        raise HTTPException(exc.status_code, exc.detail)
    _set_etag(response, new_ver)
    return {"id": esc_id, "status": body.status, "resolution_note": body.resolution_note.strip(), "row_version": new_ver}


def _compute_institutional_report(c, u: dict, filters: dict | None = None) -> dict:
    snap = intel.load_tenant_snapshot(c, u["tenant_id"], utc_now())
    return intel.build_institutional_intelligence(snap, u["role"], int(u["id"]), _skill_domain, filters=filters)


@app.get("/api/reports/institutional")
def get_institutional_report(
    branch: str = "",
    department: str = "",
    graduation_year: int | None = None,
    job_id: int | None = None,
    skill_category: str = "",
    evidence_status: str = "",
    u=Depends(principal),
):
    role_check(u, "reviewer", "officer", "college_admin")
    if evidence_status and evidence_status not in ("submitted", "verified", "rejected"):
        raise HTTPException(422, "Invalid evidence_status filter")
    filters = {
        "branch": branch,
        "department": department,
        "graduation_year": graduation_year,
        "job_id": job_id,
        "skill_category": skill_category,
        "evidence_status": evidence_status,
    }
    with connection() as c:
        return _compute_institutional_report(c, u, filters=filters)


_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n")


def _sanitize_csv_cell(val) -> object:
    """Neutralize spreadsheet formula injection while preserving numeric values and DB integrity."""
    if isinstance(val, bool):
        return str(val)
    if isinstance(val, (int, float)):
        return val
    if val is None:
        return ""
    s = str(val)
    if not s:
        return s
    stripped = s.lstrip(" \t\r\n\x0b\x0c")
    dangerous = (
        s.startswith(_CSV_FORMULA_PREFIXES)
        or (bool(stripped) and stripped[0] in ("=", "+", "-", "@"))
        or bool(re.search(r"[\r\n][ \t]*[=+\-@]", s))
    )
    if dangerous:
        return "'" + s
    return s


def _csv_metric(val, *, suppressed_token: str = "<3 (suppressed)", is_ratio: bool = False):
    if val is None:
        return "" if is_ratio else suppressed_token
    return val


@app.get("/api/reports/institutional/export")
def export_institutional_report(
    format: Literal["json", "csv"] = "json",
    branch: str = "",
    department: str = "",
    graduation_year: int | None = None,
    job_id: int | None = None,
    skill_category: str = "",
    evidence_status: str = "",
    u=Depends(principal),
):
    role_check(u, "officer", "college_admin")
    if evidence_status and evidence_status not in ("submitted", "verified", "rejected"):
        raise HTTPException(422, "Invalid evidence_status filter")
    filters = {
        "branch": branch,
        "department": department,
        "graduation_year": graduation_year,
        "job_id": job_id,
        "skill_category": skill_category,
        "evidence_status": evidence_status,
    }
    with connection() as c:
        rep = _compute_institutional_report(c, u, filters=filters)
    if format == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)

        def _row(section, name, metric, value):
            w.writerow([
                _sanitize_csv_cell(section),
                _sanitize_csv_cell(name),
                _sanitize_csv_cell(metric),
                _sanitize_csv_cell(value),
            ])

        _row("section", "name", "metric", "value")
        ps = rep.get("privacy_suppression") or {}
        sup_tok = ps.get("display_token") or "<3 (suppressed)"
        _row("privacy_suppression", "cohort", "suppressed", ps.get("cohort_suppressed", False))
        _row("privacy_suppression", "complementary", "applied", ps.get("complementary_suppression_applied", False))
        ev = rep["student_skill_and_evidence_summary"]
        _row("summary", "students", "active_students", _csv_metric(ev["active_students"], suppressed_token=sup_tok))
        for k, v in ev["skill_state_counts"].items():
            _row("skill_state", k, "count", _csv_metric(v, suppressed_token=sup_tok))
        for k, v in ev["evidence_by_status"].items():
            _row("evidence_status", k, "count", _csv_metric(v, suppressed_token=sup_tok))
        for row in rep["review_workload"]:
            _row("review_workload", row["reviewer_name"], "verified_count", _csv_metric(row["verified_count"], suppressed_token=sup_tok))
            _row("review_workload", row["reviewer_name"], "rejected_count", _csv_metric(row["rejected_count"], suppressed_token=sup_tok))
            _row("review_workload", row["reviewer_name"], "assigned_pending", _csv_metric(row["assigned_pending"], suppressed_token=sup_tok))
            _row("review_workload", row["reviewer_name"], "coi_declarations_count", _csv_metric(row["coi_declarations_count"], suppressed_token=sup_tok))
        for g in rep["skill_gap_summary"]:
            _row("skill_gap", g["skill"], "missing", _csv_metric(g["missing"], suppressed_token=sup_tok))
            _row("skill_gap", g["skill"], "verified", _csv_metric(g["verified"], suppressed_token=sup_tok))
            _row("skill_gap", g["skill"], "evidence_linked", _csv_metric(g["evidence_linked"], suppressed_token=sup_tok))
        for dr in rep["drive_participation_and_eligibility"]:
            lbl = f"{dr['company']} - {dr['title']}"
            _row("drive_eligibility", lbl, "eligible", _csv_metric(dr["eligible_count"], suppressed_token=sup_tok))
            _row("drive_eligibility", lbl, "ineligible", _csv_metric(dr["ineligible_count"], suppressed_token=sup_tok))
            _row("drive_eligibility", lbl, "unknown_pending_verification", _csv_metric(dr["unknown_pending_verification_count"], suppressed_token=sup_tok))
            _row("drive_eligibility", lbl, "applications", _csv_metric(dr["applications_count"], suppressed_token=sup_tok))
            _row("drive_eligibility", lbl, "conversion_rate", _csv_metric(dr["application_conversion_rate"], is_ratio=True))
        for st_k, st_v in (rep.get("interview_progress") or {}).items():
            for mk, mv in st_v.items():
                _row("interview_progress", st_k, mk, _csv_metric(mv, suppressed_token=sup_tok))
        oa = rep.get("offer_outcomes_and_placement_activity") or {}
        for ok_k, ok_v in (oa.get("offers_by_kind") or {}).items():
            for mk, mv in ok_v.items():
                _row("offers", ok_k, mk, _csv_metric(mv, suppressed_token=sup_tok))
        for ap_k, ap_v in (oa.get("appeals") or {}).items():
            _row("appeals", ap_k, "count", _csv_metric(ap_v, suppressed_token=sup_tok))
        _row("escalations", "open", "count", _csv_metric(oa.get("open_escalations"), suppressed_token=sup_tok))
        for bg in rep["subgroup_breakdowns"]["by_branch"]:
            _row("subgroup_branch", bg["group"], "students", bg["students"]["display"])
            _row("subgroup_branch", bg["group"], "students_with_verified_skill", bg["students_with_verified_skill"]["display"])
        for yg in rep["subgroup_breakdowns"]["by_graduation_year"]:
            _row("subgroup_grad_year", yg["group"], "students", yg["students"]["display"])
        dq = rep["data_quality_and_missing_indicators"]
        _row("data_quality", "students", "unverified_academics_count", _csv_metric(dq["unverified_academics_count"], suppressed_token=sup_tok))
        _row("data_quality", "students", "unset_graduation_year_count", _csv_metric(dq["unset_graduation_year_count"], suppressed_token=sup_tok))
        _row("meta", "engine", "version", rep["engine_version"])
        _row("meta", "output_digest_sha256", "digest", rep["output_digest_sha256"])
        return Response(
            content=buf.getvalue(),
            media_type="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": 'attachment; filename="skillgraph-institutional-report.csv"',
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
            },
        )
    return Response(
        content=json.dumps(rep, indent=2) + "\n",
        media_type="application/json",
        headers={
            "Content-Disposition": 'attachment; filename="skillgraph-institutional-report.json"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


# ---------- Batch 7: Deterministic Product Intelligence Endpoints ----------

class RecommendationDecisionInput(BaseModel):
    recommendation_key: str = Field(min_length=4, max_length=200)
    skill: str = Field(min_length=2, max_length=70)
    job_id: int | None = Field(default=None, ge=1)
    decision: Literal["accepted", "dismissed"]
    reason: str = Field(default="", max_length=400)
    create_learning_action: bool = True


@app.get("/api/students/{student_id}/skill-profile")
def get_student_skill_profile_endpoint(student_id: int, u=Depends(principal)):
    student_scope(u, student_id)
    with connection() as c:
        bundle = intel.load_student_bundle(c, u["tenant_id"], student_id, utc_now())
        if not bundle:
            raise HTTPException(404, "Student not found")
        return intel.build_student_skill_profile(bundle, _skill_domain)


@app.get("/api/me/skill-profile")
def get_my_skill_profile(u=Depends(principal)):
    role_check(u, "student")
    return get_student_skill_profile_endpoint(u["id"], u)


@app.get("/api/me/recommendations")
def get_my_recommendations(
    job_id: int | None = None,
    include_dismissed: bool = False,
    u=Depends(principal),
):
    role_check(u, "student")
    with connection() as c:
        if job_id is not None:
            get_job(c, u, job_id)
        bundle = intel.load_student_bundle(c, u["tenant_id"], u["id"], utc_now())
        if not bundle:
            raise HTTPException(404, "Student not found")
        jobs = intel.load_jobs_for_tenant(c, u["tenant_id"], job_id=job_id)
        return intel.build_learning_recommendations(
            bundle, jobs, _skill_domain, _local_resources_for_skill, include_dismissed=include_dismissed
        )


@app.post("/api/me/recommendations/decision")
def decide_my_recommendation(body: RecommendationDecisionInput, u=Depends(principal)):
    role_check(u, "student")
    now = utc_now()
    skill_norm = _normalize_skill(body.skill)
    rec_key = body.recommendation_key.strip()
    reason_clean = body.reason.strip()
    with connection(immediate=True) as c:
        if body.job_id is not None:
            get_job(c, u, body.job_id)
        bundle = intel.load_student_bundle(c, u["tenant_id"], u["id"], now)
        if not bundle:
            raise HTTPException(404, "Student not found")
        jobs = intel.load_jobs_for_tenant(c, u["tenant_id"], job_id=body.job_id)
        valid_recs = intel.build_learning_recommendations(
            bundle, jobs, _skill_domain, _local_resources_for_skill, include_dismissed=True
        )["recommendations"]
        matched_rec = next(
            (
                r for r in valid_recs
                if r["recommendation_key"] == rec_key
                and str(r["skill"]).strip().casefold() == skill_norm.strip().casefold()
                and r["target_job_id"] == body.job_id
            ),
            None,
        )
        if matched_rec is None:
            raise HTTPException(
                422,
                "recommendation_key does not match an active deterministic recommendation for the authenticated student",
            )
        existing = c.execute(
            "SELECT id, learning_action_id FROM learning_recommendation_decisions "
            "WHERE tenant_id=? AND user_id=? AND recommendation_key=?",
            (u["tenant_id"], u["id"], rec_key),
        ).fetchone()
        action_id = existing["learning_action_id"] if existing else None

        if body.decision == "accepted" and body.create_learning_action and action_id is None:
            res = _local_resources_for_skill(skill_norm)
            objective = f"Build verifiable evidence for {skill_norm}"
            cur_la = c.execute(
                """
                INSERT INTO learning_actions(
                    tenant_id, user_id, job_id, skill, objective, description,
                    suggested_activity, reference_resources, target_date, status,
                    completion_notes, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, 'planned', '', ?, ?)
                """,
                (
                    u["tenant_id"],
                    u["id"],
                    body.job_id,
                    skill_norm,
                    objective,
                    f"Created from deterministic recommendation ({rec_key}). Preparation only; human review required.",
                    res["suggested_activity"],
                    json.dumps(res["reference_resources"]),
                    now,
                    now,
                ),
            )
            action_id = int(cur_la.lastrowid)

        if existing:
            c.execute(
                "UPDATE learning_recommendation_decisions SET decision=?, reason=?, learning_action_id=?, "
                "engine_version=?, updated_at=? WHERE id=? AND tenant_id=?",
                (body.decision, reason_clean, action_id, intel.INTELLIGENCE_ENGINE_VERSION, now, existing["id"], u["tenant_id"]),
            )
            dec_id = int(existing["id"])
        else:
            cur_dec = c.execute(
                """
                INSERT INTO learning_recommendation_decisions(
                    tenant_id, user_id, recommendation_key, skill, job_id, decision,
                    learning_action_id, reason, engine_version, decided_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    u["tenant_id"], u["id"], rec_key, skill_norm, body.job_id,
                    body.decision, action_id, reason_clean, intel.INTELLIGENCE_ENGINE_VERSION, now, now,
                ),
            )
            dec_id = int(cur_dec.lastrowid)

        out_obj = {
            "id": dec_id,
            "recommendation_key": rec_key,
            "skill": skill_norm,
            "job_id": body.job_id,
            "decision": body.decision,
            "learning_action_id": action_id,
            "engine_version": intel.INTELLIGENCE_ENGINE_VERSION,
            "non_guarantee_notice": "Accepting or completing a learning action does NOT guarantee verified status or placement.",
        }
        snap_id = intel.record_intelligence_snapshot(
            c,
            u["tenant_id"],
            u["id"],
            u["id"],
            "recommendation_decision",
            body.model_dump(),
            out_obj,
            {"taxonomy_version": intel.TAXONOMY_VERSION},
            {"decision": body.decision, "skill": skill_norm, "learning_action_id": action_id},
            now,
        )
        log_event(
            c, u["tenant_id"], u["id"], "intelligence.recommendation_decided",
            {"decision_id": dec_id, "snapshot_id": snap_id, "skill": skill_norm, "decision": body.decision, "learning_action_id": action_id},
        )
    return {**out_obj, "snapshot_id": snap_id}


@app.get("/api/students/{student_id}/placement-matches")
def get_student_placement_matches(
    student_id: int,
    job_id: int | None = None,
    opportunity_kind: str = "",
    state: str = "",
    u=Depends(principal),
):
    student_scope(u, student_id)
    with connection() as c:
        if job_id is not None:
            get_job(c, u, job_id)
        bundle = intel.load_student_bundle(c, u["tenant_id"], student_id, utc_now())
        if not bundle:
            raise HTTPException(404, "Student not found")
        jobs = intel.load_jobs_for_tenant(c, u["tenant_id"], job_id=job_id)
        if opportunity_kind:
            jobs = [j for j in jobs if (j.get("opportunity_kind") or "full_time") == opportunity_kind]
        if state:
            jobs = [j for j in jobs if j.get("state") == state]
        matches = [
            intel.evaluate_placement_match(bundle, j, _skill_domain, _local_resources_for_skill)
            for j in jobs
        ]
    return {
        "engine_version": intel.INTELLIGENCE_ENGINE_VERSION,
        "student": {"id": bundle["student"]["id"], "name": bundle["student"]["name"], "branch": bundle["student"]["branch"]},
        "ranking_disabled": True,
        "hidden_scoring_disabled": True,
        "total": len(matches),
        "matches": matches,
    }


@app.get("/api/me/placement-matches")
def get_my_placement_matches(
    job_id: int | None = None,
    opportunity_kind: str = "",
    state: str = "",
    u=Depends(principal),
):
    role_check(u, "student")
    return get_student_placement_matches(u["id"], job_id=job_id, opportunity_kind=opportunity_kind, state=state, u=u)


@app.get("/api/jobs/{job_id}/placement-matches")
def get_job_placement_matches(job_id: int, u=Depends(principal)):
    role_check(u, "officer", "college_admin")
    with connection() as c:
        job = get_job(c, u, job_id)
        snap = intel.load_tenant_snapshot(c, u["tenant_id"], utc_now())
        matches_out = []
        counts = {"eligible": 0, "ineligible": 0, "unknown_pending_verification": 0}
        skill_ver_counts = {rs: 0 for rs in job["required_skills"]}
        for st in sorted(snap["students"], key=lambda x: str(x["name"]).casefold()):
            sid = int(st["id"])
            bundle = {
                "tenant_id": u["tenant_id"],
                "student": st,
                "profile": snap["profiles_by_uid"].get(sid) or {},
                "claims": snap["claims_by_uid"].get(sid, []),
                "evidences": snap["evidences_by_uid"].get(sid, []),
                "experiences": snap["experiences_by_uid"].get(sid, []),
                "learning_actions": [a for a in snap["learning_actions"] if int(a["user_id"]) == sid],
                "recommendation_decisions": [],
                "applications": [a for a in snap["applications"] if int(a["user_id"]) == sid],
                "schedules": [sc for sc in snap["schedules"] if int(sc["user_id"]) == sid],
                "offers": [o for o in snap["offers"] if int(o["user_id"]) == sid],
                "appeals": [ap for ap in snap["appeals"] if int(ap["user_id"]) == sid],
                "now_iso": snap["now_iso"],
            }
            m = intel.evaluate_placement_match(bundle, job, _skill_domain, _local_resources_for_skill)
            counts[m["eligibility_result"]] = counts.get(m["eligibility_result"], 0) + 1
            for rs in m["supported_requirements"]:
                if rs in skill_ver_counts:
                    skill_ver_counts[rs] += 1
            matches_out.append({
                "student_id": sid,
                "name": st["name"],
                "branch": st["branch"],
                "academic_verified": bool(st["academic_verified"]),
                "match": m,
            })
        unresolved_levels = [
            {"skill": k, "requested_level": v, "status": "UNRESOLVED_FAIL_CLOSED"}
            for k, v in (job.get("required_skill_levels") or {}).items()
            if v != "verified"
        ]
    return {
        "engine_version": intel.INTELLIGENCE_ENGINE_VERSION,
        "job": job,
        "ranking_disabled": True,
        "hidden_scoring_disabled": True,
        "requirement_coverage": {
            "cohort_size": len(snap["students"]),
            "per_skill_verified_counts": skill_ver_counts,
            "unresolved_level_requirements": unresolved_levels,
            **counts,
        },
        "students": matches_out,
    }


@app.get("/api/students/{student_id}/readiness")
def get_student_readiness_endpoint(
    student_id: int,
    job_id: int | None = None,
    role_type: str = "",
    u=Depends(principal),
):
    student_scope(u, student_id)
    with connection() as c:
        if job_id is not None:
            get_job(c, u, job_id)
        bundle = intel.load_student_bundle(c, u["tenant_id"], student_id, utc_now())
        if not bundle:
            raise HTTPException(404, "Student not found")
        jobs = intel.load_jobs_for_tenant(c, u["tenant_id"])
        return intel.build_student_readiness(
            bundle, jobs, _skill_domain, _local_resources_for_skill, job_id=job_id, role_type=role_type or None
        )


@app.get("/api/me/readiness")
def get_my_readiness(job_id: int | None = None, role_type: str = "", u=Depends(principal)):
    role_check(u, "student")
    return get_student_readiness_endpoint(u["id"], job_id=job_id, role_type=role_type, u=u)


@app.get("/api/intelligence/fairness-audit")
def get_fairness_audit(u=Depends(principal)):
    role_check(u, "officer", "college_admin")
    with connection() as c:
        snap = intel.load_tenant_snapshot(c, u["tenant_id"], utc_now())
        return intel.run_fairness_consistency_audit(snap, _skill_domain)


@app.post("/api/intelligence/fairness-audit", status_code=201)
def record_fairness_audit_snapshot(u=Depends(principal)):
    role_check(u, "officer", "college_admin")
    now = utc_now()
    with connection(immediate=True) as c:
        snap = intel.load_tenant_snapshot(c, u["tenant_id"], now)
        audit_res = intel.run_fairness_consistency_audit(snap, _skill_domain)
        snap_id = intel.record_intelligence_snapshot(
            c,
            u["tenant_id"],
            None,
            u["id"],
            "fairness_audit",
            {"students": len(snap["students"]), "jobs": len(snap["jobs"]), "evidence": len(snap["all_evidences"])},
            audit_res,
            {"taxonomy_version": intel.TAXONOMY_VERSION, "jobs": [(j["id"], j["rule_version"]) for j in snap["jobs"]]},
            {
                "status": audit_res["status"],
                "determinism_verified": audit_res["determinism_verified"],
                "unsupported_differences_count": len(audit_res["unsupported_differences"]),
            },
            now,
        )
        log_event(
            c, u["tenant_id"], u["id"], "intelligence.fairness_audit_recorded",
            {"snapshot_id": snap_id, "status": audit_res["status"], "output_digest_sha256": audit_res["output_digest_sha256"]},
        )
    return {**audit_res, "snapshot_id": snap_id}


VALID_INTELLIGENCE_CALC_KINDS = frozenset({
    "skill_graph",
    "skill_profile",
    "skill_gap",
    "placement_match",
    "readiness",
    "institutional_report",
    "fairness_audit",
    "recommendation_decision",
})


@app.get("/api/intelligence/snapshots")
def list_intelligence_snapshots(
    calc_kind: str = "",
    limit: int = 50,
    u=Depends(principal),
):
    role_check(u, "officer", "college_admin")
    clamped = max(1, min(limit, 100))
    where = ["s.tenant_id=?"]
    params: list = [u["tenant_id"]]
    if calc_kind:
        if calc_kind not in VALID_INTELLIGENCE_CALC_KINDS:
            raise HTTPException(
                422,
                f"Invalid calc_kind '{calc_kind}'; allowed: {', '.join(sorted(VALID_INTELLIGENCE_CALC_KINDS))}",
            )
        where.append("s.calc_kind=?")
        params.append(calc_kind)
    params.append(clamped)
    with connection() as c:
        rows = [
            {
                **as_dict(r),
                "rule_versions": _parse_json_safe(r["rule_versions_json"], {}),
                "summary": _parse_json_safe(r["summary_json"], {}),
            }
            for r in c.execute(
                f"SELECT s.id, s.tenant_id, s.user_id, s.actor_id, a.name AS actor_name, s.calc_kind, "
                f"s.engine_version, s.input_digest_sha256, s.output_digest_sha256, "
                f"s.rule_versions_json, s.summary_json, s.created_at "
                f"FROM intelligence_snapshots s "
                f"JOIN users a ON a.id = s.actor_id AND a.tenant_id = s.tenant_id "
                f"WHERE {' AND '.join(where)} ORDER BY s.id DESC LIMIT ?",
                params,
            ).fetchall()
        ]
    return {"snapshots": rows}


register_engines_routes(app, principal, role_check)
register_agents_routes(app, principal, role_check)
