"""Environment-driven configuration with fail-closed production validation."""
from __future__ import annotations

import ipaddress
import os
import re
import secrets
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
_EPHEMERAL_SIGNING_KEY = secrets.token_urlsafe(48)
_TRUE_VALUES = {"1", "true", "yes", "on"}
_FALSE_VALUES = {"0", "false", "no", "off"}
_VALID_ENVS = {"development", "test", "production"}
_VALID_DB_BACKENDS = {"sqlite", "postgres"}
_VALID_RATE_LIMIT_BACKENDS = {"auto", "memory", "postgres"}
_VALID_STORAGE_BACKENDS = {"local", "s3"}
_VALID_PG_IDENT_RE = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")


def _parse_bool(raw: str | None, default: bool) -> bool:
    if raw is None or raw.strip() == "":
        return default
    val = raw.strip().lower()
    if val in _TRUE_VALUES:
        return True
    if val in _FALSE_VALUES:
        return False
    raise RuntimeError(f"Invalid boolean configuration value: {raw!r}")


def _parse_int(raw: str | None, default: int, minimum: int = 1) -> int:
    if raw is None or raw.strip() == "":
        return default
    val = int(raw.strip())
    if val < minimum:
        raise RuntimeError(f"Configuration integer must be >= {minimum}, got {val}")
    return val


@dataclass(frozen=True)
class Settings:
    env: str
    signing_key: str
    enable_demo: bool
    seed_demo: bool
    cookie_secure: bool
    allowed_origins: tuple[str, ...]
    max_upload_bytes: int
    upload_dir: Path
    session_ttl_seconds: int
    rate_limit_per_min: int
    auth_rate_limit_per_min: int
    lockout_threshold: int
    lockout_seconds: int
    log_format: str
    expose_docs: bool
    allow_self_registration: bool = False
    trusted_proxy_cidrs: tuple[str, ...] = ("127.0.0.1/32", "::1/128")
    db_backend: str = "sqlite"
    database_url: str = ""
    pg_app_role: str = "skillgraph_app"
    pg_pool_min: int = 1
    pg_pool_max: int = 10
    pg_connect_timeout: int = 5
    pg_statement_timeout_ms: int = 10000
    rate_limit_backend: str = "auto"
    rate_limit_max_rows: int = 50000
    rate_limit_expected_workers: int = 4
    storage_backend: str = "local"
    s3_endpoint_url: str = ""
    s3_public_endpoint_url: str = ""
    s3_bucket: str = ""
    s3_region: str = "us-east-1"
    s3_access_key_id: str = ""
    s3_secret_access_key: str = ""
    s3_prefix: str = "skillgraph-private"
    s3_use_path_style: bool = True
    s3_presign_ttl_seconds: int = 60
    s3_send_acl_header: bool = True
    s3_max_retries: int = 3
    # Local advisory AI runtime (disabled by default; zero paid cloud APIs)
    enable_ai_inference: bool = False
    enable_advisory_agents: bool = False
    local_llm_endpoint: str = ""
    local_llm_model_id: str = "local-deterministic-fallback"
    ai_inference_timeout_seconds: int = 15
    ai_queue_max_depth: int = 8
    # Governance lock guard — A7 is mandatorily disabled regardless of env
    enable_a7_predictive: bool = False

    @property
    def is_production(self) -> bool:
        return self.env == "production"

    @property
    def effective_signing_key(self) -> str:
        if self.signing_key:
            return self.signing_key
        if self.is_production:
            raise RuntimeError(
                "SKILLGRAPH_SIGNING_KEY must be set to a cryptographically random value "
                "of at least 32 characters in production."
            )
        return _EPHEMERAL_SIGNING_KEY


def load_settings() -> Settings:
    env = (os.environ.get("SKILLGRAPH_ENV") or "development").strip().lower()
    if env not in _VALID_ENVS:
        raise RuntimeError(f"Invalid SKILLGRAPH_ENV {env!r}; expected one of {sorted(_VALID_ENVS)}")

    is_prod = env == "production"
    signing_key = (os.environ.get("SKILLGRAPH_SIGNING_KEY") or "").strip()
    origins_raw = os.environ.get("SKILLGRAPH_ALLOWED_ORIGINS") or ""
    allowed_origins = tuple(
        o.strip().rstrip("/") for o in origins_raw.split(",") if o.strip()
    )
    upload_dir_raw = (os.environ.get("SKILLGRAPH_UPLOAD_DIR") or "").strip()
    upload_dir = Path(upload_dir_raw) if upload_dir_raw else (REPO_ROOT / "uploads")
    log_format = (os.environ.get("SKILLGRAPH_LOG_FORMAT") or "json").strip().lower()
    if log_format not in {"json", "text"}:
        log_format = "json"
    db_backend = (os.environ.get("SKILLGRAPH_DB_BACKEND") or "sqlite").strip().lower()
    if db_backend not in _VALID_DB_BACKENDS:
        raise RuntimeError(f"Invalid SKILLGRAPH_DB_BACKEND {db_backend!r}; expected sqlite or postgres")
    rate_limit_backend = (os.environ.get("SKILLGRAPH_RATE_LIMIT_BACKEND") or "auto").strip().lower()
    if rate_limit_backend not in _VALID_RATE_LIMIT_BACKENDS:
        raise RuntimeError(f"Invalid SKILLGRAPH_RATE_LIMIT_BACKEND {rate_limit_backend!r}; expected auto, memory, or postgres")
    storage_backend = (os.environ.get("SKILLGRAPH_STORAGE_BACKEND") or "local").strip().lower()
    if storage_backend not in _VALID_STORAGE_BACKENDS:
        raise RuntimeError(f"Invalid SKILLGRAPH_STORAGE_BACKEND {storage_backend!r}; expected local or s3")

    pg_app_role = (os.environ.get("SKILLGRAPH_PG_APP_ROLE") or "skillgraph_app").strip()
    if pg_app_role and not _VALID_PG_IDENT_RE.fullmatch(pg_app_role):
        raise RuntimeError(f"Invalid SKILLGRAPH_PG_APP_ROLE {pg_app_role!r}")

    pg_pool_min = _parse_int(os.environ.get("SKILLGRAPH_PG_POOL_MIN"), default=1, minimum=1)
    pg_pool_max = _parse_int(os.environ.get("SKILLGRAPH_PG_POOL_MAX"), default=10, minimum=1)
    if pg_pool_max < pg_pool_min:
        raise RuntimeError("SKILLGRAPH_PG_POOL_MAX must be >= SKILLGRAPH_PG_POOL_MIN")

    proxies_raw = os.environ.get("SKILLGRAPH_TRUSTED_PROXIES")
    if proxies_raw is None:
        proxies_raw = "127.0.0.1/32,::1/128"
    trusted_proxies: list[str] = []
    for item in proxies_raw.split(","):
        tok = item.strip()
        if not tok:
            continue
        net = ipaddress.ip_network(tok, strict=False)
        trusted_proxies.append(str(net))

    return Settings(
        env=env,
        signing_key=signing_key,
        enable_demo=_parse_bool(os.environ.get("SKILLGRAPH_ENABLE_DEMO"), default=not is_prod),
        seed_demo=_parse_bool(os.environ.get("SKILLGRAPH_SEED_DEMO"), default=not is_prod),
        cookie_secure=_parse_bool(os.environ.get("SKILLGRAPH_COOKIE_SECURE"), default=is_prod),
        allowed_origins=allowed_origins,
        max_upload_bytes=_parse_int(os.environ.get("SKILLGRAPH_MAX_UPLOAD_BYTES"), default=5 * 1024 * 1024, minimum=1024),
        upload_dir=upload_dir,
        session_ttl_seconds=_parse_int(os.environ.get("SKILLGRAPH_SESSION_TTL_SECONDS"), default=28800, minimum=300),
        rate_limit_per_min=_parse_int(os.environ.get("SKILLGRAPH_RATE_LIMIT_PER_MIN"), default=120, minimum=1),
        auth_rate_limit_per_min=_parse_int(os.environ.get("SKILLGRAPH_AUTH_RATE_LIMIT_PER_MIN"), default=30, minimum=1),
        lockout_threshold=_parse_int(os.environ.get("SKILLGRAPH_LOCKOUT_THRESHOLD"), default=5, minimum=1),
        lockout_seconds=_parse_int(os.environ.get("SKILLGRAPH_LOCKOUT_SECONDS"), default=900, minimum=10),
        log_format=log_format,
        expose_docs=_parse_bool(os.environ.get("SKILLGRAPH_EXPOSE_DOCS"), default=not is_prod),
        allow_self_registration=_parse_bool(os.environ.get("SKILLGRAPH_ALLOW_SELF_REGISTRATION"), default=not is_prod),
        trusted_proxy_cidrs=tuple(trusted_proxies),
        db_backend=db_backend,
        database_url=(os.environ.get("SKILLGRAPH_DATABASE_URL") or "").strip(),
        pg_app_role=pg_app_role,
        pg_pool_min=pg_pool_min,
        pg_pool_max=pg_pool_max,
        pg_connect_timeout=_parse_int(os.environ.get("SKILLGRAPH_PG_CONNECT_TIMEOUT"), default=5, minimum=1),
        pg_statement_timeout_ms=_parse_int(os.environ.get("SKILLGRAPH_PG_STATEMENT_TIMEOUT_MS"), default=10000, minimum=500),
        rate_limit_backend=rate_limit_backend,
        rate_limit_max_rows=_parse_int(os.environ.get("SKILLGRAPH_RATE_LIMIT_MAX_ROWS"), default=50000, minimum=100),
        rate_limit_expected_workers=_parse_int(os.environ.get("SKILLGRAPH_EXPECTED_WORKERS"), default=4, minimum=1),
        storage_backend=storage_backend,
        s3_endpoint_url=(os.environ.get("SKILLGRAPH_S3_ENDPOINT_URL") or "").strip().rstrip("/"),
        s3_public_endpoint_url=(os.environ.get("SKILLGRAPH_S3_PUBLIC_ENDPOINT_URL") or "").strip().rstrip("/"),
        s3_bucket=(os.environ.get("SKILLGRAPH_S3_BUCKET") or "").strip(),
        s3_region=(os.environ.get("SKILLGRAPH_S3_REGION") or "us-east-1").strip(),
        s3_access_key_id=(os.environ.get("SKILLGRAPH_S3_ACCESS_KEY_ID") or "").strip(),
        s3_secret_access_key=(os.environ.get("SKILLGRAPH_S3_SECRET_ACCESS_KEY") or "").strip(),
        s3_prefix=(os.environ.get("SKILLGRAPH_S3_PREFIX") or "skillgraph-private").strip("/"),
        s3_use_path_style=_parse_bool(os.environ.get("SKILLGRAPH_S3_USE_PATH_STYLE"), default=True),
        s3_presign_ttl_seconds=_parse_int(os.environ.get("SKILLGRAPH_S3_PRESIGN_TTL_SECONDS"), default=60, minimum=10),
        s3_send_acl_header=_parse_bool(os.environ.get("SKILLGRAPH_S3_SEND_ACL_HEADER"), default=True),
        s3_max_retries=_parse_int(os.environ.get("SKILLGRAPH_S3_MAX_RETRIES"), default=3, minimum=1),
        enable_ai_inference=_parse_bool(os.environ.get("SKILLGRAPH_ENABLE_AI_INFERENCE"), default=False),
        enable_advisory_agents=_parse_bool(os.environ.get("SKILLGRAPH_ENABLE_ADVISORY_AGENTS"), default=False),
        local_llm_endpoint=(os.environ.get("SKILLGRAPH_LOCAL_LLM_ENDPOINT") or "").strip().rstrip("/"),
        local_llm_model_id=(os.environ.get("SKILLGRAPH_LOCAL_LLM_MODEL_ID") or "local-deterministic-fallback").strip(),
        ai_inference_timeout_seconds=_parse_int(
            os.environ.get("SKILLGRAPH_AI_INFERENCE_TIMEOUT_SECONDS"), default=15, minimum=1
        ),
        ai_queue_max_depth=_parse_int(
            os.environ.get("SKILLGRAPH_AI_QUEUE_MAX_DEPTH"), default=8, minimum=1
        ),
        enable_a7_predictive=_parse_bool(os.environ.get("SKILLGRAPH_ENABLE_A7_PREDICTIVE"), default=False),
    )


def _is_loopback_endpoint(url: str) -> bool:
    """Return True only when url points to a loopback/localhost address (no external paid APIs)."""
    from urllib.parse import urlparse

    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return False
    host = parsed.hostname.strip().lower()
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def validate_production_config(settings: Settings | None = None) -> Settings:
    cfg = settings or load_settings()
    if cfg.db_backend == "postgres" and not cfg.database_url:
        raise RuntimeError("SKILLGRAPH_DATABASE_URL must be configured when SKILLGRAPH_DB_BACKEND=postgres.")
    if cfg.rate_limit_backend == "postgres" and cfg.db_backend != "postgres":
        raise RuntimeError("SKILLGRAPH_RATE_LIMIT_BACKEND=postgres requires SKILLGRAPH_DB_BACKEND=postgres.")
    if cfg.storage_backend == "s3":
        missing = [
            name
            for name, val in (
                ("SKILLGRAPH_S3_ENDPOINT_URL", cfg.s3_endpoint_url),
                ("SKILLGRAPH_S3_BUCKET", cfg.s3_bucket),
                ("SKILLGRAPH_S3_ACCESS_KEY_ID", cfg.s3_access_key_id),
                ("SKILLGRAPH_S3_SECRET_ACCESS_KEY", cfg.s3_secret_access_key),
            )
            if not val
        ]
        if missing:
            raise RuntimeError(
                f"Fail-closed storage configuration error: missing {', '.join(missing)} for SKILLGRAPH_STORAGE_BACKEND=s3."
            )
        if not cfg.s3_endpoint_url.startswith(("https://", "http://")):
            raise RuntimeError("SKILLGRAPH_S3_ENDPOINT_URL must start with https:// or http://")
    if cfg.enable_a7_predictive:
        raise RuntimeError(
            "Governance lock violation: A7 (Predictive Analytics) is MANDATORILY_DISABLED "
            "and cannot be enabled via configuration."
        )
    if cfg.local_llm_endpoint and not _is_loopback_endpoint(cfg.local_llm_endpoint):
        raise RuntimeError(
            "Fail-closed AI configuration error: SKILLGRAPH_LOCAL_LLM_ENDPOINT must point to a "
            "loopback/localhost address (zero mandatory external paid AI APIs)."
        )
    if cfg.ai_queue_max_depth > 8:
        raise RuntimeError(
            "Fail-closed AI configuration error: SKILLGRAPH_AI_QUEUE_MAX_DEPTH must not exceed 8 "
            "(IV-06 bounded inference contract)."
        )
    if cfg.is_production:
        if not cfg.signing_key or len(cfg.signing_key) < 32 or "replace-with-" in cfg.signing_key.lower():
            raise RuntimeError(
                "Production startup blocked: SKILLGRAPH_SIGNING_KEY must be set, "
                "at least 32 characters long, and not a placeholder."
            )
        if "*" in cfg.allowed_origins:
            raise RuntimeError(
                "Production startup blocked: SKILLGRAPH_ALLOWED_ORIGINS cannot contain wildcard '*'."
            )
        if cfg.enable_demo:
            raise RuntimeError(
                "Production startup blocked: SKILLGRAPH_ENABLE_DEMO must be false in production."
            )
        if cfg.seed_demo:
            raise RuntimeError(
                "Production startup blocked: SKILLGRAPH_SEED_DEMO must be false in production."
            )
        if not cfg.cookie_secure:
            raise RuntimeError(
                "Production startup blocked: SKILLGRAPH_COOKIE_SECURE must be true in production."
            )
        if cfg.s3_presign_ttl_seconds > 300:
            raise RuntimeError(
                "Production startup blocked: SKILLGRAPH_S3_PRESIGN_TTL_SECONDS must not exceed 300 seconds."
            )
    return cfg
