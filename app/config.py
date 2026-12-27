"""Environment-driven configuration with fail-closed production validation."""
from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
_EPHEMERAL_SIGNING_KEY = secrets.token_urlsafe(48)
_TRUE_VALUES = {"1", "true", "yes", "on"}
_FALSE_VALUES = {"0", "false", "no", "off"}
_VALID_ENVS = {"development", "test", "production"}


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
    )


def validate_production_config(settings: Settings | None = None) -> Settings:
    cfg = settings or load_settings()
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
    return cfg
