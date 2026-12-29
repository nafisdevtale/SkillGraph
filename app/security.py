"""Security helpers: password hashing/policy, SSRF validation, upload checks, rate limiting, logging."""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import logging
import re
import secrets
import threading
import time
from collections import OrderedDict, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


class RateLimiterOutageError(RuntimeError):
    """Raised when fail-closed shared rate limiting cannot contact its backing store."""

PBKDF2_ALGO = "pbkdf2_sha256"
PBKDF2_ITERATIONS = 600_000
LEGACY_PBKDF2_ITERATIONS = 310_000

COMMON_WEAK_PASSWORDS = frozenset({
    "password", "password1!", "password123", "password123!", "qwerty123!",
    "admin123!", "welcome123!", "letmein123!", "changeme123!", "1234567890",
    "abc123456!", "skillgraph1!", "demopass123!",
})

ALLOWED_UPLOAD_TYPES: dict[str, set[str]] = {
    ".pdf": {"application/pdf"},
    ".png": {"image/png"},
    ".jpg": {"image/jpeg"},
    ".jpeg": {"image/jpeg"},
    ".txt": {"text/plain"},
    ".md": {"text/markdown", "text/plain"},
    ".csv": {"text/csv", "application/csv", "text/plain"},
    ".json": {"application/json", "text/plain"},
}

CANONICAL_MIME: dict[str, str] = {
    ".pdf": "application/pdf",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".txt": "text/plain; charset=utf-8",
    ".md": "text/markdown; charset=utf-8",
    ".csv": "text/csv; charset=utf-8",
    ".json": "application/json; charset=utf-8",
}

_TEXT_EXTS = {".txt", ".md", ".csv", ".json"}
_FORBIDDEN_TEXT_PREFIXES = (b"MZ", b"\x7fELF", b"#!", b"\xca\xfe\xba\xbe")
_FORBIDDEN_MARKUP_RE = re.compile(
    rb"<\s*(?:script|html|svg|iframe|object|embed|!doctype\s+html)\b",
    re.IGNORECASE,
)
_REDACTED_KEY_RE = re.compile(
    r"(password|token|secret|authorization|cookie|hash|csrf|compensation|salary|internal_note)",
    re.IGNORECASE,
)


def validate_password_strength(password: str) -> list[str]:
    """Return a list of policy violations; empty list means strong enough."""
    errors: list[str] = []
    if not isinstance(password, str):
        return ["Password must be a string."]
    if len(password) < 10:
        errors.append("Password must be at least 10 characters long.")
    if len(password) > 128:
        errors.append("Password must be at most 128 characters long.")
    if not re.search(r"[A-Z]", password):
        errors.append("Password must include at least one uppercase letter.")
    if not re.search(r"[a-z]", password):
        errors.append("Password must include at least one lowercase letter.")
    if not re.search(r"\d", password):
        errors.append("Password must include at least one digit.")
    if not re.search(r"[^A-Za-z0-9]", password):
        errors.append("Password must include at least one special character.")
    if password.lower() in COMMON_WEAK_PASSWORDS:
        errors.append("Password is too common; choose a unique passphrase.")
    return errors


def pw_hash(password: str) -> str:
    salt = secrets.token_bytes(16)
    key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return f"{PBKDF2_ALGO}${PBKDF2_ITERATIONS}${salt.hex()}${key.hex()}"


def pw_needs_rehash(stored: str) -> bool:
    if not isinstance(stored, str):
        return True
    parts = stored.split("$")
    if len(parts) != 4 or parts[0] != PBKDF2_ALGO:
        return True
    try:
        return int(parts[1]) < PBKDF2_ITERATIONS
    except ValueError:
        return True


def pw_check(password: str, stored: str) -> bool:
    if not isinstance(password, str) or not isinstance(stored, str):
        return False
    parts = stored.split("$")
    try:
        if len(parts) == 4 and parts[0] == PBKDF2_ALGO:
            iters = int(parts[1])
            salt = bytes.fromhex(parts[2])
            expected = bytes.fromhex(parts[3])
        elif len(parts) == 2:
            # Backward-compatible legacy format: <salt_hex>$<hash_hex>
            iters = LEGACY_PBKDF2_ITERATIONS
            salt = bytes.fromhex(parts[0])
            expected = bytes.fromhex(parts[1])
        else:
            return False
        if iters < 10_000 or not salt or not expected:
            return False
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters)
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def validate_https_url(url: str) -> str:
    """Validate an external HTTPS URL and reject SSRF-prone hosts/IP literals."""
    cleaned = (url or "").strip()
    if not cleaned:
        return ""
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise ValueError("URL must not contain whitespace or control characters")
    if len(cleaned) > 400:
        raise ValueError("URL exceeds maximum length of 400 characters")
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() != "https":
        raise ValueError("Only HTTPS evidence links are accepted")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("URL must not contain embedded credentials")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise ValueError("URL must include a valid hostname")
    if host == "localhost" or host.endswith(".localhost") or host.endswith(".local") or host.endswith(".internal"):
        raise ValueError("Local or internal hostnames are not permitted")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        ):
            raise ValueError("Private, loopback, link-local, or reserved IP addresses are not permitted")
    if "." not in host:
        raise ValueError("URL hostname must be a fully qualified public domain")
    return cleaned


def sanitize_filename(raw_name: str) -> str:
    # Strip any Windows or POSIX directory components
    base = raw_name.replace("\\", "/").split("/")[-1]
    base = re.sub(r"[\x00-\x1f\x7f\"'<>|:*?]", "", base).strip()
    if not base or base.startswith(".") or base in {".", ".."}:
        raise ValueError("Invalid filename")
    if len(base) > 160:
        stem = Path(base).stem[:120]
        suffix = Path(base).suffix[:20]
        base = f"{stem}{suffix}"
    return base


def validate_upload(filename: str, content_type: str, data: bytes, max_bytes: int) -> dict[str, Any]:
    """Validate uploaded evidence attachment against extension, MIME, size, and magic bytes."""
    display_name = sanitize_filename(filename)
    ext = Path(display_name).suffix.lower()
    if ext not in ALLOWED_UPLOAD_TYPES:
        raise ValueError(f"Unsupported file extension {ext or '(none)'}. Allowed: {', '.join(sorted(ALLOWED_UPLOAD_TYPES))}")

    norm_mime = (content_type or "").split(";", 1)[0].strip().lower()
    if norm_mime and norm_mime != "application/octet-stream" and norm_mime not in ALLOWED_UPLOAD_TYPES[ext]:
        raise ValueError(f"MIME type {norm_mime!r} does not match extension {ext}")

    size = len(data)
    if size == 0:
        raise ValueError("Uploaded file is empty")
    if size > max_bytes:
        raise OverflowError(f"Uploaded file exceeds limit of {max_bytes} bytes")

    if ext == ".pdf":
        if not data.startswith(b"%PDF-"):
            raise ValueError("File content does not match PDF signature")
    elif ext == ".png":
        if not data.startswith(b"\x89PNG\r\n\x1a\n"):
            raise ValueError("File content does not match PNG signature")
    elif ext in {".jpg", ".jpeg"}:
        if not data.startswith(b"\xff\xd8\xff"):
            raise ValueError("File content does not match JPEG signature")
    elif ext in _TEXT_EXTS:
        if b"\x00" in data:
            raise ValueError("Text attachment must not contain binary null bytes")
        if any(data.startswith(sig) for sig in _FORBIDDEN_TEXT_PREFIXES):
            raise ValueError("Executable or script header detected in text attachment")
        try:
            data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("Text attachment must be valid UTF-8") from exc
        if _FORBIDDEN_MARKUP_RE.search(data[:4096]):
            raise ValueError("HTML/SVG/script markup is not allowed in evidence attachments")
        if ext == ".json":
            try:
                json.loads(data.decode("utf-8"))
            except json.JSONDecodeError as exc:
                raise ValueError("JSON attachment is malformed") from exc

    digest = hashlib.sha256(data).hexdigest()
    return {
        "display_name": display_name,
        "safe_ext": ext,
        "mime_type": CANONICAL_MIME[ext],
        "size_bytes": size,
        "sha256": digest,
    }


class InMemoryRateLimiter:
    """Thread-safe bounded LRU in-memory sliding-window rate limiter (single-worker dev/emergency fallback)."""

    def __init__(self, max_buckets: int = 20_000) -> None:
        self._lock = threading.Lock()
        self._buckets: OrderedDict[tuple[str, str], deque[float]] = OrderedDict()
        self._max_buckets = max_buckets

    @staticmethod
    def _norm_key(bucket: str, key: str) -> tuple[str, str]:
        digest = hashlib.sha256(f"{bucket}:{key}".encode("utf-8")).hexdigest()[:32]
        return (bucket[:24], digest)

    def allow(self, bucket: str, key: str, limit: int, window_seconds: int = 60) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - window_seconds
        bkey = self._norm_key(bucket, key)
        with self._lock:
            dq = self._buckets.get(bkey)
            if dq is None:
                if len(self._buckets) >= self._max_buckets:
                    # Evict expired entries first, then least-recently-used buckets
                    stale = [k for k, v in self._buckets.items() if not v or v[-1] <= cutoff]
                    for k in stale:
                        del self._buckets[k]
                    while len(self._buckets) >= self._max_buckets:
                        self._buckets.popitem(last=False)
                dq = deque()
                self._buckets[bkey] = dq
            else:
                self._buckets.move_to_end(bkey, last=True)
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= limit:
                retry = max(1, int(window_seconds - (now - dq[0])) + 1)
                return False, retry
            dq.append(now)
            return True, 0

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "backend": "memory",
                "status": "ok",
                "shared_enforcement_active": False,
                "mode": "single_worker_memory",
                "active_buckets": len(self._buckets),
            }


class PostgresRateLimiter:
    """Atomic shared multi-worker rate limiter backed by PostgreSQL with explicit outage policy."""

    SENSITIVE_FAIL_CLOSED_BUCKETS = frozenset({"sensitive"})

    def __init__(self, cleanup_interval: int = 50) -> None:
        self._lock = threading.Lock()
        self._calls = 0
        self._cleanup_interval = max(1, cleanup_interval)
        self._degraded = False
        self._last_error: str | None = None
        self._fallback = InMemoryRateLimiter(max_buckets=10_000)

    def allow(self, bucket: str, key: str, limit: int, window_seconds: int = 60) -> tuple[bool, int]:
        from . import store
        from .config import load_settings

        cfg = load_settings()
        win = max(1, int(window_seconds))
        now_s = int(time.time())
        window_start = now_s - (now_s % win)
        expires_at = window_start + win
        retry_after = max(1, expires_at - now_s)
        key_digest = hashlib.sha256(f"{bucket}:{key}".encode("utf-8")).hexdigest()[:32]
        bucket_key = f"{bucket[:24]}:{window_start}:{key_digest}"

        with self._lock:
            self._calls += 1
            should_prune = (self._calls % self._cleanup_interval) == 0

        try:
            with store.connection() as c:
                row = c.execute(
                    "INSERT INTO shared_rate_limit_counters(bucket_key, bucket, window_start, hit_count, expires_at, updated_at) "
                    "VALUES (?, ?, ?, 1, ?, ?) "
                    "ON CONFLICT (bucket_key) DO UPDATE "
                    "SET hit_count = shared_rate_limit_counters.hit_count + 1, updated_at = ? "
                    "RETURNING hit_count",
                    (bucket_key, bucket[:24], window_start, expires_at, store.utc_now(), store.utc_now()),
                ).fetchone()
                hits = int(row["hit_count"]) if row else 1
                if should_prune:
                    self._prune_locked(c, now_s, cfg.rate_limit_max_rows)
            self._degraded = False
            self._last_error = None
            if hits > limit:
                return False, retry_after
            return True, 0
        except Exception as exc:
            self._degraded = True
            self._last_error = type(exc).__name__
            log_structured(
                "warning",
                "rate_limiter.shared_backend_degraded",
                bucket=bucket,
                error_type=self._last_error,
                fail_closed=(bucket in self.SENSITIVE_FAIL_CLOSED_BUCKETS),
            )
            if bucket in self.SENSITIVE_FAIL_CLOSED_BUCKETS:
                raise RateLimiterOutageError(
                    "Shared rate-limit enforcement unavailable for sensitive operations"
                ) from exc
            # Per-worker emergency local cap: scale down by expected worker count so
            # cluster-wide request volume does not silently multiply under DB outage.
            divisor = max(2, int(cfg.rate_limit_expected_workers))
            emergency_limit = max(1, limit // divisor)
            return self._fallback.allow(f"fallback:{bucket}", key, emergency_limit, window_seconds=win)

    def _prune_locked(self, c: Any, now_s: int, max_rows: int) -> None:
        c.execute("DELETE FROM shared_rate_limit_counters WHERE expires_at < ?", (now_s,))
        total = int(c.execute("SELECT COUNT(*) AS n FROM shared_rate_limit_counters").fetchone()["n"])
        if total > max_rows:
            excess = min(2000, total - max_rows)
            c.execute(
                "DELETE FROM shared_rate_limit_counters WHERE bucket_key IN ("
                "SELECT bucket_key FROM shared_rate_limit_counters ORDER BY expires_at ASC LIMIT ?"
                ")",
                (excess,),
            )

    def cleanup_expired(self) -> int:
        from . import store
        from .config import load_settings

        cfg = load_settings()
        now_s = int(time.time())
        with store.connection() as c:
            cur = c.execute("DELETE FROM shared_rate_limit_counters WHERE expires_at < ?", (now_s,))
            deleted = int(cur.rowcount or 0)
            self._prune_locked(c, now_s, cfg.rate_limit_max_rows)
        return deleted

    def reset(self) -> None:
        from . import store
        from .config import load_settings

        self._fallback.reset()
        self._degraded = False
        self._last_error = None
        if load_settings().db_backend == "postgres":
            try:
                with store.connection() as c:
                    c.execute("DELETE FROM shared_rate_limit_counters")
            except Exception:
                pass

    def status(self) -> dict[str, Any]:
        return {
            "backend": "postgres",
            "status": "degraded" if self._degraded else "ok",
            "shared_enforcement_active": not self._degraded,
            "mode": (
                "degraded_per_worker_emergency_local_throttle"
                if self._degraded
                else "shared_atomic_postgres"
            ),
            "last_error": self._last_error,
        }


class RateLimiter:
    """Selecting facade routing between shared PostgreSQL limiter and bounded in-memory limiter."""

    def __init__(self) -> None:
        self._mem = InMemoryRateLimiter()
        self._pg = PostgresRateLimiter()

    def _active(self):
        from .config import load_settings

        cfg = load_settings()
        mode = cfg.rate_limit_backend
        if mode == "postgres" or (mode == "auto" and cfg.db_backend == "postgres"):
            return self._pg
        return self._mem

    def allow(self, bucket: str, key: str, limit: int, window_seconds: int = 60) -> tuple[bool, int]:
        return self._active().allow(bucket, key, limit, window_seconds=window_seconds)

    def reset(self) -> None:
        self._mem.reset()
        self._pg.reset()

    def status(self) -> dict[str, Any]:
        return self._active().status()


rate_limiter = RateLimiter()

_LOGGER = logging.getLogger("skillgraph")
_LOG_FORMAT = "json"


def configure_logging(fmt: str = "json") -> None:
    global _LOG_FORMAT
    _LOG_FORMAT = fmt if fmt in {"json", "text"} else "json"
    if not _LOGGER.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("%(message)s"))
        _LOGGER.addHandler(handler)
    _LOGGER.setLevel(logging.INFO)
    _LOGGER.propagate = False


def _redact(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            k: ("[REDACTED]" if _REDACTED_KEY_RE.search(str(k)) else _redact(v))
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_redact(v) for v in value]
    return value


def log_structured(level: str, event: str, **fields: Any) -> None:
    payload = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "level": level.upper(),
        "event": event,
        **_redact(fields),
    }
    msg = (
        json.dumps(payload, sort_keys=True, separators=(",", ":"))
        if _LOG_FORMAT == "json"
        else f"{payload['ts']} {payload['level']} {event} " + " ".join(f"{k}={v}" for k, v in sorted(_redact(fields).items()))
    )
    log_fn = getattr(_LOGGER, level.lower(), _LOGGER.info)
    log_fn(msg)
