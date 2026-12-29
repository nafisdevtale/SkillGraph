"""Private object-storage abstraction supporting local filesystem and S3-compatible (SigV4) backends."""
from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import quote, urlencode, urlparse

import httpx

from . import store
from .config import Settings, load_settings

_SAFE_OBJECT_KEY_RE = re.compile(r"^[1-9][0-9]{0,18}/[a-zA-Z0-9][a-zA-Z0-9._-]{4,120}$")


class StorageError(RuntimeError):
    """Base private storage error."""


class StorageKeyError(StorageError, ValueError):
    """Invalid object key or tenant prefix mismatch."""


class StorageNotFoundError(StorageError):
    """Requested private object does not exist."""


class StorageBackendError(StorageError):
    """Storage backend unavailable or returned an unexpected error."""


def validate_object_key(rel_key: str) -> str:
    cleaned = (rel_key or "").strip()
    if (
        not cleaned
        or "\\" in cleaned
        or ".." in cleaned
        or cleaned.startswith("/")
        or "//" in cleaned
        or "\x00" in cleaned
        or not _SAFE_OBJECT_KEY_RE.fullmatch(cleaned)
    ):
        raise StorageKeyError("Invalid storage object key")
    return cleaned


def assert_tenant_key_ownership(rel_key: str, tenant_id: int) -> str:
    cleaned = validate_object_key(rel_key)
    prefix = f"{int(tenant_id)}/"
    if not cleaned.startswith(prefix):
        raise StorageKeyError("Storage object key does not belong to active tenant")
    return cleaned


@dataclass(frozen=True)
class StoredObjectMeta:
    key: str
    size_bytes: int
    sha256: str
    content_type: str
    backend: str


class ObjectStorageBackend(Protocol):
    backend_name: str

    def put_object(
        self,
        key: str,
        data: bytes,
        *,
        content_type: str,
        tenant_id: int,
        metadata: dict[str, str] | None = None,
    ) -> StoredObjectMeta: ...

    def get_object(self, key: str, *, tenant_id: int) -> bytes: ...

    def head_object(self, key: str, *, tenant_id: int) -> dict[str, Any] | None: ...

    def delete_object(self, key: str, *, tenant_id: int) -> bool: ...

    def delete_orphan_object(self, key: str) -> bool: ...

    def list_keys(self, prefix: str = "") -> list[str]: ...

    def presign_get_url(self, key: str, *, tenant_id: int, ttl_seconds: int = 60, filename: str = "") -> str | None: ...

    def health_check(self) -> dict[str, Any]: ...


class LocalFilesystemStorage:
    """Private local filesystem storage preserving 0o700 dirs, 0o600 files, and atomic writes."""

    backend_name = "local"

    def __init__(self, base_dir: Path | None = None) -> None:
        self._explicit_dir = base_dir

    @property
    def base_dir(self) -> Path:
        return (self._explicit_dir or store.UPLOAD_DIR).resolve()

    def _resolve_target(self, key: str, tenant_id: int | None = None) -> Path:
        cleaned = assert_tenant_key_ownership(key, tenant_id) if tenant_id is not None else validate_object_key(key)
        base = self.base_dir
        target = (base / cleaned).resolve()
        if not target.is_relative_to(base):
            raise StorageKeyError("Storage path escapes base directory")
        return target

    def put_object(
        self,
        key: str,
        data: bytes,
        *,
        content_type: str,
        tenant_id: int,
        metadata: dict[str, str] | None = None,
    ) -> StoredObjectMeta:
        target = self._resolve_target(key, tenant_id=tenant_id)
        base = self.base_dir
        base.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(base, 0o700)
        except OSError:
            pass
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(target.parent, 0o700)
        except OSError:
            pass
        tmp_path = target.parent / f".tmp_{secrets.token_hex(8)}"
        try:
            tmp_path.write_bytes(data)
            try:
                os.chmod(tmp_path, 0o600)
            except OSError:
                pass
            os.replace(tmp_path, target)
        except Exception as exc:
            tmp_path.unlink(missing_ok=True)
            raise StorageBackendError(f"Local storage write failed: {type(exc).__name__}") from exc
        return StoredObjectMeta(
            key=validate_object_key(key),
            size_bytes=len(data),
            sha256=hashlib.sha256(data).hexdigest(),
            content_type=content_type,
            backend=self.backend_name,
        )

    def get_object(self, key: str, *, tenant_id: int) -> bytes:
        target = self._resolve_target(key, tenant_id=tenant_id)
        if not target.is_file():
            raise StorageNotFoundError("Private object not found")
        try:
            return target.read_bytes()
        except OSError as exc:
            raise StorageBackendError(f"Local storage read failed: {type(exc).__name__}") from exc

    def head_object(self, key: str, *, tenant_id: int) -> dict[str, Any] | None:
        target = self._resolve_target(key, tenant_id=tenant_id)
        if not target.is_file():
            return None
        st = target.stat()
        return {"key": key, "size_bytes": int(st.st_size), "backend": self.backend_name}

    def delete_object(self, key: str, *, tenant_id: int) -> bool:
        target = self._resolve_target(key, tenant_id=tenant_id)
        if not target.is_file():
            return False
        target.unlink(missing_ok=True)
        return True

    def delete_orphan_object(self, key: str) -> bool:
        target = self._resolve_target(key, tenant_id=None)
        if not target.is_file():
            return False
        target.unlink(missing_ok=True)
        return True

    def list_keys(self, prefix: str = "") -> list[str]:
        base = self.base_dir
        if not base.is_dir():
            return []
        clean_prefix = prefix.strip("/")
        keys: list[str] = []
        for fp in sorted(base.rglob("*")):
            if not fp.is_file() or fp.name.startswith((".probe_", ".tmp_")):
                continue
            rel = fp.relative_to(base).as_posix()
            if clean_prefix and not rel.startswith(clean_prefix):
                continue
            keys.append(rel)
        return keys

    def presign_get_url(self, key: str, *, tenant_id: int, ttl_seconds: int = 60, filename: str = "") -> str | None:
        # Local files must always be served through authenticated application routes.
        _ = assert_tenant_key_ownership(key, tenant_id)
        return None

    def health_check(self) -> dict[str, Any]:
        base = self.base_dir
        try:
            base.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(base, 0o700)
            except OSError:
                pass
        except OSError as exc:
            raise StorageBackendError(f"Local storage directory unavailable: {type(exc).__name__}") from exc
        if not base.is_dir() or not os.access(base, os.R_OK | os.W_OK | os.X_OK):
            raise StorageBackendError("Local storage directory lacks read/write access")
        return {"backend": self.backend_name, "status": "ok"}


def _sigv4_key(secret_key: str, date_stamp: str, region: str, service: str) -> bytes:
    k_date = hmac.new(("AWS4" + secret_key).encode("utf-8"), date_stamp.encode("utf-8"), hashlib.sha256).digest()
    k_region = hmac.new(k_date, region.encode("utf-8"), hashlib.sha256).digest()
    k_service = hmac.new(k_region, service.encode("utf-8"), hashlib.sha256).digest()
    return hmac.new(k_service, b"aws4_request", hashlib.sha256).digest()


def _normalize_url_host(parsed) -> str:
    hostname = (parsed.hostname or "").lower()
    if ":" in hostname and not hostname.startswith("["):
        hostname = f"[{hostname}]"
    port = parsed.port
    if port is None or (parsed.scheme == "http" and port == 80) or (parsed.scheme == "https" and port == 443):
        return hostname
    return f"{hostname}:{port}"


class S3CompatibleStorage:
    """Zero-boto3 private S3-compatible REST backend using AWS SigV4 over httpx."""

    backend_name = "s3"

    def __init__(
        self,
        *,
        endpoint_url: str,
        bucket: str,
        region: str,
        access_key_id: str,
        secret_access_key: str,
        prefix: str = "skillgraph-private",
        use_path_style: bool = True,
        timeout_seconds: float = 10.0,
        public_endpoint_url: str = "",
        send_acl_header: bool = True,
        max_retries: int = 3,
    ) -> None:
        if not endpoint_url or not bucket or not access_key_id or not secret_access_key:
            raise StorageError("S3 backend requires non-empty endpoint_url, bucket, access_key_id, and secret_access_key")
        parsed = urlparse(endpoint_url.rstrip("/"))
        if parsed.scheme not in {"https", "http"} or not parsed.netloc:
            raise StorageError("Invalid S3 endpoint URL")
        if parsed.username or parsed.password:
            raise StorageError("S3 endpoint URL must not embed credentials")
        self._endpoint = endpoint_url.rstrip("/")
        self._scheme = parsed.scheme
        self._netloc = _normalize_url_host(parsed)
        self._base_path = parsed.path.rstrip("/")
        self._pub_scheme = self._scheme
        self._pub_netloc = self._netloc
        self._pub_base_path = self._base_path
        if public_endpoint_url:
            pub_parsed = urlparse(public_endpoint_url.rstrip("/"))
            if pub_parsed.scheme not in {"https", "http"} or not pub_parsed.netloc or pub_parsed.username or pub_parsed.password:
                raise StorageError("Invalid S3 public endpoint URL")
            self._pub_scheme = pub_parsed.scheme
            self._pub_netloc = _normalize_url_host(pub_parsed)
            self._pub_base_path = pub_parsed.path.rstrip("/")
        self._bucket = bucket
        self._region = region or "us-east-1"
        self._access_key = access_key_id
        self._secret_key = secret_access_key
        self._prefix = prefix.strip("/")
        self._use_path_style = use_path_style
        self._timeout = timeout_seconds
        self._send_acl_header = send_acl_header
        self._max_retries = max(1, int(max_retries))

    def _full_object_key(self, rel_key: str) -> str:
        cleaned = validate_object_key(rel_key)
        return f"{self._prefix}/{cleaned}" if self._prefix else cleaned

    def _strip_prefix(self, full_key: str) -> str:
        if self._prefix:
            pref = self._prefix + "/"
            if full_key.startswith(pref):
                return full_key[len(pref):]
        return full_key

    def _build_url_parts(self, full_key: str | None = None, *, use_public: bool = False) -> tuple[str, str, str]:
        scheme = self._pub_scheme if use_public else self._scheme
        netloc = self._pub_netloc if use_public else self._netloc
        base_path = self._pub_base_path if use_public else self._base_path
        if self._use_path_style:
            host = netloc
            if full_key:
                uri_path = f"{base_path}/{quote(self._bucket, safe='~')}/{quote(full_key, safe='/~')}"
            else:
                uri_path = f"{base_path}/{quote(self._bucket, safe='~')}"
        else:
            host = f"{self._bucket}.{netloc}"
            uri_path = f"{base_path}/{quote(full_key, safe='/~')}" if full_key else (base_path or "/")
        return host, uri_path, f"{scheme}://{host}{uri_path}"

    def _signed_headers(
        self,
        method: str,
        *,
        host: str,
        uri_path: str,
        query_params: dict[str, str] | None,
        payload: bytes,
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[dict[str, str], str]:
        now = datetime.now(timezone.utc)
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        date_stamp = now.strftime("%Y%m%d")
        payload_hash = hashlib.sha256(payload).hexdigest()

        canonical_qs = ""
        if query_params:
            pairs = sorted((quote(str(k), safe="~"), quote(str(v), safe="~")) for k, v in query_params.items())
            canonical_qs = "&".join(f"{k}={v}" for k, v in pairs)

        hdrs: dict[str, str] = {
            "host": host,
            "x-amz-content-sha256": payload_hash,
            "x-amz-date": amz_date,
        }
        if extra_headers:
            for k, v in extra_headers.items():
                hdrs[k.lower()] = re.sub(r"\s+", " ", str(v).strip())

        signed_keys = sorted(hdrs.keys())
        canonical_headers = "".join(f"{k}:{hdrs[k]}\n" for k in signed_keys)
        signed_headers_str = ";".join(signed_keys)
        canonical_req = "\n".join([method.upper(), uri_path, canonical_qs, canonical_headers, signed_headers_str, payload_hash])
        scope = f"{date_stamp}/{self._region}/s3/aws4_request"
        string_to_sign = "\n".join([
            "AWS4-HMAC-SHA256",
            amz_date,
            scope,
            hashlib.sha256(canonical_req.encode("utf-8")).hexdigest(),
        ])
        signing_key = _sigv4_key(self._secret_key, date_stamp, self._region, "s3")
        signature = hmac.new(signing_key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

        out_headers = dict(hdrs)
        out_headers["authorization"] = (
            f"AWS4-HMAC-SHA256 Credential={self._access_key}/{scope}, "
            f"SignedHeaders={signed_headers_str}, Signature={signature}"
        )
        return out_headers, canonical_qs

    def _request(
        self,
        method: str,
        *,
        full_key: str | None = None,
        query_params: dict[str, str] | None = None,
        payload: bytes = b"",
        extra_headers: dict[str, str] | None = None,
    ) -> httpx.Response:
        host, uri_path, base_url = self._build_url_parts(full_key)
        last_exc: Exception | None = None
        last_resp: httpx.Response | None = None
        for attempt in range(self._max_retries):
            headers, canonical_qs = self._signed_headers(
                method,
                host=host,
                uri_path=uri_path,
                query_params=query_params,
                payload=payload,
                extra_headers=extra_headers,
            )
            target_url = f"{base_url}?{canonical_qs}" if canonical_qs else base_url
            try:
                with httpx.Client(timeout=self._timeout, follow_redirects=False) as client:
                    resp = client.request(method, target_url, headers=headers, content=payload if payload else None)
                if resp.status_code not in (429, 500, 502, 503, 504) or attempt == self._max_retries - 1:
                    return resp
                last_resp = resp
            except httpx.HTTPError as exc:
                last_exc = exc
                if attempt == self._max_retries - 1:
                    raise StorageBackendError(f"S3 transport error: {type(exc).__name__}") from exc
            time.sleep(min(0.5, 0.05 * (2 ** attempt)))
        if last_resp is not None:
            return last_resp
        raise StorageBackendError(f"S3 transport error: {type(last_exc).__name__ if last_exc else 'Unknown'}")

    def put_object(
        self,
        key: str,
        data: bytes,
        *,
        content_type: str,
        tenant_id: int,
        metadata: dict[str, str] | None = None,
    ) -> StoredObjectMeta:
        cleaned = assert_tenant_key_ownership(key, tenant_id)
        full_key = self._full_object_key(cleaned)
        extra = {"content-type": content_type}
        if self._send_acl_header:
            extra["x-amz-acl"] = "private"
        if metadata:
            for mk, mv in metadata.items():
                safe_k = re.sub(r"[^a-z0-9_-]", "", mk.lower())
                if safe_k:
                    extra[f"x-amz-meta-{safe_k}"] = re.sub(r"[\r\n]", "", str(mv))[:128]
        resp = self._request("PUT", full_key=full_key, payload=data, extra_headers=extra)
        if resp.status_code not in (200, 201, 204):
            raise StorageBackendError(f"S3 PUT failed with status {resp.status_code}")
        return StoredObjectMeta(
            key=cleaned,
            size_bytes=len(data),
            sha256=hashlib.sha256(data).hexdigest(),
            content_type=content_type,
            backend=self.backend_name,
        )

    def get_object(self, key: str, *, tenant_id: int) -> bytes:
        cleaned = assert_tenant_key_ownership(key, tenant_id)
        full_key = self._full_object_key(cleaned)
        resp = self._request("GET", full_key=full_key)
        if resp.status_code == 404:
            raise StorageNotFoundError("Private object not found in S3 storage")
        if resp.status_code != 200:
            raise StorageBackendError(f"S3 GET failed with status {resp.status_code}")
        clen = resp.headers.get("content-length")
        if clen and clen.isdigit() and len(resp.content) != int(clen):
            raise StorageBackendError("S3 response truncated relative to Content-Length")
        return resp.content

    def head_object(self, key: str, *, tenant_id: int) -> dict[str, Any] | None:
        cleaned = assert_tenant_key_ownership(key, tenant_id)
        full_key = self._full_object_key(cleaned)
        resp = self._request("HEAD", full_key=full_key)
        if resp.status_code == 404:
            return None
        if resp.status_code != 200:
            raise StorageBackendError(f"S3 HEAD failed with status {resp.status_code}")
        clen = resp.headers.get("content-length")
        return {
            "key": cleaned,
            "size_bytes": int(clen) if clen and clen.isdigit() else None,
            "content_type": resp.headers.get("content-type"),
            "meta_sha256": resp.headers.get("x-amz-meta-sha256"),
            "backend": self.backend_name,
        }

    def delete_object(self, key: str, *, tenant_id: int) -> bool:
        cleaned = assert_tenant_key_ownership(key, tenant_id)
        return self._delete_raw_key(self._full_object_key(cleaned))

    def delete_orphan_object(self, key: str) -> bool:
        cleaned = validate_object_key(key)
        return self._delete_raw_key(self._full_object_key(cleaned))

    def _delete_raw_key(self, full_key: str) -> bool:
        resp = self._request("DELETE", full_key=full_key)
        if resp.status_code == 404:
            return False
        if resp.status_code not in (200, 204):
            raise StorageBackendError(f"S3 DELETE failed with status {resp.status_code}")
        return True

    def list_keys(self, prefix: str = "") -> list[str]:
        clean_sub = prefix.strip("/")
        base_pref = f"{self._prefix}/" if self._prefix else ""
        effective_prefix = f"{base_pref}{clean_sub}"
        keys: list[str] = []
        token: str | None = None
        while True:
            qp: dict[str, str] = {"list-type": "2", "max-keys": "1000"}
            if effective_prefix:
                qp["prefix"] = effective_prefix
            if token:
                qp["continuation-token"] = token
            resp = self._request("GET", query_params=qp)
            if resp.status_code != 200:
                raise StorageBackendError(f"S3 ListObjectsV2 failed with status {resp.status_code}")
            root = ET.fromstring(resp.text)
            ns = ""
            if root.tag.startswith("{"):
                ns = root.tag.split("}", 1)[0] + "}"
            for item in root.findall(f".//{ns}Contents/{ns}Key"):
                if item.text:
                    rel = self._strip_prefix(item.text)
                    if not Path(rel).name.startswith(".probe_"):
                        keys.append(rel)
            trunc = root.findtext(f".//{ns}IsTruncated")
            nxt = root.findtext(f".//{ns}NextContinuationToken")
            if trunc and trunc.lower() == "true" and nxt:
                token = nxt
            else:
                break
        return keys

    def presign_get_url(self, key: str, *, tenant_id: int, ttl_seconds: int = 60, filename: str = "") -> str | None:
        cleaned = assert_tenant_key_ownership(key, tenant_id)
        ttl = max(10, min(int(ttl_seconds), 300))
        full_key = self._full_object_key(cleaned)
        host, uri_path, base_url = self._build_url_parts(full_key, use_public=bool(self._pub_netloc))
        now = datetime.now(timezone.utc)
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        date_stamp = now.strftime("%Y%m%d")
        scope = f"{date_stamp}/{self._region}/s3/aws4_request"
        qp = {
            "X-Amz-Algorithm": "AWS4-HMAC-SHA256",
            "X-Amz-Credential": f"{self._access_key}/{scope}",
            "X-Amz-Date": amz_date,
            "X-Amz-Expires": str(ttl),
            "X-Amz-SignedHeaders": "host",
        }
        if filename:
            safe_fn = filename.replace('"', "").replace("\r", "").replace("\n", "")
            qp["response-content-disposition"] = f'attachment; filename="{safe_fn}"'
        encoded_pairs = sorted((quote(k, safe="~"), quote(v, safe="~")) for k, v in qp.items())
        canonical_qs = "&".join(f"{ek}={ev}" for ek, ev in encoded_pairs)
        canonical_req = "\n".join(["GET", uri_path, canonical_qs, f"host:{host}\n", "host", "UNSIGNED-PAYLOAD"])
        string_to_sign = "\n".join([
            "AWS4-HMAC-SHA256",
            amz_date,
            scope,
            hashlib.sha256(canonical_req.encode("utf-8")).hexdigest(),
        ])
        signing_key = _sigv4_key(self._secret_key, date_stamp, self._region, "s3")
        sig = hmac.new(signing_key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
        return f"{base_url}?{canonical_qs}&X-Amz-Signature={sig}"

    def health_check(self) -> dict[str, Any]:
        # HEAD bucket checks connectivity & credentials without mutating production data
        resp = self._request("HEAD")
        if resp.status_code not in (200, 204):
            raise StorageBackendError(f"S3 bucket probe failed with status {resp.status_code}")
        return {"backend": self.backend_name, "status": "ok"}


def get_storage_backend(settings: Settings | None = None) -> ObjectStorageBackend:
    cfg = settings or load_settings()
    if cfg.storage_backend == "s3":
        return S3CompatibleStorage(
            endpoint_url=cfg.s3_endpoint_url,
            bucket=cfg.s3_bucket,
            region=cfg.s3_region,
            access_key_id=cfg.s3_access_key_id,
            secret_access_key=cfg.s3_secret_access_key,
            prefix=cfg.s3_prefix,
            use_path_style=cfg.s3_use_path_style,
            public_endpoint_url=cfg.s3_public_endpoint_url,
            send_acl_header=cfg.s3_send_acl_header,
            max_retries=cfg.s3_max_retries,
        )
    return LocalFilesystemStorage()
