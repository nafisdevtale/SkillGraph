#!/usr/bin/env python3
"""Read-only, deterministic Milestone 7 local Release Candidate verification script.

Verifies every locally testable invariant without modifying application data, Git state,
or backups, and honestly reports missing external tooling as BLOCKED rather than PASS.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
for _sp in sorted((ROOT / ".venv" / "lib").glob("python*/site-packages")):
    if str(_sp) not in sys.path:
        sys.path.insert(0, str(_sp))

from app.config import Settings, validate_production_config  # noqa: E402
from app.main import app  # noqa: E402
from app.migrations import MIGRATIONS, _checksum  # noqa: E402
from scripts.backup_restore import _verify_sqlite  # noqa: E402
from scripts.generate_sbom import check_parity  # noqa: E402

BANNED_LICENSE_TOKENS = ("AGPL", "SSPL", "GPL-2", "GPL-3", "GPLv2", "GPLv3")
BANNED_AI_PACKAGES = {"openai", "anthropic", "google-generativeai", "google-genai", "cohere", "mistralai"}
SECRET_PATTERNS = [
    (re.compile(r"AIza[0-9A-Za-z_-]{35}"), "Google API key"),
    (re.compile(r"sk-[A-Za-z0-9]{20,}"), "Bearer/OpenAI-style API key"),
    (re.compile(r"ghp_[A-Za-z0-9]{20,}"), "GitHub PAT"),
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "Private key"),
]


def _check_database(db_path: Path) -> dict:
    if not db_path.is_file():
        return {"status": "FAIL", "error": f"Database file not found: {db_path}"}
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        applied = [
            dict(r)
            for r in conn.execute(
                "SELECT version, name, checksum, applied_at FROM schema_migrations ORDER BY version ASC"
            ).fetchall()
        ]
        applied_versions = [a["version"] for a in applied]
        pending = [v for v, _n, _fn in MIGRATIONS if v not in set(applied_versions)]
        expected_versions = [m[0] for m in MIGRATIONS]
        checksum_mismatches = []
        expected_by_ver = {ver: _checksum(name) for ver, name, _fn in MIGRATIONS}
        for row in applied:
            exp = expected_by_ver.get(row["version"])
            if exp != row["checksum"]:
                checksum_mismatches.append({"version": row["version"], "expected": exp, "actual": row["checksum"]})

        conn.execute("PRAGMA foreign_keys=ON")
        integrity = [r[0] for r in conn.execute("PRAGMA integrity_check").fetchall()]
        fk_errors = len(conn.execute("PRAGMA foreign_key_check").fetchall())
        tables = conn.execute(
            "SELECT count(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        ).fetchone()[0]
        triggers = conn.execute("SELECT count(*) FROM sqlite_master WHERE type='trigger'").fetchone()[0]
        indexes = conn.execute(
            "SELECT count(*) FROM sqlite_master WHERE type='index' AND name NOT LIKE 'sqlite_autoindex_%'"
        ).fetchone()[0]
    finally:
        conn.close()

    ok = (
        not pending
        and applied_versions == expected_versions
        and not checksum_mismatches
        and integrity == ["ok"]
        and fk_errors == 0
    )
    return {
        "status": "PASS" if ok else "FAIL",
        "db": str(db_path),
        "applied_versions": applied_versions,
        "pending_versions": pending,
        "checksum_mismatches": checksum_mismatches,
        "integrity_check": integrity,
        "foreign_key_errors": fk_errors,
        "tables": tables,
        "triggers": triggers,
        "explicit_indexes": indexes,
    }


def _check_backups(backup_dir: Path) -> dict:
    if not backup_dir.is_dir():
        return {"status": "FAIL", "error": f"Backup directory missing: {backup_dir}"}
    backups = sorted(backup_dir.glob("*.db"))
    if not backups:
        return {"status": "FAIL", "error": "No .db backup files found"}
    results = []
    all_ok = True
    for b in backups:
        sha = hashlib.sha256(b.read_bytes()).hexdigest()
        meta_path = Path(str(b) + ".meta.json")
        meta_match = None
        if meta_path.is_file():
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            meta_match = meta.get("sha256") == sha
        ver = _verify_sqlite(b)
        mode = stat.S_IMODE(b.stat().st_mode)
        ok = bool(ver.get("ok")) and (meta_match is True)
        if not ok:
            all_ok = False
        results.append(
            {
                "file": str(b.relative_to(ROOT)),
                "size_bytes": b.stat().st_size,
                "mode_octal": oct(mode),
                "sha256": sha,
                "meta_sha256_match": meta_match,
                "ok": ok,
            }
        )
    latest = results[-1]
    dir_mode = oct(stat.S_IMODE(backup_dir.stat().st_mode))
    return {
        "status": "PASS" if all_ok else "FAIL",
        "count": len(results),
        "dir_mode_octal": dir_mode,
        "latest": latest,
        "backups": results,
    }


def _check_supply_chain() -> dict:
    try:
        has_site_packages = (ROOT / ".venv/lib/python3.14/site-packages").is_dir()
        parity = check_parity(
            ROOT / "requirements.lock",
            ROOT / "sbom/cyclonedx-sbom.json",
            check_installed=has_site_packages,
        )
    except Exception as exc:
        return {"status": "FAIL", "error": str(exc)}

    sbom = json.loads((ROOT / "sbom/cyclonedx-sbom.json").read_text(encoding="utf-8"))
    banned_lic = []
    ai_pkgs = []
    for c in sbom.get("components", []):
        name = (c.get("name") or "").lower()
        if name in BANNED_AI_PACKAGES:
            ai_pkgs.append(name)
        for lic in c.get("licenses", []):
            expr = (lic.get("expression") or "").upper()
            if any(tok in expr and "LGPL" not in expr for tok in BANNED_LICENSE_TOKENS):
                banned_lic.append({"name": c.get("name"), "license": lic.get("expression")})
    ok = parity["ok"] and not banned_lic and not ai_pkgs
    return {
        "status": "PASS" if ok else "FAIL",
        "component_count": parity["component_count"],
        "lock_sbom_match": parity["lock_sbom_match"],
        "installed_match": parity["installed_match"],
        "banned_copyleft_packages": banned_lic,
        "banned_ai_sdk_packages": ai_pkgs,
    }


def _check_frontend_and_routes() -> dict:
    js_path = ROOT / "web/app.js"
    html_path = ROOT / "web/index.html"
    js = js_path.read_text(encoding="utf-8")
    html = html_path.read_text(encoding="utf-8")

    node_bin = shutil.which("node")
    node_syntax_ok = None
    if node_bin:
        proc = subprocess.run([node_bin, "--check", str(js_path)], capture_output=True, text=True)
        node_syntax_ok = proc.returncode == 0

    js_no_labels = re.sub(r"<label\b[^>]*>.*?</label>", "", js, flags=re.S | re.I)
    outside = re.findall(r"<(input|select|textarea)\b([^>]*)>", js_no_labels, flags=re.I)
    unlabeled_controls = []
    for tag, attrs in outside:
        if "aria-label" in attrs or re.search(r'type=["\']hidden["\']', attrs):
            continue
        m_id = re.search(r'\bid=["\']([^"\']+)["\']', attrs)
        has_for = bool(m_id and re.search(rf'<label[^>]*\bfor=["\']{re.escape(m_id.group(1))}["\']', js))
        if not has_for:
            unlabeled_controls.append(f"<{tag} {attrs.strip()[:60]}>")

    buttons = re.findall(r"<button\b([^>]*)>(.*?)</button>", js, flags=re.S)
    empty_buttons = [
        b[0][:60]
        for b in buttons
        if not re.sub(r"<[^>]+>", "", b[1]).strip() and "aria-label" not in b[0]
    ]
    inline_handlers = re.findall(r"\son[a-z]+\s*=", js, flags=re.I)
    forbidden_storage = [
        tok
        for tok in ("localStorage", "sessionStorage", "'Authorization'", '"Authorization"')
        if tok in js
    ]

    api_routes = set()
    for r in app.routes:
        path = getattr(r, "path", "")
        methods = getattr(r, "methods", None) or set()
        for m in methods:
            if m in {"GET", "POST", "PUT", "DELETE", "PATCH"}:
                api_routes.add((m, re.sub(r"\{[^}]+\}", "{}", path)))

    has_a11y_landmarks = (
        'lang="en"' in html
        and 'name="viewport"' in html
        and 'aria-live="polite"' in html
        and "skip-link" in js
        and "<nav" in js
        and "<main" in js
    )

    ok = (
        (node_syntax_ok in (True, None))
        and not unlabeled_controls
        and not empty_buttons
        and not inline_handlers
        and not forbidden_storage
        and has_a11y_landmarks
        and len(api_routes) >= 90
    )
    return {
        "status": "PASS" if ok else "FAIL",
        "node_syntax_ok": node_syntax_ok,
        "fastapi_route_count": len(api_routes),
        "unlabeled_controls": unlabeled_controls,
        "empty_buttons": empty_buttons,
        "inline_event_handlers": inline_handlers,
        "forbidden_browser_storage_or_auth": forbidden_storage,
        "static_a11y_landmarks_present": has_a11y_landmarks,
    }


def _check_hardening_and_secrets() -> dict:
    validate_production_config(
        Settings(
            env="production",
            signing_key="x" * 48,
            enable_demo=False,
            seed_demo=False,
            cookie_secure=True,
            expose_docs=False,
            allow_self_registration=False,
            allowed_origins=(),
            max_upload_bytes=5242880,
            upload_dir=ROOT / "uploads",
            session_ttl_seconds=28800,
            rate_limit_per_min=120,
            auth_rate_limit_per_min=30,
            lockout_threshold=5,
            lockout_seconds=900,
            log_format="json",
        )
    )
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    env_ex = (ROOT / ".env.example").read_text(encoding="utf-8")

    compose_ok = (
        "read_only: true" in compose
        and "ALL" in compose
        and "no-new-privileges:true" in compose
        and "5432:5432" not in compose
        and "SKILLGRAPH_ALLOW_SELF_REGISTRATION: \"false\"" in compose
    )
    dockerfile_ok = (
        "USER skillgraph" in dockerfile
        and "SKILLGRAPH_COOKIE_SECURE=true" in dockerfile
        and "--forwarded-allow-ips" in dockerfile
        and "--timeout-graceful-shutdown" in dockerfile
    )
    env_ok = (
        "SKILLGRAPH_ENV=production" in env_ex
        and "SKILLGRAPH_COOKIE_SECURE=true" in env_ex
        and "SKILLGRAPH_ALLOW_SELF_REGISTRATION=false" in env_ex
        and "SKILLGRAPH_ENABLE_DEMO=false" in env_ex
    )

    secret_hits = []
    for p in ROOT.rglob("*"):
        if not p.is_file():
            continue
        if any(part in {".venv", ".git", "backups", "__pycache__", "uploads"} for part in p.parts):
            continue
        if p.suffix in {".db", ".sqlite", ".png", ".jpg", ".pyc"}:
            continue
        try:
            txt = p.read_text(encoding="utf-8")
        except Exception:
            continue
        for pat, label in SECRET_PATTERNS:
            if pat.search(txt):
                secret_hits.append({"file": str(p.relative_to(ROOT)), "pattern": label})

    ok = compose_ok and dockerfile_ok and env_ok and not secret_hits
    return {
        "status": "PASS" if ok else "FAIL",
        "compose_hardened": compose_ok,
        "dockerfile_hardened": dockerfile_ok,
        "env_example_safe_defaults": env_ok,
        "secret_scan_hits": secret_hits,
    }


def _which_or_app(cmd: str, extra_paths: tuple[str, ...] = ()) -> str | None:
    found = shutil.which(cmd)
    if found:
        return found
    for p in extra_paths:
        if Path(p).is_file():
            return p
    return None


def _check_external_tooling_availability() -> dict:
    tools = {
        "psql": _which_or_app("psql"),
        "postgres": _which_or_app("postgres"),
        "initdb": _which_or_app("initdb"),
        "docker": _which_or_app("docker", ("/Applications/Docker.app/Contents/Resources/bin/docker",)),
        "podman": _which_or_app("podman"),
        "colima": _which_or_app("colima"),
        "pip-audit": _which_or_app("pip-audit"),
        "playwright": _which_or_app("playwright"),
        "google-chrome": _which_or_app(
            "google-chrome",
            ("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "/usr/bin/google-chrome"),
        ),
        "chromium": _which_or_app("chromium", ("/usr/bin/chromium", "/usr/bin/chromium-browser")),
        "firefox": _which_or_app("firefox", ("/Applications/Firefox.app/Contents/MacOS/firefox",)),
    }
    return {
        "tools_found": {k: v for k, v in tools.items() if v},
        "tools_missing": [k for k, v in tools.items() if not v],
        "external_checks": {
            "postgres_rls_live_execution": (
                "AVAILABLE_REQUIRES_HOST_RUN"
                if (tools["psql"] or tools["docker"])
                else "BLOCKED"
            ),
            "container_build_and_startup": (
                "AVAILABLE_REQUIRES_HOST_RUN"
                if (tools["docker"] or tools["podman"])
                else "BLOCKED"
            ),
            "pip_audit_cve_scan": "BLOCKED" if not tools["pip-audit"] else "REQUIRES_NETWORK_EXECUTION",
            "browser_e2e_and_wcag_audit": (
                "AVAILABLE_REQUIRES_HOST_RUN"
                if (tools["google-chrome"] or tools["chromium"] or tools["playwright"])
                else "BLOCKED"
            ),
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run Milestone 7 read-only local Release Candidate checks")
    parser.add_argument("--skip-backups", action="store_true", help="Skip ./backups verification (for clean CI checkouts)")
    parser.add_argument("--skip-live-db", action="store_true", help="Skip ./skillgraph.db verification (for clean CI checkouts)")
    parser.add_argument("--json-out", type=Path, help="Optional path to write full JSON output")
    args = parser.parse_args(argv)

    checks: dict[str, dict] = {}
    if not args.skip_live_db:
        checks["database_sqlite"] = _check_database(ROOT / "skillgraph.db")
    else:
        checks["database_sqlite"] = {"status": "SKIPPED_BY_FLAG"}

    if not args.skip_backups:
        checks["persistent_backups"] = _check_backups(ROOT / "backups")
    else:
        checks["persistent_backups"] = {"status": "SKIPPED_BY_FLAG"}

    checks["supply_chain_sbom"] = _check_supply_chain()
    checks["frontend_and_routes"] = _check_frontend_and_routes()
    checks["hardening_and_secrets"] = _check_hardening_and_secrets()

    external = _check_external_tooling_availability()
    local_failed = any(v.get("status") == "FAIL" for v in checks.values())
    report = {
        "local_overall_status": "FAIL" if local_failed else "PASS",
        "checks": checks,
        "external_environment": external,
    }
    encoded = json.dumps(report, indent=2)
    if args.json_out:
        args.json_out.write_text(encoded + "\n", encoding="utf-8")
    print(encoded)
    return 1 if local_failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
