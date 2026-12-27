"""Milestone 7 External Verification & Blocker Closure Regression Tests."""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

from fastapi.testclient import TestClient

from app.main import app
from scripts.generate_sbom import check_parity

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_frontend_accessibility_all_controls_and_buttons_labeled() -> None:
    js = (REPO_ROOT / "web/app.js").read_text(encoding="utf-8")
    js_no_labels = re.sub(r"<label\b[^>]*>.*?</label>", "", js, flags=re.S | re.I)
    outside = re.findall(r"<(input|select|textarea)\b([^>]*)>", js_no_labels, flags=re.I)
    unlabeled = []
    for tag, attrs in outside:
        if "aria-label" in attrs or re.search(r'type=["\']hidden["\']', attrs):
            continue
        m_id = re.search(r'\bid=["\']([^"\']+)["\']', attrs)
        has_for = bool(m_id and re.search(rf'<label[^>]*\bfor=["\']{re.escape(m_id.group(1))}["\']', js))
        if not has_for:
            unlabeled.append((tag, attrs))
    assert unlabeled == [], f"Unlabeled form controls found: {unlabeled}"

    buttons = re.findall(r"<button\b([^>]*)>(.*?)</button>", js, flags=re.S)
    empty_btns = [
        b for b in buttons if not re.sub(r"<[^>]+>", "", b[1]).strip() and "aria-label" not in b[0]
    ]
    assert empty_btns == [], f"Buttons missing accessible text/aria-label: {empty_btns}"


def test_sbom_check_mode_and_mismatch_detection(tmp_path: Path) -> None:
    res = check_parity(
        REPO_ROOT / "requirements.lock",
        REPO_ROOT / "sbom/cyclonedx-sbom.json",
        check_installed=(REPO_ROOT / ".venv/lib/python3.14/site-packages").is_dir(),
    )
    assert res["ok"] is True
    assert res["component_count"] == 22

    bad_lock = tmp_path / "requirements.lock"
    bad_lock.write_text("fastapi==0.165.1\n", encoding="utf-8")
    try:
        check_parity(bad_lock, REPO_ROOT / "sbom/cyclonedx-sbom.json", check_installed=False)
        raise AssertionError("Expected RuntimeError on lockfile/SBOM mismatch")
    except RuntimeError as exc:
        assert "mismatch" in str(exc).lower()


def test_verify_local_rc_script_runs_honestly_and_deterministically() -> None:
    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts/verify_local_rc.py"), "--skip-live-db", "--skip-backups"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    data = json.loads(proc.stdout)
    assert data["local_overall_status"] == "PASS"
    assert data["checks"]["supply_chain_sbom"]["status"] == "PASS"
    assert data["checks"]["frontend_and_routes"]["status"] == "PASS"
    assert data["checks"]["hardening_and_secrets"]["status"] == "PASS"
    # Must never mark missing external tooling as PASS
    ext = data["external_environment"]["external_checks"]
    for key, val in ext.items():
        if key in set(data["external_environment"]["tools_missing"]):
            assert val != "PASS"


def test_security_headers_and_error_responses() -> None:
    client = TestClient(app)
    for ep in ("/", "/assets/app.js", "/api/health", "/api/unknown-m7-route"):
        r = client.get(ep)
        assert r.headers.get("x-content-type-options") == "nosniff"
        assert r.headers.get("x-frame-options") == "DENY"
        assert r.headers.get("referrer-policy") == "strict-origin-when-cross-origin"
        assert r.headers.get("permissions-policy") == "camera=(), microphone=(), geolocation=()"
        assert r.headers.get("cross-origin-opener-policy") == "same-origin"
        assert "default-src 'self'" in (r.headers.get("content-security-policy") or "")
        if ep.startswith("/api/"):
            assert r.headers.get("cache-control") == "no-store"


def test_postgres_verification_package_structure() -> None:
    ddl = (REPO_ROOT / "db/postgres/001_schema_rls.sql").read_text(encoding="utf-8")
    rls_test = (REPO_ROOT / "scripts/verify_postgres_rls.sql").read_text(encoding="utf-8")
    assert "NOBYPASSRLS" in ddl
    assert "FORCE ROW LEVEL SECURITY" in ddl
    assert "AUDIT_LOG_IMMUTABLE" in ddl
    assert "SET LOCAL ROLE skillgraph_app;" in rls_test
    assert "RESET app.current_tenant_id;" in rls_test
    assert "FAIL_CLOSED_VIOLATION" in rls_test
    assert "ROLLBACK;" in rls_test
