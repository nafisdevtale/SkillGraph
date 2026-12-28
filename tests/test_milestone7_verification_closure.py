"""Milestone 7 External Verification & Blocker Closure Regression Tests."""
from __future__ import annotations

import importlib.metadata as md
import json
import re
import site
import subprocess
import sys
import sysconfig
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import app
from scripts import generate_sbom
from scripts.generate_sbom import check_parity, resolve_distribution_paths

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


def _write_fake_dist(site_dir: Path, name: str, version: str, license_expr: str = "MIT") -> None:
    dist_name = name.replace("-", "_")
    info = site_dir / f"{dist_name}-{version}.dist-info"
    info.mkdir(parents=True, exist_ok=True)
    (info / "METADATA").write_text(
        f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\nLicense-Expression: {license_expr}\n",
        encoding="utf-8",
    )


def _write_lock_and_sbom(base: Path, pkgs: list[tuple[str, str, str]]) -> tuple[Path, Path]:
    lock_path = base / "requirements.lock"
    sbom_path = base / "cyclonedx-sbom.json"
    ordered = sorted(pkgs, key=lambda x: x[0].lower())
    lock_path.write_text("\n".join(f"{n}=={v}" for n, v, _ in ordered) + "\n", encoding="utf-8")
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": "urn:uuid:00000000-0000-0000-0000-000000000001",
        "version": 1,
        "metadata": {"component": {"type": "application", "name": "skillgraph", "version": "0.2.0"}},
        "components": [
            {
                "type": "library",
                "name": n,
                "version": v,
                "purl": f"pkg:pypi/{n.lower().replace('_', '-')}@{v}",
                "licenses": [{"expression": lic}],
            }
            for n, v, lic in ordered
        ],
    }
    sbom_path.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
    return lock_path, sbom_path


def test_sbom_check_mode_and_mismatch_detection(tmp_path: Path, monkeypatch) -> None:
    # Spy on importlib.metadata.distributions to assert path=None is NEVER passed
    observed_paths: list[object] = []
    real_distributions = md.distributions

    def _spy_distributions(*args, **kwargs):
        observed_paths.append(kwargs.get("path", "<MISSING>"))
        assert kwargs.get("path") is not None, "importlib.metadata.distributions must never receive path=None"
        return real_distributions(*args, **kwargs)

    monkeypatch.setattr(md, "distributions", _spy_distributions)

    # 1. Existing environment parity check (project .venv when present, else active env — never skipped)
    res = check_parity(
        REPO_ROOT / "requirements.lock",
        REPO_ROOT / "sbom/cyclonedx-sbom.json",
        check_installed=True,
    )
    assert res["ok"] is True
    assert res["installed_match"] is True
    assert res["component_count"] == 25

    # 2. CI-style environment WITHOUT .venv: uses active site-packages (not None) cleanly
    ci_repo = tmp_path / "ci_repo_no_venv"
    ci_repo.mkdir()
    ci_site = tmp_path / "ci_python_site"
    ci_site.mkdir()
    base_pkgs = [("fastapi", "0.165.1", "MIT"), ("pytest", "9.2.0", "MIT")]
    _write_fake_dist(ci_site, "pip", "26.1.2", "MIT")
    for n, v, lic in base_pkgs:
        _write_fake_dist(ci_site, n, v, lic)
    lock_p, sbom_p = _write_lock_and_sbom(ci_repo, base_pkgs)

    monkeypatch.setattr(site, "getsitepackages", lambda: [str(ci_site)])
    monkeypatch.setattr(sysconfig, "get_path", lambda _k: str(ci_site))
    paths, env_mode = resolve_distribution_paths(root=ci_repo)
    assert env_mode == "active_python_env"
    assert paths == [str(ci_site)]

    ci_res = check_parity(lock_p, sbom_p, check_installed=True, root=ci_repo)
    assert ci_res["ok"] is True
    assert ci_res["environment_mode"] == "active_python_env"

    # 3. Missing locked dependency in CI-style env must fail explicitly
    missing_site = tmp_path / "missing_site"
    missing_site.mkdir()
    _write_fake_dist(missing_site, "fastapi", "0.165.1", "MIT")
    with pytest.raises(RuntimeError, match="missing="):
        check_parity(lock_p, sbom_p, check_installed=True, root=ci_repo, dist_paths=[str(missing_site)])

    # 4. Wrong installed dependency version must fail explicitly
    wrong_ver_site = tmp_path / "wrong_ver_site"
    wrong_ver_site.mkdir()
    _write_fake_dist(wrong_ver_site, "fastapi", "0.165.0", "MIT")
    _write_fake_dist(wrong_ver_site, "pytest", "9.2.0", "MIT")
    with pytest.raises(RuntimeError, match="version_mismatch="):
        check_parity(lock_p, sbom_p, check_installed=True, root=ci_repo, dist_paths=[str(wrong_ver_site)])

    # 5. Unexpected extra dependency must fail explicitly
    extra_site = tmp_path / "extra_site"
    extra_site.mkdir()
    for n, v, lic in base_pkgs:
        _write_fake_dist(extra_site, n, v, lic)
    _write_fake_dist(extra_site, "unexpected-runner-pkg", "1.2.3", "MIT")
    with pytest.raises(RuntimeError, match="extra="):
        check_parity(lock_p, sbom_p, check_installed=True, root=ci_repo, dist_paths=[str(extra_site)])

    # 6. Lockfile / SBOM mismatch must fail explicitly
    bad_lock = tmp_path / "bad_requirements.lock"
    bad_lock.write_text("fastapi==0.165.1\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="mismatch"):
        check_parity(bad_lock, sbom_p, check_installed=False)

    # 7. Malformed SBOM (invalid JSON & invalid structure) must fail cleanly
    malformed_json = tmp_path / "bad.json"
    malformed_json.write_text("{not-valid-json", encoding="utf-8")
    with pytest.raises(RuntimeError, match="Malformed SBOM JSON"):
        check_parity(lock_p, malformed_json, check_installed=False)

    malformed_struct = tmp_path / "bad_struct.json"
    malformed_struct.write_text(json.dumps({"bomFormat": "CycloneDX", "components": "wrong"}), encoding="utf-8")
    with pytest.raises(RuntimeError, match="Malformed SBOM"):
        check_parity(lock_p, malformed_struct, check_installed=False)

    # 8. Also test SCRIPT_ROOT without .venv in resolve_distribution_paths
    no_venv_root = tmp_path / "no_venv_project"
    no_venv_root.mkdir()
    assert not (no_venv_root / ".venv").exists()
    resolved, mode = generate_sbom.resolve_distribution_paths(root=no_venv_root)
    assert resolved and all(isinstance(p, str) and p for p in resolved)
    assert mode == "active_python_env"
    assert all(p is not None and isinstance(p, list) and len(p) >= 1 for p in observed_paths)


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
