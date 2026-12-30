"""Milestone 9 Final Assurance Audit, PG Consistency & Release-Gate Negative Tests."""
from __future__ import annotations

import copy
import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from scripts.evaluate_release_gate import SCOPES, evaluate_gate

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_postgres_version_consistency_across_compose_ci_ddl_and_docs() -> None:
    compose = (REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    ci = (REPO_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    ddl = (REPO_ROOT / "db/postgres/001_schema_rls.sql").read_text(encoding="utf-8")
    ops = (REPO_ROOT / "docs/DEPLOYMENT_AND_OPERATIONS.md").read_text(encoding="utf-8")

    assert "image: postgres:16-alpine" in compose
    assert "image: postgres:17-alpine" not in compose
    assert "image: postgres:16-alpine" in ci
    assert "PostgreSQL 16" in ddl
    assert "PostgreSQL 16" in ops


def test_ci_integrity_dependencies_permissions_pins_and_no_release() -> None:
    ci = (REPO_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    assert "permissions:\n  contents: read" in ci
    # Pin GitHub Actions to commit SHAs
    assert "actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683" in ci
    assert "actions/setup-python@42375524e23c412d93fb67b49958b491fce71c38" in ci
    assert "actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020" in ci
    assert "42375524e23c49c793f58a5414341f78a1e9a73b" not in ci
    assert "39370e3970a6d050b480ffad3ff03e8c4d9f537a" not in ci
    assert "39370e3970a6d050b480ffad4ff0ed4d3fdee5af" not in ci
    # Release-gate must explicitly bind authoritative Milestone 9 matrix
    assert "--evidence docs/FINAL_RELEASE_GATE_MATRIX.json" in ci
    assert "RELEASE_GATE_EVIDENCE.json" not in ci
    # Loopback only for CI Postgres service
    assert "127.0.0.1:5432:5432" in ci
    # Explicit anti-skip requirement on release-gate
    for req_job in (
        "needs.python-test-and-static.result == 'success'",
        "needs.dependency-cve-scan.result == 'success'",
        "needs.postgres-rls-verify.result == 'success'",
        "needs.docker-runtime-smoke.result == 'success'",
        "needs.browser-e2e-and-a11y.result == 'success'",
    ):
        assert req_job in ci
    # Zero deploy / publish actions
    for forbidden in ("gh release", "docker push", "kubectl apply", "terraform apply"):
        assert forbidden not in ci
    # Ensure CI register 403 smoke test payload passes RegisterInput schema (M9-FND-01 regression)
    assert "Synthetic Student" in ci and "'tenant_id':1" in ci


def test_release_gate_negative_and_adversarial_controls() -> None:
    ev_path = REPO_ROOT / "docs/FINAL_RELEASE_GATE_MATRIX.json"
    baseline = json.loads(ev_path.read_text(encoding="utf-8"))
    ts_values = [
        datetime.fromisoformat(c["executed_at"].replace("Z", "+00:00"))
        for c in baseline["checks"]
        if c.get("status") == "PASS" and c.get("executed_at")
    ]
    ref_time = max(ts_values)
    res = evaluate_gate(baseline, reference_time=ref_time)
    assert res["schema_valid"] is True, res["schema_errors"]
    assert res["locks_preserved"] is True
    assert res["decisions"]["local_synthetic_dev"]["decision"] == "GO"
    assert res["decisions"]["local_synthetic_rc"]["decision"] == "GO"
    assert res["decisions"]["institutional_pilot"]["decision"] == "NO-GO"
    assert res["decisions"]["public_production"]["decision"] == "NO-GO"

    # Regression: CHK-SQLITE-BACKUPS must resolve to an existing tracked reference (not gitignored backups/)
    backup_chk = next(c for c in baseline["checks"] if c["check_id"] == "CHK-SQLITE-BACKUPS")
    assert backup_chk["evidence_location"] == "docs/VERIFICATION_EVIDENCE_INDEX.md#3"
    tracked_rel = backup_chk["evidence_location"].split("#", 1)[0]
    assert (REPO_ROOT / tracked_rel).is_file()
    if (REPO_ROOT / ".git").exists():
        tracked_proc = subprocess.run(
            ["git", "ls-files", "--error-unmatch", tracked_rel],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
        )
        assert tracked_proc.returncode == 0, tracked_proc.stderr

    # CLI must default to FINAL_RELEASE_GATE_MATRIX.json and reject superseded M8 evidence
    proc_superseded = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "scripts/evaluate_release_gate.py"),
            "--evidence",
            str(REPO_ROOT / "docs/RELEASE_GATE_EVIDENCE.json"),
        ],
        capture_output=True,
        text=True,
    )
    assert proc_superseded.returncode == 1
    assert "Superseded" in proc_superseded.stderr

    proc_default = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "scripts/evaluate_release_gate.py"),
            "--target-scope",
            "local_synthetic_rc",
        ],
        capture_output=True,
        text=True,
    )
    assert proc_default.returncode == 0, proc_default.stderr

    # 1. Missing required check
    missing_chk = copy.deepcopy(baseline)
    missing_chk["checks"] = [c for c in missing_chk["checks"] if c["check_id"] != "CHK-PYTEST-SUITE"]
    r_missing = evaluate_gate(missing_chk, reference_time=ref_time)
    assert all(r_missing["decisions"][s]["decision"] == "NO-GO" for s in SCOPES)

    # 2. Stale timestamp (>30 days old)
    stale = copy.deepcopy(baseline)
    for c in stale["checks"]:
        if c["check_id"] == "CHK-PYTEST-SUITE":
            c["executed_at"] = (ref_time - timedelta(days=45)).isoformat().replace("+00:00", "Z")
            break
    r_stale = evaluate_gate(stale, reference_time=ref_time)
    assert r_stale["schema_valid"] is False
    assert all(r_stale["decisions"][s]["decision"] == "NO-GO" for s in SCOPES)

    # 3. Malformed timestamp & future timestamp
    bad_ts = copy.deepcopy(baseline)
    bad_ts["checks"][0]["executed_at"] = "not-a-timestamp"
    assert evaluate_gate(bad_ts, reference_time=ref_time)["schema_valid"] is False

    future_ts = copy.deepcopy(baseline)
    future_ts["checks"][0]["executed_at"] = (ref_time + timedelta(hours=2)).isoformat().replace("+00:00", "Z")
    assert evaluate_gate(future_ts, reference_time=ref_time)["schema_valid"] is False

    # 4. False PASS on independent pentest without independently_reviewed=True
    false_pass = copy.deepcopy(baseline)
    for c in false_pass["checks"]:
        if c["check_id"] == "CHK-INDEPENDENT-PENTEST":
            c["status"] = "PASS"
            c["executed_at"] = ref_time.isoformat().replace("+00:00", "Z")
            c["independently_reviewed"] = False
            break
    r_fp = evaluate_gate(false_pass, reference_time=ref_time)
    assert r_fp["schema_valid"] is False
    assert r_fp["decisions"]["institutional_pilot"]["decision"] == "NO-GO"

    # 5. Nonexistent evidence_location file
    bad_path = copy.deepcopy(baseline)
    bad_path["checks"][0]["evidence_location"] = "docs/DOES_NOT_EXIST.md"
    assert evaluate_gate(bad_path, reference_time=ref_time)["schema_valid"] is False

    # 6. Malformed blocks_scopes (non-boolean) & malformed root
    bad_blocks = copy.deepcopy(baseline)
    bad_blocks["checks"][0]["blocks_scopes"]["public_production"] = "yes"
    assert evaluate_gate(bad_blocks, reference_time=ref_time)["schema_valid"] is False

    # 7. Reject bypass flags in CLI
    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts/evaluate_release_gate.py"), "--force"],
        capture_output=True,
        text=True,
    )
    assert proc.returncode != 0
