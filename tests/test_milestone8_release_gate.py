"""Milestone 8 Release Gate, External Package & Defect Remediation Tests."""
from __future__ import annotations

import copy
import json
import re
from pathlib import Path

from scripts.evaluate_release_gate import SCOPES, ensure_authoritative_evidence, evaluate_gate

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_postgres_rls_verify_sql_columns_match_ddl_schema() -> None:
    """M8-DEF-01 regression: every INSERT column in verify_postgres_rls.sql must exist in DDL."""
    ddl = (REPO_ROOT / "db/postgres/001_schema_rls.sql").read_text(encoding="utf-8")
    rls_sql = (REPO_ROOT / "scripts/verify_postgres_rls.sql").read_text(encoding="utf-8")

    # Parse column names per CREATE TABLE in DDL
    table_cols: dict[str, set[str]] = {}
    for m in re.finditer(r"CREATE TABLE IF NOT EXISTS (\w+)\s*\((.*?)\n\);", ddl, flags=re.S):
        tname = m.group(1)
        body = m.group(2)
        cols = set()
        for ln in body.splitlines():
            s = ln.strip()
            if not s or s.startswith("--") or s.startswith(("UNIQUE", "CHECK", "FOREIGN KEY", "PRIMARY KEY")):
                continue
            col_m = re.match(r"^([a-z_][a-z0-9_]*)\s+", s)
            if col_m:
                cols.add(col_m.group(1))
        table_cols[tname] = cols

    inserts = re.findall(r"INSERT INTO (?:skillgraph\.)?(\w+)\s*\(([^)]+)\)", rls_sql, flags=re.S)
    assert len(inserts) >= 7
    for tname, cols_raw in inserts:
        assert tname in table_cols, f"Unknown table {tname} in verify_postgres_rls.sql"
        used_cols = {c.strip() for c in cols_raw.split(",") if c.strip()}
        unknown = used_cols - table_cols[tname]
        assert unknown == set(), f"verify_postgres_rls.sql uses nonexistent columns on {tname}: {unknown}"

    assert "trigger_event" in rls_sql
    assert "'manual_recheck'" in rls_sql
    assert "ROLLBACK;" in rls_sql


def test_release_gate_evidence_and_fail_closed_semantics() -> None:
    # Historical M8 evidence must be explicitly rejected without silent fallback
    superseded_path = REPO_ROOT / "docs/RELEASE_GATE_EVIDENCE.json"
    superseded_data = json.loads(superseded_path.read_text(encoding="utf-8"))
    try:
        ensure_authoritative_evidence(superseded_path, superseded_data)
        raise AssertionError("Expected ValueError for superseded M8 evidence file")
    except ValueError as exc:
        assert "Superseded" in str(exc)

    # Current release-gate semantics use authoritative Milestone 9 matrix only
    evidence_path = REPO_ROOT / "docs/FINAL_RELEASE_GATE_MATRIX.json"
    data = json.loads(evidence_path.read_text(encoding="utf-8"))
    ensure_authoritative_evidence(evidence_path, data)
    report = evaluate_gate(data)
    assert report["schema_valid"] is True, report["schema_errors"]
    assert report["locks_preserved"] is True

    assert report["decisions"]["local_synthetic_dev"]["decision"] == "GO"
    assert report["decisions"]["local_synthetic_rc"]["decision"] == "GO"
    assert report["decisions"]["institutional_pilot"]["decision"] == "NO-GO"
    assert report["decisions"]["public_production"]["decision"] == "NO-GO"

    # Negative controls: any non-PASS status, missing timestamp, or lock breach must deny promotion
    for bad_status in ("FAIL", "BLOCKED", "PENDING_EXTERNAL_REVIEW", "PENDING_DECISION", "NOT_APPLICABLE"):
        mutated = copy.deepcopy(data)
        mutated["checks"][0]["status"] = bad_status
        res = evaluate_gate(mutated)
        for s in SCOPES:
            if mutated["checks"][0]["check_id"] in ("CHK-PYTEST-SUITE",) or mutated["checks"][0]["blocks_scopes"][s]:
                assert res["decisions"][s]["decision"] == "NO-GO"

    no_ts = copy.deepcopy(data)
    for chk in no_ts["checks"]:
        if chk["status"] == "PASS":
            chk["executed_at"] = None
            break
    res_no_ts = evaluate_gate(no_ts)
    assert res_no_ts["schema_valid"] is False
    assert all(res_no_ts["decisions"][s]["decision"] == "NO-GO" for s in SCOPES)

    unlocked = copy.deepcopy(data)
    unlocked["programme_locks"]["a7_status"] = "ENABLED"
    res_unlocked = evaluate_gate(unlocked)
    assert res_unlocked["locks_preserved"] is False
    assert all(res_unlocked["decisions"][s]["decision"] == "NO-GO" for s in SCOPES)


def test_ci_workflow_contains_all_required_jobs_without_deploy_or_bypass() -> None:
    ci = (REPO_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    for token in (
        "python-test-and-static",
        "dependency-cve-scan",
        "postgres-rls-verify",
        "docker-runtime-smoke",
        "browser-e2e-and-a11y",
        "release-gate",
        "verify_postgres_rls.sql",
        "verify_browser_e2e.mjs",
        "evaluate_release_gate.py --target-scope local_synthetic_rc",
        "pip-audit -r requirements.lock",
        "generate_sbom.py --check",
    ):
        assert token in ci, f"Missing expected CI token: {token}"
    assert "gh release create" not in ci
