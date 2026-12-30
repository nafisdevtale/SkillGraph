#!/usr/bin/env python3
"""Fail-closed SkillGraph Release Gate evaluator.

Evaluates the authoritative Milestone 9 matrix (docs/FINAL_RELEASE_GATE_MATRIX.json)
across four distinct release scopes:
  1. local_synthetic_dev
  2. local_synthetic_rc
  3. institutional_pilot
  4. public_production

Design guarantees:
- Authoritative matrix enforcement: CLI evaluation defaults to
  docs/FINAL_RELEASE_GATE_MATRIX.json and refuses superseded Milestone 8 evidence
  (docs/RELEASE_GATE_EVIDENCE.json or milestone != 'M9') with zero fallback.
- Strictly fail-closed: only status == "PASS" satisfies a gate requirement.
- BLOCKED, FAIL, PENDING_EXTERNAL_REVIEW, PENDING_DECISION, NOT_APPLICABLE, or missing
  checks all block promotion.
- PASS checks MUST carry a valid timezone-aware ISO-8601 execution timestamp not older
  than max_age_days (default & hard ceiling: 30 days) and not in the future (+5 min skew),
  non-empty result/command, and an existing evidence_location path when repo-relative.
- Checks requiring independent third-party attestation (CHK-INDEPENDENT-PENTEST,
  CHK-MANUAL-AT-WCAG) fail closed if marked PASS with independently_reviewed != True.
- Preserves mandatory programme locks; no manual bypass / force-override flag exists.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_EVIDENCE = ROOT / "docs" / "FINAL_RELEASE_GATE_MATRIX.json"
AUTHORITATIVE_MILESTONES = ("M9", "Batch 7.1", "Batch 8.1")
MAX_ALLOWED_AGE_DAYS = 30
MAX_FUTURE_SKEW = timedelta(minutes=5)

SCOPES = (
    "local_synthetic_dev",
    "local_synthetic_rc",
    "institutional_pilot",
    "public_production",
)

ALLOWED_STATUSES = {
    "PASS",
    "FAIL",
    "BLOCKED",
    "PENDING_EXTERNAL_REVIEW",
    "PENDING_DECISION",
    "NOT_APPLICABLE",
}

INDEPENDENT_REVIEW_REQUIRED_IF_PASS = {
    "CHK-INDEPENDENT-PENTEST",
    "CHK-MANUAL-AT-WCAG",
}

EXPECTED_LOCKS = {
    "ai_features_enabled": False,
    "ai_agents_enabled": False,
    "a7_status": "MANDATORILY_DISABLED",
    "iv09_to_iv12": "LOCKED",
    "phase_v": "LOCKED",
    "ui10": "FAIL_CLOSED",
    "conf14": "OPEN_DECISION",
    "competency_level_equivalence": "UNRESOLVED_FAIL_CLOSED",
    "patent_ip": "NO_GO_DEFERRED",
}

REQUIRED_CHECK_IDS_BY_SCOPE = {
    "local_synthetic_dev": {
        "CHK-PYTEST-SUITE",
        "CHK-SQLITE-INTEGRITY",
        "CHK-SQLITE-BACKUPS",
        "CHK-JS-SYNTAX",
        "CHK-LOCAL-SECURITY-STATIC",
        "CHK-SBOM-PARITY",
        "CHK-PROGRAMME-LOCKS",
    },
    "local_synthetic_rc": {
        "CHK-PYTEST-SUITE",
        "CHK-SQLITE-INTEGRITY",
        "CHK-SQLITE-BACKUPS",
        "CHK-JS-SYNTAX",
        "CHK-LOCAL-SECURITY-STATIC",
        "CHK-SBOM-PARITY",
        "CHK-PROGRAMME-LOCKS",
        "CHK-PIP-AUDIT-CVE",
        "CHK-DOCKER-BUILD-RUNTIME",
        "CHK-BROWSER-E2E",
        "CHK-BROWSER-A11Y-AUTO",
    },
    "institutional_pilot": {
        "CHK-PYTEST-SUITE",
        "CHK-SQLITE-INTEGRITY",
        "CHK-SQLITE-BACKUPS",
        "CHK-JS-SYNTAX",
        "CHK-LOCAL-SECURITY-STATIC",
        "CHK-SBOM-PARITY",
        "CHK-PROGRAMME-LOCKS",
        "CHK-PIP-AUDIT-CVE",
        "CHK-DOCKER-BUILD-RUNTIME",
        "CHK-BROWSER-E2E",
        "CHK-BROWSER-A11Y-AUTO",
        "CHK-PG-RLS-LIVE",
        "CHK-MANUAL-AT-WCAG",
        "CHK-INSTITUTIONAL-AUTH",
        "CHK-DPDP-LEGAL-GUARDIAN",
        "CHK-CONF14-RUBRIC-DECISION",
        "CHK-HOSTING-TLS-BACKUP-IR",
        "CHK-INDEPENDENT-PENTEST",
    },
    "public_production": {
        "CHK-PYTEST-SUITE",
        "CHK-SQLITE-INTEGRITY",
        "CHK-SQLITE-BACKUPS",
        "CHK-JS-SYNTAX",
        "CHK-LOCAL-SECURITY-STATIC",
        "CHK-SBOM-PARITY",
        "CHK-PROGRAMME-LOCKS",
        "CHK-PIP-AUDIT-CVE",
        "CHK-DOCKER-BUILD-RUNTIME",
        "CHK-BROWSER-E2E",
        "CHK-BROWSER-A11Y-AUTO",
        "CHK-PG-RLS-LIVE",
        "CHK-MANUAL-AT-WCAG",
        "CHK-INSTITUTIONAL-AUTH",
        "CHK-DPDP-LEGAL-GUARDIAN",
        "CHK-CONF14-RUBRIC-DECISION",
        "CHK-HOSTING-TLS-BACKUP-IR",
        "CHK-INDEPENDENT-PENTEST",
        "CHK-AUDIT-ANCHORING",
        "CHK-OPS-MONITORING-DR",
        "CHK-IP-TRADEMARK-CLEARANCE",
        "CHK-PUBLIC-PROD-AUTH",
    },
}


def _parse_iso_utc(raw: object) -> datetime:
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("empty or non-string timestamp")
    normalized = raw.strip().replace("Z", "+00:00")
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        raise ValueError("timestamp must include timezone offset or 'Z'")
    return dt.astimezone(timezone.utc)


def evaluate_gate(
    data: dict,
    *,
    reference_time: datetime | None = None,
    max_age_days: int = MAX_ALLOWED_AGE_DAYS,
    repo_root: Path = ROOT,
) -> dict:
    if not isinstance(data, dict):
        raise ValueError("Release gate evidence root must be a JSON object")
    if max_age_days < 1 or max_age_days > MAX_ALLOWED_AGE_DAYS:
        raise ValueError(f"max_age_days must be between 1 and {MAX_ALLOWED_AGE_DAYS}")

    now_utc = (reference_time or datetime.now(timezone.utc)).astimezone(timezone.utc)
    max_age = timedelta(days=max_age_days)

    errors: list[str] = []
    locks = data.get("programme_locks")
    if not isinstance(locks, dict):
        errors.append("Missing or malformed 'programme_locks' object")
    else:
        for k, expected in EXPECTED_LOCKS.items():
            if locks.get(k) != expected:
                errors.append(f"Programme lock mismatch for {k}: expected {expected!r}, got {locks.get(k)!r}")

    checks_list = data.get("checks")
    if not isinstance(checks_list, list) or not checks_list:
        raise ValueError("Release gate evidence must contain a non-empty 'checks' list")

    by_id: dict[str, dict] = {}
    for idx, chk in enumerate(checks_list):
        if not isinstance(chk, dict):
            errors.append(f"checks[{idx}] must be an object")
            continue
        cid = chk.get("check_id")
        if not isinstance(cid, str) or not cid.strip():
            errors.append(f"checks[{idx}] missing valid 'check_id'")
            continue
        if cid in by_id:
            errors.append(f"Duplicate check_id: {cid}")
            continue

        status = chk.get("status")
        if status not in ALLOWED_STATUSES:
            errors.append(f"{cid}: invalid status {status!r}")

        if not isinstance(chk.get("independently_reviewed"), bool):
            errors.append(f"{cid}: independently_reviewed must be boolean")

        blocks = chk.get("blocks_scopes")
        if (
            not isinstance(blocks, dict)
            or set(blocks.keys()) != set(SCOPES)
            or any(not isinstance(blocks[s], bool) for s in SCOPES)
        ):
            errors.append(f"{cid}: blocks_scopes must define booleans for all 4 scopes")

        ev_loc = chk.get("evidence_location")
        if not isinstance(ev_loc, str) or not ev_loc.strip():
            errors.append(f"{cid}: evidence_location is missing")
        else:
            candidate = repo_root / ev_loc.split("#", 1)[0]
            if not candidate.exists():
                errors.append(f"{cid}: evidence_location path does not exist: {ev_loc}")

        if status == "PASS":
            if not isinstance(chk.get("command_or_workflow"), str) or not chk["command_or_workflow"].strip():
                errors.append(f"{cid}: PASS check missing command_or_workflow")
            if not isinstance(chk.get("result"), str) or not chk["result"].strip():
                errors.append(f"{cid}: PASS check missing result summary")
            try:
                dt = _parse_iso_utc(chk.get("executed_at"))
                if dt > now_utc + MAX_FUTURE_SKEW:
                    errors.append(f"{cid}: executed_at timestamp is in the future ({chk.get('executed_at')})")
                elif now_utc - dt > max_age:
                    errors.append(
                        f"{cid}: executed_at timestamp is stale (> {max_age_days} days old: {chk.get('executed_at')})"
                    )
            except ValueError as exc:
                errors.append(f"{cid}: invalid executed_at timestamp ({exc})")

            if cid in INDEPENDENT_REVIEW_REQUIRED_IF_PASS and chk.get("independently_reviewed") is not True:
                errors.append(f"{cid}: false PASS rejected — independently_reviewed must be true")

        by_id[cid] = chk

    decisions: dict[str, dict] = {}
    for scope in SCOPES:
        req_ids = REQUIRED_CHECK_IDS_BY_SCOPE[scope]
        blocking_checks: list[dict] = []
        passing_checks: list[str] = []

        for cid in sorted(req_ids):
            chk = by_id.get(cid)
            if chk is None:
                blocking_checks.append({"check_id": cid, "reason": "MISSING_REQUIRED_CHECK"})
                continue
            if chk.get("status") != "PASS":
                blocking_checks.append({"check_id": cid, "status": chk.get("status"), "reason": "NOT_PASS"})
            else:
                passing_checks.append(cid)

        for cid, chk in by_id.items():
            blocks_map = chk.get("blocks_scopes")
            if isinstance(blocks_map, dict) and blocks_map.get(scope) is True and chk.get("status") != "PASS":
                if not any(b["check_id"] == cid for b in blocking_checks):
                    blocking_checks.append({"check_id": cid, "status": chk.get("status"), "reason": "FLAGGED_BLOCKING"})

        approved = (len(errors) == 0) and (len(blocking_checks) == 0)
        decisions[scope] = {
            "decision": "GO" if approved else "NO-GO",
            "approved": approved,
            "passing_count": len(passing_checks),
            "required_count": len(req_ids),
            "passing_checks": passing_checks,
            "blocking_checks": blocking_checks,
        }

    return {
        "schema_valid": len(errors) == 0,
        "schema_errors": errors,
        "locks_preserved": not any("Programme lock" in e or "programme_locks" in e for e in errors),
        "evaluated_at_utc": now_utc.isoformat(),
        "max_age_days": max_age_days,
        "decisions": decisions,
    }


def ensure_authoritative_evidence(evidence_path: Path, data: dict) -> None:
    """Reject superseded release-gate evidence files and prevent silent fallback."""
    resolved = evidence_path.resolve()
    if resolved != DEFAULT_EVIDENCE.resolve():
        raise ValueError(
            f"Superseded or non-authoritative evidence rejected ({evidence_path}); "
            f"only authoritative matrix {DEFAULT_EVIDENCE.relative_to(ROOT)} is permitted"
        )
    if data.get("milestone") not in AUTHORITATIVE_MILESTONES:
        raise ValueError(
            f"Superseded evidence milestone rejected: expected one of {AUTHORITATIVE_MILESTONES!r}, "
            f"got {data.get('milestone')!r}"
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Fail-closed SkillGraph Release Gate Evaluator (zero overrides)")
    parser.add_argument(
        "--evidence",
        type=Path,
        default=DEFAULT_EVIDENCE,
        help="Path to authoritative Milestone 9 FINAL_RELEASE_GATE_MATRIX.json",
    )
    parser.add_argument(
        "--target-scope",
        choices=SCOPES,
        help="Optional release scope to enforce (exits non-zero if NO-GO)",
    )
    parser.add_argument(
        "--max-age-days",
        type=int,
        default=MAX_ALLOWED_AGE_DAYS,
        help=f"Strict freshness window in days (1..{MAX_ALLOWED_AGE_DAYS})",
    )
    parser.add_argument("--json-out", type=Path, help="Optional path to write full evaluation JSON report")
    args = parser.parse_args(argv)

    try:
        data = json.loads(args.evidence.read_text(encoding="utf-8"))
        ensure_authoritative_evidence(args.evidence, data)
        report = evaluate_gate(data, max_age_days=args.max_age_days)
    except Exception as exc:
        err = {"schema_valid": False, "schema_errors": [str(exc)], "decisions": {}}
        print(json.dumps(err, indent=2), file=sys.stderr)
        return 1

    encoded = json.dumps(report, indent=2)
    if args.json_out:
        args.json_out.write_text(encoded + "\n", encoding="utf-8")
    print(encoded)

    if not report["schema_valid"]:
        return 1
    if args.target_scope and not report["decisions"][args.target_scope]["approved"]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
