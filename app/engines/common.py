"""Shared infrastructure for SkillGraph's four mathematical engines (UCEV, CARE, FAIR, RISE).

Provides:
- Immutable governance locks mirroring docs/FINAL_RELEASE_GATE_MATRIX.json
- Documented upstream specification conflicts and fail-closed gap boundaries
- Canonical JSON serialization and SHA-256 provenance digests
- Exact integer-paise / Decimal monetary arithmetic (ENG-RB-01)
- Versioned EngineEnvelope output wrapper
- Structured exception hierarchy for fail-closed handling
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation
from typing import Any

SCHEMA_VERSION = "sg-engines-v1.0"

ENGINE_VERSIONS: dict[str, str] = {
    "UCEV": "1.0.0-r25.12",
    "CARE": "1.0.0-r25.12",
    "FAIR": "1.0.0-r25.12",
    "RISE": "1.0.0-r25.12",
    "INTEGRATION": "1.0.0-iv04-v1.1",
}

GOVERNANCE_LOCKS: dict[str, str] = {
    "ai_inference_default": "DISABLED",
    "autonomous_agents_default": "DISABLED",
    "a7_status": "MANDATORILY_DISABLED",
    "ui_10_status": "FAIL_CLOSED",
    "conf_14_status": "OPEN_DECISION",
    "competency_level_equivalence": "UNRESOLVED_FAIL_CLOSED",
    "iv_09_to_iv_12": "LOCKED",
    "phase_v_release_designation": "LOCKED",
    "patent_ip_status": "NO-GO / DEFERRED",
    "institutional_pilot": "NO-GO",
    "public_production": "NO-GO",
    "personal_expenditure": "INR 0",
    "mandatory_external_ai_apis": "0",
    "data_mode": "SYNTHETIC_ONLY",
}

SPEC_CONFLICTS_AND_GAPS: dict[str, dict[str, str]] = {
    "ENG-RB-06": {
        "area": "FAIR multi-unresolved mandatory state precedence disposition table",
        "status": "LOCAL_CANONICAL_PENDING_EXTERNAL_RATIFICATION",
        "behavior": (
            "Applies conservative protective precedence: HOLD_DISPUTE_ADJUDICATION > "
            "HOLD_TEMP_OUTAGE > PENDING_STATUTORY_VERIFY > ROUTE_ALT_ASSESSMENT > "
            "REJECT_UNMET_HARD > ELIGIBLE_SHORTLIST. Never auto-maps UNKNOWN to GAP."
        ),
    },
    "CONF-14": {
        "area": "Cross-source competency-level rubric equivalence mapping",
        "status": "OPEN_DECISION",
        "behavior": "Fail-closed; no invented cross-framework L1..L5 equivalence mapping is applied.",
    },
    "CARE-AT-7D-01": {
        "area": "Original detailed wording of six CARE transfer dimensions",
        "status": "SOURCE_PARTIAL_PENDING_RECOVERY",
        "behavior": "Preserves five mastery dimensions M=(K,P,R,T,I) and four canonical scaffold stages.",
    },
    "DS-01..27": {
        "area": "Real-world dataset acquisition & G1-G8 admission gates",
        "status": "ACQUISITION_PENDING",
        "behavior": "Synthetic fixtures only; Zone E research ETL (HO-11) fails closed without G1-G8.",
    },
    "LEG-COR-01..11": {
        "area": "DPDP / minor safeguarding / jurisdiction legal sign-off",
        "status": "PENDING_QUALIFIED_LEGAL_REVIEW",
        "behavior": "Non-waivable child safety locks enforced; no real student data permitted.",
    },
    "R23-GATES": {
        "area": "Empirical sustainability and field efficacy gates",
        "status": "0/10_NOT_EXECUTED",
        "behavior": "No empirical claims of effectiveness, profitability, or field validity.",
    },
    "ENG-RB-07": {
        "area": "UCEV live rule-update and dangling dependency independent oracle",
        "status": "MITIGATED_BY_INDEPENDENT_ORACLE",
        "behavior": "Standalone BFS/fixed-point oracle shares zero helpers with M1-M5 incremental engines.",
    },
}


class EngineError(Exception):
    """Base error for deterministic engine failures."""

    code: str = "ENGINE_ERROR"
    http_status: int = 400

    def __init__(self, message: str, *, code: str | None = None, http_status: int | None = None, details: dict[str, Any] | None = None):
        super().__init__(message)
        if code is not None:
            self.code = code
        if http_status is not None:
            self.http_status = http_status
        self.details = details or {}


class EngineSpecGapError(EngineError):
    """Raised when an operation depends on an unresolved specification contract."""

    code = "ENGINE_SPEC_GAP_FAIL_CLOSED"
    http_status = 422


class GovernanceBlockedError(EngineError):
    """Raised when a governance lock or non-waivable safety rule blocks an action."""

    code = "GOVERNANCE_BLOCKED"
    http_status = 403


class AuthorizationDeniedError(EngineError):
    """Raised on unauthorized actor, role, tenant, or COI violation."""

    code = "AUTHORIZATION_DENIED"
    http_status = 403


class ConcurrencyConflictError(EngineError):
    """Raised on optimistic MVCC expected_version mismatch."""

    code = "CONCURRENCY_CONFLICT"
    http_status = 409


class A7MandatorilyDisabledError(GovernanceBlockedError):
    """Raised unconditionally whenever any execution/routing targets A7."""

    code = "A7_MANDATORILY_DISABLED"
    http_status = 403


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def canonical_json(obj: Any) -> str:
    """Serialize deterministically for cryptographic digests and audit reproducibility."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=_json_default)


def _json_default(value: Any) -> Any:
    if isinstance(value, Decimal):
        return str(value)
    if isinstance(value, datetime):
        dt = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat(timespec="seconds")
    if isinstance(value, (set, frozenset)):
        return sorted(value, key=lambda x: str(x))
    if hasattr(value, "to_dict"):
        return value.to_dict()
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")


def canonical_digest_sha256(obj: Any) -> str:
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


def rupees_to_paise(amount: int | str | Decimal) -> int:
    """Convert INR amount into exact integer paise (no floating-point drift allowed)."""
    if isinstance(amount, bool):
        raise EngineError("Boolean value is not a valid monetary amount", code="INVALID_MONEY")
    if isinstance(amount, float):
        raise EngineError(
            "Floating-point monetary inputs are forbidden (ENG-RB-01); pass int, str, or Decimal.",
            code="INVALID_MONEY_FLOAT",
        )
    try:
        dec = Decimal(str(amount))
    except (InvalidOperation, ValueError) as exc:
        raise EngineError(f"Invalid monetary amount: {amount!r}", code="INVALID_MONEY") from exc
    if not dec.is_finite():
        raise EngineError(f"Non-finite monetary amount: {amount!r}", code="INVALID_MONEY")
    scaled = dec * Decimal("100")
    if scaled != scaled.to_integral_value(rounding=ROUND_HALF_UP):
        raise EngineError(
            f"Monetary amount {amount!r} has sub-paise precision; exact integer paise required.",
            code="INVALID_MONEY_PRECISION",
        )
    return int(scaled)


def paise_to_rupees_str(paise: int) -> str:
    if isinstance(paise, bool) or not isinstance(paise, int):
        raise EngineError("Paise amount must be an exact integer", code="INVALID_MONEY")
    sign = "-" if paise < 0 else ""
    abs_p = abs(paise)
    return f"{sign}{abs_p // 100}.{abs_p % 100:02d}"


@dataclass(frozen=True)
class EngineEnvelope:
    """Versioned, auditable result envelope produced by every SkillGraph engine."""

    engine_id: str
    engine_version: str
    schema_version: str
    computed_at_utc: str
    tenant_id: int | None
    input_digest_sha256: str
    output_digest_sha256: str
    deterministic: bool
    human_authority_required: bool
    advisory_only: bool
    payload: dict[str, Any]
    explanations: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def make_envelope(
    *,
    engine_id: str,
    tenant_id: int | None,
    input_obj: Any,
    payload: dict[str, Any],
    explanations: list[str] | None = None,
    warnings: list[str] | None = None,
    human_authority_required: bool = True,
    advisory_only: bool = False,
) -> EngineEnvelope:
    version = ENGINE_VERSIONS.get(engine_id, "0.0.0-unknown")
    in_digest = canonical_digest_sha256(input_obj)
    out_digest = canonical_digest_sha256(payload)
    return EngineEnvelope(
        engine_id=engine_id,
        engine_version=version,
        schema_version=SCHEMA_VERSION,
        computed_at_utc=utc_now_iso(),
        tenant_id=tenant_id,
        input_digest_sha256=in_digest,
        output_digest_sha256=out_digest,
        deterministic=True,
        human_authority_required=human_authority_required,
        advisory_only=advisory_only,
        payload=payload,
        explanations=list(explanations or []),
        warnings=list(warnings or []),
    )
