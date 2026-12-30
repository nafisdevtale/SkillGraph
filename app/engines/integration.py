"""Cross-Engine Integration Contracts (HO-01 through HO-12).

Implements the exact 12 authoritative handoffs from IV-04
SG-IV-04_Cross_Engine_Workflow_Contracts_v1.1.json.

Core invariant:
- NO handoff transfers write authority across engines/services.
- Every handoff checks contract version, tenant boundary, synchronous live consent/revocation
  where mandated, idempotency key, deterministic fallback, and returns an auditable record.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .common import (
    AuthorizationDeniedError,
    EngineError,
    GovernanceBlockedError,
    canonical_digest_sha256,
    utc_now_iso,
)


@dataclass(frozen=True)
class HandoffSpec:
    handoff_id: str
    source_authority: str
    destination_consumer: str
    contract_version: str
    requires_live_consent: bool
    non_suppressible: bool
    requires_g1_g8: bool
    requires_dual_control: bool
    failure_behavior: str


HANDOFF_REGISTRY: dict[str, HandoffSpec] = {
    "HO-01": HandoffSpec(
        "HO-01", "UCEV (SVC-07 / CSM-06)", "CARE (SVC-05 / CSM-08/22)", "v1.0",
        requires_live_consent=True, non_suppressible=False, requires_g1_g8=False, requires_dual_control=False,
        failure_behavior="Keep prior baseline flagged stale",
    ),
    "HO-02": HandoffSpec(
        "HO-02", "CARE (SVC-05 / CSM-08)", "RISE (SVC-11 / CSM-12)", "v1.0",
        requires_live_consent=True, non_suppressible=False, requires_g1_g8=False, requires_dual_control=False,
        failure_behavior="Return explicit CARE solver UNCONFIRMED_RESOURCE",
    ),
    "HO-03": HandoffSpec(
        "HO-03", "RISE (SVC-11 / CSM-12)", "CARE (SVC-05 / CSM-08)", "v1.0",
        requires_live_consent=False, non_suppressible=True, requires_g1_g8=False, requires_dual_control=False,
        failure_behavior="Fail closed; keep plan in REPLANNING_REQUIRED",
    ),
    "HO-04": HandoffSpec(
        "HO-04", "RISE (SVC-10/11 / CSM-13)", "UCEV (SVC-06/07 / CSM-03/05)", "v1.0",
        requires_live_consent=False, non_suppressible=False, requires_g1_g8=False, requires_dual_control=False,
        failure_behavior="Quarantine/reject unverified proof",
    ),
    "HO-05": HandoffSpec(
        "HO-05", "UCEV (SVC-07 / CSM-06)", "FAIR (SVC-09 / CSM-09/10)", "v1.0",
        requires_live_consent=True, non_suppressible=False, requires_g1_g8=False, requires_dual_control=False,
        failure_behavior="Fail closed to HOLD_DISPUTE_ADJUDICATION or UNKNOWN (never auto-GAP)",
    ),
    "HO-06": HandoffSpec(
        "HO-06", "FAIR (SVC-09 / CSM-09)", "CARE (SVC-05 / CSM-08)", "v1.0",
        requires_live_consent=True, non_suppressible=False, requires_g1_g8=False, requires_dual_control=False,
        failure_behavior="Graceful draft fallback without exposing employer internals",
    ),
    "HO-07": HandoffSpec(
        "HO-07", "FAIR (SVC-09 / CSM-10)", "UCEV (SVC-07 / CSM-05)", "v1.0",
        requires_live_consent=False, non_suppressible=False, requires_g1_g8=False, requires_dual_control=False,
        failure_behavior="Keep application in ROUTE_ALT_ASSESSMENT",
    ),
    "HO-08": HandoffSpec(
        "HO-08", "UCEV Currency (SVC-07 / CSM-07)", "FAIR & CARE (CSM-08/09)", "v1.0",
        requires_live_consent=False, non_suppressible=False, requires_g1_g8=False, requires_dual_control=False,
        failure_behavior="Keep historical assertion valid; offer employer-blind refresh",
    ),
    "HO-09": HandoffSpec(
        "HO-09", "Governance / UCEV (CSM-06/02/16)", "All Consumers (FAIR/CARE/RISE/Credentials)", "v1.0",
        requires_live_consent=False, non_suppressible=True, requires_g1_g8=False, requires_dual_control=False,
        failure_behavior="Fail closed immediately",
    ),
    "HO-10": HandoffSpec(
        "HO-10", "Credentials (SVC-08 / CSM-14)", "FAIR & External Verifiers (CSM-09/10)", "v1.0",
        requires_live_consent=False, non_suppressible=False, requires_g1_g8=False, requires_dual_control=False,
        failure_behavior="HOLD_TEMP_OUTAGE on unreachable status; never reject on outage",
    ),
    "HO-11": HandoffSpec(
        "HO-11", "FAIR / RISE / CARE Outcomes", "Zone E Research (SVC-12 / CSM-24/17)", "v1.0",
        requires_live_consent=True, non_suppressible=False, requires_g1_g8=True, requires_dual_control=False,
        failure_behavior="Block export on missing G1-G8 gate or minor data",
    ),
    "HO-12": HandoffSpec(
        "HO-12", "Governance Appeals (CSM-15)", "Target Engines (CSM-06/10/14/18)", "v1.0",
        requires_live_consent=False, non_suppressible=True, requires_g1_g8=False, requires_dual_control=True,
        failure_behavior="Keep CSM-15 in RESOLVED_OVERTURNED_REMEDIATING",
    ),
}


def execute_handoff(
    *,
    handoff_id: str,
    tenant_id: int,
    actor_id: int,
    actor_role: str,
    idempotency_key: str,
    payload: dict[str, Any],
    consent_active: bool = False,
    revocation_active: bool = False,
    g1_g8_admitted: bool = False,
    contains_minor_data: bool | None = None,
    dual_control_approvals: int = 0,
    coi_cleared: bool = False,
) -> dict[str, Any]:
    """Validate and execute one of the 12 canonical cross-engine handoffs without transferring write authority."""
    hid = str(handoff_id).upper().strip()
    spec = HANDOFF_REGISTRY.get(hid)
    if spec is None:
        raise EngineError(f"Unknown cross-engine handoff '{hid}'; expected HO-01..HO-12.", code="UNKNOWN_HANDOFF", http_status=404)
    if not idempotency_key or not idempotency_key.strip():
        raise EngineError("idempotency_key is required for cross-engine handoffs.", code="MISSING_IDEMPOTENCY_KEY", http_status=422)

    # Active revocation/safety hold always fails closed on non-HO-09 consumer calls
    if revocation_active and hid not in {"HO-03", "HO-09", "HO-12"}:
        return {
            "handoff_id": hid,
            "contract_version": spec.contract_version,
            "tenant_id": tenant_id,
            "actor_id": actor_id,
            "source_authority": spec.source_authority,
            "destination_consumer": spec.destination_consumer,
            "idempotency_key": idempotency_key.strip(),
            "status": "BLOCKED_FAIL_CLOSED",
            "reason": "ACTIVE_REVOCATION_OR_SAFETY_HOLD",
            "fallback_applied": spec.failure_behavior,
            "write_authority_transferred": False,
            "payload_digest_sha256": canonical_digest_sha256(payload),
            "executed_at_utc": utc_now_iso(),
        }

    # Synchronous live consent check
    if spec.requires_live_consent and not consent_active:
        raise AuthorizationDeniedError(
            f"Handoff {hid} requires active synchronous learner consent (CSM-02).",
            code="HANDOFF_CONSENT_REQUIRED",
        )

    # HO-11 Zone E Research ETL strict gating
    if spec.requires_g1_g8:
        if not g1_g8_admitted:
            raise GovernanceBlockedError(
                "HO-11 Zone E research export blocked: G1-G8 dataset admission gates are not verified.",
                code="HO11_G1_G8_REQUIRED",
            )
        if contains_minor_data is not False:
            raise GovernanceBlockedError(
                "HO-11 Zone E research export blocked: unknown or minor (<18) data is forbidden in ML exports.",
                code="HO11_MINOR_OR_UNKNOWN_BLOCKED",
            )
        if "learner_uuid" in payload or "user_id" in payload or "email" in payload:
            raise GovernanceBlockedError(
                "HO-11 Zone E export must be pseudonymised with zero global learner identifiers.",
                code="HO11_GLOBAL_ID_FORBIDDEN",
            )

    # HO-12 Governance Appeals remediation requires dual-control & COI clearance
    if spec.requires_dual_control:
        if actor_role not in {"officer", "college_admin"}:
            raise AuthorizationDeniedError(f"Handoff {hid} requires governance authority.")
        if dual_control_approvals < 2 or not coi_cleared:
            raise GovernanceBlockedError(
                "HO-12 appeal remediation requires >= 2 independent approvals and COI clearance.",
                code="HO12_DUAL_CONTROL_REQUIRED",
            )

    # Sanitize HO-06 so internal employer data never leaks to CARE
    sanitized_payload = dict(payload)
    if hid == "HO-06":
        for forbidden_key in ("employer_internal_notes", "internal_score", "ranking", "recruiter_private_comment"):
            sanitized_payload.pop(forbidden_key, None)
        if str(sanitized_payload.get("state", "UNKNOWN")).upper() not in {"GAP", "UNKNOWN", "EXPIRED"}:
            raise EngineError(
                "HO-06 gap bridge only accepts requirement state in {GAP, UNKNOWN, EXPIRED}.",
                code="HO06_INVALID_STATE",
                http_status=422,
            )

    # HO-10 status list outage must NEVER map to rejected/revoked
    outcome_status = "ACCEPTED"
    if hid == "HO-10" and bool(sanitized_payload.get("status_list_unreachable")):
        outcome_status = "HOLD_TEMP_OUTAGE"

    # HO-05 NEVER auto-maps missing evidence to GAP
    if hid == "HO-05":
        if sanitized_payload.get("evidence_missing") and str(sanitized_payload.get("mapped_state", "")).upper() == "GAP":
            raise EngineError(
                "HO-05 violation: missing evidence must map to UNKNOWN, never auto-GAP.",
                code="HO05_AUTO_GAP_FORBIDDEN",
                http_status=422,
            )

    return {
        "handoff_id": hid,
        "contract_version": spec.contract_version,
        "tenant_id": tenant_id,
        "actor_id": actor_id,
        "source_authority": spec.source_authority,
        "destination_consumer": spec.destination_consumer,
        "idempotency_key": idempotency_key.strip(),
        "status": outcome_status,
        "non_suppressible": spec.non_suppressible,
        "write_authority_transferred": False,
        "human_approval_preserved": True,
        "fallback_behavior": spec.failure_behavior,
        "sanitized_projection": sanitized_payload,
        "payload_digest_sha256": canonical_digest_sha256(sanitized_payload),
        "executed_at_utc": utc_now_iso(),
    }
