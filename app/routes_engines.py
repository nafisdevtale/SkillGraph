"""FastAPI router for SkillGraph's four mathematical engines (UCEV, CARE, FAIR, RISE) & handoffs HO-01..HO-12."""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Literal

from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from .engines import (
    ENGINE_VERSIONS,
    GOVERNANCE_LOCKS,
    SPEC_CONFLICTS_AND_GAPS,
    EngineError,
    canonical_digest_sha256,
    care,
    fair,
    integration,
    rise,
    ucev,
)
from .store import as_dict, connection, is_postgres, log_event, log_security_failure, utc_now


def _err_to_http(exc: EngineError) -> HTTPException:
    return HTTPException(
        status_code=exc.http_status,
        detail={"code": exc.code, "message": str(exc), "details": exc.details},
    )


def _loads(raw: Any, fallback: Any) -> Any:
    if isinstance(raw, (dict, list)):
        return raw
    if not raw:
        return fallback
    try:
        return json.loads(raw)
    except (ValueError, TypeError):
        return fallback


def _is_unique_error(exc: Exception) -> bool:
    name = exc.__class__.__name__
    msg = str(exc).lower()
    return isinstance(exc, sqlite3.IntegrityError) or name == "UniqueViolation" or "unique" in msg


def _is_pg_retryable_lock_error(exc: Exception) -> bool:
    name = exc.__class__.__name__
    sqlstate = getattr(exc, "sqlstate", None)
    return name in {"LockNotAvailable", "DeadlockDetected", "SerializationFailure"} or sqlstate in {
        "55P03",
        "40P01",
        "40001",
    }


def _is_lock_contention(exc: Exception) -> bool:
    if isinstance(exc, sqlite3.OperationalError):
        msg = str(exc).lower()
        return "locked" in msg or "busy" in msg
    return _is_pg_retryable_lock_error(exc)


def _pos_int(val: Any) -> int | None:
    """Accept exact positive Python int only (rejects bool, float, str)."""
    if type(val) is int and val >= 1:
        return val
    return None


def _to_bool(val: Any) -> bool:
    if isinstance(val, bool):
        return val
    if type(val) is int:
        return val != 0
    return bool(val)


# --- Request models ---
class UcevNodeIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    node_key: str = Field(min_length=1, max_length=128)
    node_type: str
    record_kind: Literal["HISTORICAL_CONTRIBUTION", "CURRENT_PROFICIENCY", "GENERAL"] = "GENERAL"
    status: str = "SUBMITTED"
    role_label: str = Field(default="EVIDENCE", max_length=64)
    property_name: str = Field(default="competency", max_length=64)
    proficiency_level: Literal["L1", "L2", "L3", "L4", "L5"] | None = None
    currency_state: str = "CURRENCY_UNKNOWN"
    target_user_id: int | None = None
    evidence_id: int | None = None
    trust: dict[str, float] = Field(default_factory=lambda: {"integrity": 1.0, "authenticity": 1.0, "reliability": 1.0, "attribution": 1.0})
    uncertainty_6d: dict[str, float] = Field(
        default_factory=lambda: {
            "identity": 0.1, "attribution": 0.1, "coverage": 0.2,
            "conflict": 0.0, "competency": 0.2, "model": 0.1,
        }
    )
    metadata: dict[str, Any] = Field(default_factory=dict)


class UcevEdgeIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    target_node_key: str = Field(min_length=1, max_length=128)
    dnf_clauses: list[list[str]] = Field(default_factory=list)
    role_label: str = Field(default="SUPPORTS", max_length=64)
    property_name: str = Field(default="competency", max_length=64)


class UcevBeliefIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    prior: dict[str, float]
    transition_matrix: dict[str, dict[str, float]]
    observation_likelihood: dict[str, float]
    candidate_actions: list[dict[str, Any]] = Field(default_factory=list)
    loss_matrix: dict[str, dict[str, float]] = Field(default_factory=dict)
    practical_predicates_satisfied: bool = True
    uncertainty_6d: dict[str, float] = Field(
        default_factory=lambda: {
            "identity": 0.1, "attribution": 0.1, "coverage": 0.1,
            "conflict": 0.0, "competency": 0.1, "model": 0.1,
        }
    )
    max_allowed_risk: float = Field(default=0.25, ge=0.0, le=1.0)


class UcevRecomputeIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    method: Literal["M1", "M2", "M3", "M4", "M5"] = "M1"
    changed_node_keys: list[str] = Field(default_factory=list)
    verify_with_oracle: bool = True


class UcevContradictionIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    user_id: int | None = None
    competency_id: str = Field(min_length=1, max_length=128)
    assertion_ids: list[str] = Field(default_factory=list)
    summary: str = Field(min_length=3, max_length=1000)


class UcevResolveIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    expected_version: int = Field(ge=1)
    status: Literal["RESOLVED", "DISMISSED"]
    resolution_note: str = Field(min_length=3, max_length=1000)
    is_reinstatement: bool = False


class CarePlanIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    learner_ref: str = Field(default="self", max_length=128)
    candidate_plans: list[dict[str, Any]]
    learner_constraints: dict[str, Any]
    timed_out: bool = False


class CareDecisionIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision: Literal["ACCEPT", "REJECT", "DISMISS"]


class CareMasteryStepIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    K: float = Field(ge=0.0, le=1.0)
    P: float = Field(ge=0.0, le=1.0)
    R: float = Field(ge=0.0, le=1.0)
    T: float = Field(ge=0.0, le=1.0)
    I: float = Field(ge=0.0, le=1.0)
    action: Literal["PRACTICE", "REMEDIATE", "ASSESS_TRANSFER", "BYPASS_CHECK", "REST"] = "PRACTICE"
    assistance_level: Literal["L5", "L4", "L3", "L2", "L1", "L0"] = "L3"
    observed_score: float = Field(ge=0.0, le=1.0)
    context: str = Field(default="standard", max_length=64)
    prior_verified_mastery: bool = False


class FairEvaluateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    user_id: int | None = None
    opportunity_id: str = Field(min_length=1, max_length=128)
    requirements: list[dict[str, Any]]
    evidence_by_requirement: dict[str, dict[str, Any]] = Field(default_factory=dict)
    consented_requirement_ids: list[str] | None = None
    learner_attributes: dict[str, Any] = Field(default_factory=dict)
    blind_mode: bool = True
    pay_to_rank_requested: bool = False


class FairDisparityIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    group_counts: dict[str, dict[str, int]]
    min_group_size: int = Field(default=3, ge=3)


class FairOpportunityOwnerIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    recruiter_id: int = Field(ge=1)
    is_active: bool = True


class RiseFacilityIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    facility_code: str = Field(min_length=2, max_length=64)
    name: str = Field(min_length=2, max_length=160)
    cluster_region: str = Field(default="IN-DEFAULT", max_length=64)
    partner_name: str = Field(default="Institutional Partner", max_length=160)
    partner_vetting_status: str = "ACTIVE_VETTED"
    capacity: int = Field(ge=0)


class RiseAvailabilityIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    expected_version: int = Field(ge=1)
    availability_state: Literal["AVAILABLE", "UNAVAILABLE"]
    reason_code: str | None = None


class RiseCapacityIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    expected_version: int = Field(ge=1)
    new_capacity: int = Field(ge=0)


class RiseReservationIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    facility_id: int = Field(ge=1)
    start_utc: str
    end_utc: str
    seats: int = Field(default=1, ge=1)
    ttl_seconds: int = Field(default=900, ge=60, le=86400)
    idempotency_key: str = Field(min_length=1, max_length=128)
    paid_priority_requested: bool = False


class RiseTransitionIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    expected_version: int = Field(ge=1)
    target_status: Literal["CONFIRMED_RESERVED", "EXPIRED", "CANCELLED"]
    reason_code: str | None = None


class RiseExecutionProofIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token_digest_sha256: str = Field(pattern=r"^[0-9a-fA-F]{64}$")
    actual_start_utc: str
    actual_end_utc: str
    nda_safe_feedback: str = Field(default="", max_length=2000)


class HandoffIn(BaseModel):
    """Closed handoff request schema — client cannot assert consent, revocation, G1-G8, COI, or dual-control."""
    model_config = ConfigDict(extra="forbid")
    idempotency_key: str = Field(min_length=1, max_length=128)
    target_user_id: int | None = None
    payload: dict[str, Any] = Field(default_factory=dict)


def _derive_server_handoff_facts(c: Any, *, tenant_id: int, actor_id: int, subject_uid: int, handoff_id: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Derive consent, revocation, COI, dual-control, and Zone E G1-G8 facts solely from DB tables."""
    urow = c.execute(
        "SELECT is_active, erased_at, share_with_recruiters, github_consent FROM users WHERE id=? AND tenant_id=?",
        (subject_uid, tenant_id),
    ).fetchone()
    if not urow:
        return {
            "consent_active": False,
            "revocation_active": True,
            "g1_g8_admitted": False,
            "contains_minor_data": None,
            "dual_control_approvals": 0,
            "coi_cleared": False,
        }
    is_active = bool(urow["is_active"])
    erased = urow["erased_at"] is not None
    share_rec = bool(urow["share_with_recruiters"])
    gh_consent = bool(urow["github_consent"])

    # Latest explicit consent state in consent_history ordered by timestamp then id DESC (NEW-02)
    consent_rows = c.execute(
        "SELECT id, consent_type, granted, recorded_at FROM consent_history "
        "WHERE tenant_id=? AND user_id=? ORDER BY recorded_at DESC, id DESC",
        (tenant_id, subject_uid),
    ).fetchall()
    latest_by_type: dict[str, bool] = {}
    for rr in consent_rows:
        ctype = str(rr["consent_type"])
        if ctype not in latest_by_type:
            latest_by_type[ctype] = _to_bool(rr["granted"])

    # Fail closed: require BOTH users table flag AND latest persisted consent_history grant
    recruiter_share_granted = share_rec and (latest_by_type.get("recruiter_share") is True)
    github_import_granted = gh_consent and (latest_by_type.get("github_import") is True)
    recruiter_revoked = latest_by_type.get("recruiter_share") is False
    github_revoked = latest_by_type.get("github_import") is False

    revocation_active = (not is_active) or erased
    if handoff_id in {"HO-05", "HO-06"}:
        consent_active = (not revocation_active) and recruiter_share_granted
    elif handoff_id == "HO-01":
        consent_active = (not revocation_active) and github_import_granted
    elif handoff_id == "HO-02":
        consent_active = (not revocation_active) and (
            recruiter_share_granted or github_import_granted
        ) and not (github_revoked and not recruiter_share_granted) and not (recruiter_revoked and not github_import_granted)
    else:
        consent_active = (not revocation_active)

    # Check active reviewer/officer COI declaration against subject
    coi_row = c.execute(
        "SELECT 1 FROM reviewer_coi_declarations "
        "WHERE tenant_id=? AND reviewer_id=? AND student_id=? "
        "AND declaration_status IN ('conflict_declared','review_declined') LIMIT 1",
        (tenant_id, actor_id, subject_uid),
    ).fetchone()
    coi_cleared = (coi_row is None) and (actor_id != subject_uid or handoff_id in {"HO-01", "HO-02", "HO-06", "HO-07"})

    # Dual-control count for HO-12 derived strictly from persisted audit_events.payload & resolved records (NEW-01)
    dual_control_approvals = 0
    if handoff_id == "HO-12":
        case_id = _pos_int(payload.get("case_id"))
        appeal_id = _pos_int(payload.get("appeal_id"))
        escalation_id = _pos_int(payload.get("escalation_id"))

        valid_appeal_ids: set[int] = set()
        valid_escalation_ids: set[int] = set()

        for cand_aid in (x for x in (appeal_id, case_id) if x is not None):
            arow = c.execute(
                "SELECT id, user_id, state FROM appeals WHERE id=? AND tenant_id=? AND state='resolved'",
                (cand_aid, tenant_id),
            ).fetchone()
            if arow and (subject_uid == actor_id or int(arow["user_id"]) == int(subject_uid)):
                valid_appeal_ids.add(int(arow["id"]))

        for cand_eid in (x for x in (escalation_id, case_id) if x is not None):
            erow = c.execute(
                "SELECT id, status FROM workflow_escalations WHERE id=? AND tenant_id=? AND status='resolved'",
                (cand_eid, tenant_id),
            ).fetchone()
            if erow:
                valid_escalation_ids.add(int(erow["id"]))

        if valid_appeal_ids or valid_escalation_ids:
            ev_rows = c.execute(
                "SELECT actor_id, action, payload FROM audit_events "
                "WHERE tenant_id=? AND action IN ('appeal.review', 'workflow.escalation_updated') "
                "ORDER BY id ASC",
                (tenant_id,),
            ).fetchall()
            qualified_approvers: set[int] = set()
            for evr in ev_rows:
                ev_payload = _loads(evr["payload"], {})
                if not isinstance(ev_payload, dict):
                    continue
                act = str(evr["action"])
                matched = False
                if act == "appeal.review":
                    ev_aid = _pos_int(ev_payload.get("appeal_id"))
                    if ev_aid is not None and ev_aid in valid_appeal_ids and ev_payload.get("decision") == "resolved":
                        matched = True
                elif act == "workflow.escalation_updated":
                    ev_eid = _pos_int(ev_payload.get("escalation_id"))
                    if ev_eid is not None and ev_eid in valid_escalation_ids and ev_payload.get("status") == "resolved":
                        matched = True
                if not matched:
                    continue
                approver_id = int(evr["actor_id"])
                if approver_id == int(subject_uid):
                    continue
                approver_user = c.execute(
                    "SELECT id FROM users WHERE id=? AND tenant_id=? AND is_active=? "
                    "AND erased_at IS NULL AND role IN ('officer','college_admin')",
                    (approver_id, tenant_id, True),
                ).fetchone()
                if not approver_user:
                    continue
                approver_coi = c.execute(
                    "SELECT 1 FROM reviewer_coi_declarations "
                    "WHERE tenant_id=? AND reviewer_id=? AND student_id=? "
                    "AND declaration_status IN ('conflict_declared','review_declined') LIMIT 1",
                    (tenant_id, approver_id, subject_uid),
                ).fetchone()
                if approver_coi is None:
                    qualified_approvers.add(approver_id)
            dual_control_approvals = len(qualified_approvers)

    # Zone E G1-G8 admission & adult-age verification remain fail-closed until DS-01..27 / DPDP registries exist
    return {
        "consent_active": consent_active,
        "revocation_active": revocation_active,
        "g1_g8_admitted": False,
        "contains_minor_data": None,
        "dual_control_approvals": dual_control_approvals,
        "coi_cleared": coi_cleared,
    }


def register_engines_routes(app: FastAPI, principal_dep: Callable[..., Any], role_check_fn: Callable[..., Any]) -> None:
    @app.get("/api/engines/status", tags=["engines"])
    def engines_status(u=Depends(principal_dep)):
        role_check_fn(u, "student", "reviewer", "officer", "college_admin")
        with connection() as c:
            tid = u["tenant_id"]
            if u["role"] == "student":
                uid = u["id"]
                counts = {
                    "ucev_nodes": c.execute("SELECT COUNT(*) FROM ucev_cacg_nodes WHERE tenant_id=? AND user_id=?", (tid, uid)).fetchone()[0],
                    "ucev_open_contradictions": c.execute(
                        "SELECT COUNT(*) FROM ucev_contradictions WHERE tenant_id=? AND user_id=? AND status='OPEN'", (tid, uid)
                    ).fetchone()[0],
                    "care_plans": c.execute("SELECT COUNT(*) FROM care_plans WHERE tenant_id=? AND user_id=?", (tid, uid)).fetchone()[0],
                    "fair_evaluations": c.execute("SELECT COUNT(*) FROM fair_evaluations WHERE tenant_id=? AND user_id=?", (tid, uid)).fetchone()[0],
                    "rise_facilities": c.execute("SELECT COUNT(*) FROM rise_facilities WHERE tenant_id=?", (tid,)).fetchone()[0],
                    "rise_reservations": c.execute("SELECT COUNT(*) FROM rise_reservations WHERE tenant_id=? AND learner_id=?", (tid, uid)).fetchone()[0],
                    "handoff_events": 0,
                }
            else:
                counts = {
                    "ucev_nodes": c.execute("SELECT COUNT(*) FROM ucev_cacg_nodes WHERE tenant_id=?", (tid,)).fetchone()[0],
                    "ucev_open_contradictions": c.execute(
                        "SELECT COUNT(*) FROM ucev_contradictions WHERE tenant_id=? AND status='OPEN'", (tid,)
                    ).fetchone()[0],
                    "care_plans": c.execute("SELECT COUNT(*) FROM care_plans WHERE tenant_id=?", (tid,)).fetchone()[0],
                    "fair_evaluations": c.execute("SELECT COUNT(*) FROM fair_evaluations WHERE tenant_id=?", (tid,)).fetchone()[0],
                    "rise_facilities": c.execute("SELECT COUNT(*) FROM rise_facilities WHERE tenant_id=?", (tid,)).fetchone()[0],
                    "rise_reservations": c.execute("SELECT COUNT(*) FROM rise_reservations WHERE tenant_id=?", (tid,)).fetchone()[0],
                    "handoff_events": c.execute("SELECT COUNT(*) FROM engine_handoff_events WHERE tenant_id=?", (tid,)).fetchone()[0] if u["role"] in {"officer", "college_admin"} else 0,
                }
        return {
            "engine_versions": ENGINE_VERSIONS,
            "governance_locks": GOVERNANCE_LOCKS,
            "spec_conflicts_and_gaps": SPEC_CONFLICTS_AND_GAPS,
            "counts": counts,
        }

    # ==================== UCEV ====================
    @app.post("/api/engines/ucev/nodes", tags=["engines"])
    def ucev_create_node(body: UcevNodeIn, u=Depends(principal_dep)):
        role_check_fn(u, "student", "reviewer", "officer", "college_admin")
        ntype = body.node_type.upper()
        nstatus = body.status.upper()

        # AUD17-01: Students may ONLY submit non-verified evidence/activity records — never VERIFIED/ASSERTION/CURRENT_PROFICIENCY
        if u["role"] == "student":
            if (
                ntype in {"ASSERTION", "ASSESSMENT", "COMPETENCY"}
                or body.record_kind == "CURRENT_PROFICIENCY"
                or body.proficiency_level is not None
                or nstatus not in {"SUBMITTED", "OBSERVED"}
            ):
                log_security_failure(
                    tenant_id=u["tenant_id"],
                    actor_id=u["id"],
                    operation="ucev.node.self_verify",
                    failure_code="UCEV_STUDENT_SELF_VERIFICATION_FORBIDDEN",
                    http_status=403,
                    detail=f"type={ntype} kind={body.record_kind} status={nstatus} level={body.proficiency_level}",
                )
                raise HTTPException(
                    403,
                    detail={
                        "code": "UCEV_STUDENT_SELF_VERIFICATION_FORBIDDEN",
                        "message": "Students cannot self-verify competencies or create ASSERTION/CURRENT_PROFICIENCY/VERIFIED nodes.",
                    },
                )
            nstatus = "SUBMITTED"
            owner_uid = u["id"]
        else:
            owner_uid = body.target_user_id if body.target_user_id is not None else u["id"]

        try:
            trust = ucev.TrustVector(**body.trust)
            u6 = ucev.UncertaintyVector6D(**body.uncertainty_6d)
            node = ucev.CACGNode(
                node_id=body.node_key,
                node_type=ntype,
                status=nstatus,
                role=body.role_label,
                property_name=body.property_name,
            )
            if body.currency_state.upper() not in ucev.CURRENCY_STATES:
                raise EngineError(f"Invalid currency_state {body.currency_state!r}")
            if body.record_kind == "CURRENT_PROFICIENCY" and body.proficiency_level is None:
                raise EngineError("proficiency_level (L1..L5) required for CURRENT_PROFICIENCY nodes.")
        except (TypeError, EngineError) as exc:
            raise _err_to_http(exc if isinstance(exc, EngineError) else EngineError(str(exc)))

        now = utc_now()
        try:
            with connection() as c:
                # Verify target user exists in tenant
                if owner_uid != u["id"]:
                    tgt = c.execute("SELECT id FROM users WHERE id=? AND tenant_id=?", (owner_uid, u["tenant_id"])).fetchone()
                    if not tgt:
                        raise HTTPException(404, "Target learner not found in tenant.")
                # Authorized reviewer creating VERIFIED / CURRENT_PROFICIENCY / ASSERTION requires independent evidence & COI check
                if u["role"] != "student" and (
                    nstatus == "VERIFIED" or body.record_kind == "CURRENT_PROFICIENCY" or ntype == "ASSERTION"
                ):
                    if int(owner_uid) == int(u["id"]):
                        raise HTTPException(403, "Reviewers cannot verify their own competency assertions.")
                    coi_hit = c.execute(
                        "SELECT 1 FROM reviewer_coi_declarations "
                        "WHERE tenant_id=? AND reviewer_id=? AND student_id=? "
                        "AND declaration_status IN ('conflict_declared','review_declined') LIMIT 1",
                        (u["tenant_id"], u["id"], owner_uid),
                    ).fetchone()
                    if coi_hit:
                        raise HTTPException(403, "Active COI declaration blocks verifying assertions for this learner.")
                    if body.evidence_id is None:
                        raise HTTPException(
                            422,
                            detail={
                                "code": "UCEV_EVIDENCE_ID_REQUIRED",
                                "message": "Creating a VERIFIED/ASSERTION/CURRENT_PROFICIENCY node requires an explicit evidence_id.",
                            },
                        )
                    ev_ok = c.execute(
                        "SELECT id, skill, verified_by, assigned_reviewer_id, status, expires_at FROM evidence "
                        "WHERE id=? AND tenant_id=? AND user_id=? AND status='verified' "
                        "AND (expires_at IS NULL OR expires_at > ?)",
                        (body.evidence_id, u["tenant_id"], owner_uid, now),
                    ).fetchone()
                    if not ev_ok:
                        raise HTTPException(
                            422,
                            detail={
                                "code": "UCEV_VERIFIED_EVIDENCE_REQUIRED",
                                "message": "Creating a VERIFIED/ASSERTION/CURRENT_PROFICIENCY node requires unexpired verified backing evidence for this learner in this tenant.",
                            },
                        )
                    ev_skill = str(ev_ok["skill"] or "").strip().casefold()
                    prop_norm = str(body.property_name or "").strip().casefold()
                    if not ev_skill or prop_norm in {"", "competency"} or ev_skill != prop_norm:
                        raise HTTPException(
                            422,
                            detail={
                                "code": "UCEV_EVIDENCE_COMPETENCY_MISMATCH",
                                "message": "Evidence skill must explicitly match the node property_name (competency) being verified.",
                            },
                        )
                    if u["role"] == "reviewer":
                        mentor_ok = c.execute(
                            "SELECT 1 FROM mentor_assignments "
                            "WHERE tenant_id=? AND mentor_id=? AND student_id=? AND status='active' LIMIT 1",
                            (u["tenant_id"], u["id"], owner_uid),
                        ).fetchone()
                        is_ev_reviewer = (
                            (ev_ok["verified_by"] is not None and int(ev_ok["verified_by"]) == int(u["id"]))
                            or (ev_ok["assigned_reviewer_id"] is not None and int(ev_ok["assigned_reviewer_id"]) == int(u["id"]))
                        )
                        reassigned_ok = c.execute(
                            "SELECT 1 FROM reviewer_coi_declarations "
                            "WHERE tenant_id=? AND target_type='evidence' AND target_id=? "
                            "AND reassigned_to_reviewer_id=? AND declaration_status='reassigned' LIMIT 1",
                            (u["tenant_id"], body.evidence_id, u["id"]),
                        ).fetchone()
                        if not (mentor_ok or is_ev_reviewer or reassigned_ok):
                            raise HTTPException(
                                403,
                                detail={
                                    "code": "UCEV_REVIEWER_NOT_ASSIGNED",
                                    "message": "Reviewer is not assigned to this learner or evidence record.",
                                },
                            )

                cur = c.execute(
                    "INSERT INTO ucev_cacg_nodes "
                    "(tenant_id, user_id, node_key, node_type, record_kind, status, role_label, property_name, "
                    "proficiency_level, currency_state, trust_json, uncertainty_6d_json, metadata_json, created_by, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        u["tenant_id"], owner_uid, node.node_id, node.node_type, body.record_kind, node.status,
                        node.role, node.property_name, body.proficiency_level, body.currency_state.upper(),
                        json.dumps(trust.to_dict()), json.dumps(u6.to_dict()), json.dumps(body.metadata),
                        u["id"], now,
                    ),
                )
                nid = cur.lastrowid
                log_event(c, u["tenant_id"], u["id"], "ucev.node_created", {"node_id": nid, "node_key": node.node_id, "status": node.status})
        except Exception as exc:
            if _is_unique_error(exc):
                raise HTTPException(409, f"UCEV node_key '{body.node_key}' already exists in tenant.")
            raise
        return {
            "id": nid,
            "node_key": node.node_id,
            "record_kind": body.record_kind,
            "status": node.status,
            "user_id": owner_uid,
            "trust": trust.to_dict(),
            "uncertainty_6d": u6.to_dict(),
        }

    @app.get("/api/engines/ucev/nodes", tags=["engines"])
    def ucev_list_nodes(u=Depends(principal_dep)):
        role_check_fn(u, "student", "reviewer", "officer", "college_admin")
        with connection() as c:
            if u["role"] == "student":
                rows = c.execute(
                    "SELECT * FROM ucev_cacg_nodes WHERE tenant_id=? AND user_id=? ORDER BY id DESC LIMIT 200",
                    (u["tenant_id"], u["id"]),
                ).fetchall()
            else:
                rows = c.execute(
                    "SELECT * FROM ucev_cacg_nodes WHERE tenant_id=? ORDER BY id DESC LIMIT 200",
                    (u["tenant_id"],),
                ).fetchall()
        out = []
        for r in rows:
            d = as_dict(r)
            d["trust"] = _loads(d.pop("trust_json", "{}"), {})
            d["uncertainty_6d"] = _loads(d.pop("uncertainty_6d_json", "{}"), {})
            d["metadata"] = _loads(d.pop("metadata_json", "{}"), {})
            out.append(d)
        return {"nodes": out}

    @app.post("/api/engines/ucev/edges", tags=["engines"])
    def ucev_create_edge(body: UcevEdgeIn, u=Depends(principal_dep)):
        role_check_fn(u, "student", "reviewer", "officer", "college_admin")
        with connection() as c:
            if u["role"] == "student":
                trow = c.execute(
                    "SELECT user_id FROM ucev_cacg_nodes WHERE tenant_id=? AND node_key=? AND user_id=?",
                    (u["tenant_id"], body.target_node_key, u["id"]),
                ).fetchone()
                if not trow:
                    raise HTTPException(404, "Referenced node_key not found in your workspace.")
                dep_keys = {str(dep) for cl in body.dnf_clauses for dep in cl}
                for dk in dep_keys:
                    drow = c.execute(
                        "SELECT id FROM ucev_cacg_nodes WHERE tenant_id=? AND node_key=? AND user_id=?",
                        (u["tenant_id"], dk, u["id"]),
                    ).fetchone()
                    if not drow:
                        raise HTTPException(404, "Referenced node_key not found in your workspace.")
            else:
                trow = c.execute(
                    "SELECT user_id FROM ucev_cacg_nodes WHERE tenant_id=? AND node_key=?",
                    (u["tenant_id"], body.target_node_key),
                ).fetchone()
                if not trow:
                    raise HTTPException(404, f"Target node_key '{body.target_node_key}' not found in tenant.")
            cur = c.execute(
                "INSERT INTO ucev_cacg_edges "
                "(tenant_id, target_node_key, dnf_clauses_json, role_label, property_name, created_by, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    u["tenant_id"], body.target_node_key, json.dumps(body.dnf_clauses),
                    body.role_label, body.property_name, u["id"], utc_now(),
                ),
            )
            eid = cur.lastrowid
            log_event(c, u["tenant_id"], u["id"], "ucev.edge_created", {"edge_id": eid, "target": body.target_node_key})
        return {"id": eid, "target_node_key": body.target_node_key, "dnf_clauses": body.dnf_clauses}

    @app.post("/api/engines/ucev/belief-update", tags=["engines"])
    def ucev_belief_update(body: UcevBeliefIn, u=Depends(principal_dep)):
        role_check_fn(u, "student", "reviewer", "officer", "college_admin")
        try:
            post = ucev.bayes_belief_update(
                prior=body.prior,
                transition_matrix=body.transition_matrix,
                observation_likelihood=body.observation_likelihood,
            )
            decision = None
            if not post["abstained"] and body.candidate_actions:
                u6 = ucev.UncertaintyVector6D(**body.uncertainty_6d)
                decision = ucev.select_verification_action(
                    belief=post["posterior"],
                    candidate_actions=body.candidate_actions,
                    loss_matrix=body.loss_matrix,
                    practical_predicates_satisfied=body.practical_predicates_satisfied,
                    uncertainty=u6,
                    max_allowed_risk=body.max_allowed_risk,
                    tenant_id=u["tenant_id"],
                )
        except (TypeError, EngineError) as exc:
            raise _err_to_http(exc if isinstance(exc, EngineError) else EngineError(str(exc)))
        return {"belief_update": post, "action_selection": decision}

    @app.post("/api/engines/ucev/recompute", tags=["engines"])
    def ucev_recompute(body: UcevRecomputeIn, u=Depends(principal_dep)):
        # AUD17-05: Strict role check + student-owned subgraph isolation
        role_check_fn(u, "student", "reviewer", "officer", "college_admin")
        with connection() as c:
            if u["role"] == "student":
                nodes_rows = c.execute(
                    "SELECT node_key, node_type, status, role_label, property_name, version "
                    "FROM ucev_cacg_nodes WHERE tenant_id=? AND user_id=?",
                    (u["tenant_id"], u["id"]),
                ).fetchall()
                owned_keys = {nr["node_key"] for nr in nodes_rows}
                edges_rows = [
                    er
                    for er in c.execute(
                        "SELECT target_node_key, dnf_clauses_json FROM ucev_cacg_edges WHERE tenant_id=? ORDER BY id ASC",
                        (u["tenant_id"],),
                    ).fetchall()
                    if er["target_node_key"] in owned_keys
                ]
            else:
                nodes_rows = c.execute(
                    "SELECT node_key, node_type, status, role_label, property_name, version FROM ucev_cacg_nodes WHERE tenant_id=?",
                    (u["tenant_id"],),
                ).fetchall()
                edges_rows = c.execute(
                    "SELECT target_node_key, dnf_clauses_json FROM ucev_cacg_edges WHERE tenant_id=? ORDER BY id ASC",
                    (u["tenant_id"],),
                ).fetchall()
        clauses_map: dict[str, list[tuple[str, ...]]] = {}
        for er in edges_rows:
            for cl in _loads(er["dnf_clauses_json"], []):
                clauses_map.setdefault(er["target_node_key"], []).append(tuple(str(x) for x in cl))
        nodes = [
            ucev.CACGNode(
                node_id=nr["node_key"],
                node_type=nr["node_type"],
                status=nr["status"],
                role=nr["role_label"],
                property_name=nr["property_name"],
                version=nr["version"],
                dnf_clauses=tuple(clauses_map.get(nr["node_key"], [])),
            )
            for nr in nodes_rows
        ]
        try:
            res = ucev.recompute_cacg(
                nodes,
                method=body.method,
                changed_node_ids=set(body.changed_node_keys) if body.changed_node_keys else None,
            )
        except EngineError as exc:
            raise _err_to_http(exc)

        oracle_match: bool | None = None
        if body.verify_with_oracle:
            raw_for_oracle = [
                {"node_id": n.node_id, "status": n.status, "dnf_clauses": [list(c) for c in n.dnf_clauses]}
                for n in nodes
            ]
            oracle_states = ucev.independent_dnf_oracle(raw_for_oracle)
            oracle_match = oracle_states == res["states"]
        return {**res, "oracle_verified": body.verify_with_oracle, "oracle_match": oracle_match}

    @app.post("/api/engines/ucev/contradictions", tags=["engines"])
    def ucev_create_contradiction(body: UcevContradictionIn, u=Depends(principal_dep)):
        role_check_fn(u, "student", "reviewer", "officer", "college_admin")
        target_uid = body.user_id if (body.user_id is not None and u["role"] != "student") else u["id"]
        with connection() as c:
            cur = c.execute(
                "INSERT INTO ucev_contradictions "
                "(tenant_id, user_id, competency_id, assertion_ids_json, summary, created_by, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    u["tenant_id"], target_uid, body.competency_id,
                    json.dumps(body.assertion_ids), body.summary, u["id"], utc_now(),
                ),
            )
            cid = cur.lastrowid
            log_event(c, u["tenant_id"], u["id"], "ucev.contradiction_opened", {"contradiction_id": cid})
        return {"id": cid, "status": "OPEN", "competency_id": body.competency_id, "version": 1}

    @app.get("/api/engines/ucev/contradictions", tags=["engines"])
    def ucev_list_contradictions(u=Depends(principal_dep)):
        role_check_fn(u, "student", "reviewer", "officer", "college_admin")
        with connection() as c:
            if u["role"] == "student":
                rows = c.execute(
                    "SELECT * FROM ucev_contradictions WHERE tenant_id=? AND user_id=? ORDER BY id DESC LIMIT 100",
                    (u["tenant_id"], u["id"]),
                ).fetchall()
            else:
                rows = c.execute(
                    "SELECT * FROM ucev_contradictions WHERE tenant_id=? ORDER BY id DESC LIMIT 100",
                    (u["tenant_id"],),
                ).fetchall()
        out = []
        for r in rows:
            d = as_dict(r)
            d["assertion_ids"] = _loads(d.pop("assertion_ids_json", "[]"), [])
            out.append(d)
        return {"contradictions": out}

    @app.post("/api/engines/ucev/contradictions/{contradiction_id}/resolve", tags=["engines"])
    def ucev_resolve_contradiction(contradiction_id: int, body: UcevResolveIn, u=Depends(principal_dep)):
        # AUD17-08: Server-derived COI & verified evidence checks — zero client trust booleans
        role_check_fn(u, "reviewer", "officer", "college_admin")
        now = utc_now()
        with connection() as c:
            row = c.execute(
                "SELECT id, user_id, status, version FROM ucev_contradictions WHERE id=? AND tenant_id=?",
                (contradiction_id, u["tenant_id"]),
            ).fetchone()
            if not row:
                raise HTTPException(404, "Contradiction not found.")
            student_id = int(row["user_id"])
            if int(u["id"]) == student_id:
                raise HTTPException(403, "Cannot self-resolve your own contradiction.")
            if int(row["version"]) != body.expected_version:
                raise HTTPException(409, f"Stale version: expected {body.expected_version}, current {row['version']}.")

            coi_hit = c.execute(
                "SELECT 1 FROM reviewer_coi_declarations "
                "WHERE tenant_id=? AND reviewer_id=? AND student_id=? "
                "AND declaration_status IN ('conflict_declared','review_declined') LIMIT 1",
                (u["tenant_id"], u["id"], student_id),
            ).fetchone()
            coi_cleared = coi_hit is None

            ev_hit = c.execute(
                "SELECT 1 FROM evidence "
                "WHERE tenant_id=? AND user_id=? AND status='verified' "
                "AND (expires_at IS NULL OR expires_at > ?) LIMIT 1",
                (u["tenant_id"], student_id, now),
            ).fetchone()
            has_verified_evidence = ev_hit is not None

            try:
                ucev.authorize_human_resolution(
                    actor_role=u["role"],
                    coi_cleared=coi_cleared,
                    has_verified_evidence=has_verified_evidence,
                    is_reinstatement=body.is_reinstatement,
                )
            except EngineError as exc:
                log_security_failure(
                    tenant_id=u["tenant_id"],
                    actor_id=u["id"],
                    operation="ucev.contradiction.resolve",
                    failure_code=exc.code,
                    http_status=exc.http_status,
                    detail=f"contradiction_id={contradiction_id}",
                )
                raise _err_to_http(exc)

            c.execute(
                "UPDATE ucev_contradictions SET status=?, resolution_note=?, resolved_by=?, resolved_at=?, version=version+1 "
                "WHERE id=? AND tenant_id=? AND version=?",
                (body.status, body.resolution_note, u["id"], now, contradiction_id, u["tenant_id"], body.expected_version),
            )
            log_event(
                c, u["tenant_id"], u["id"], "ucev.contradiction_resolved",
                {"contradiction_id": contradiction_id, "status": body.status, "coi_cleared": True, "has_verified_evidence": has_verified_evidence},
            )
        return {"id": contradiction_id, "status": body.status, "version": body.expected_version + 1, "resolved_at": now}

    # ==================== CARE ====================
    @app.post("/api/engines/care/plan", tags=["engines"])
    def care_create_plan(body: CarePlanIn, u=Depends(principal_dep)):
        role_check_fn(u, "student", "reviewer", "officer", "college_admin")
        try:
            env = care.plan_care_pathways(
                learner_ref=body.learner_ref,
                candidate_plans=body.candidate_plans,
                learner_constraints=body.learner_constraints,
                timed_out=body.timed_out,
                tenant_id=u["tenant_id"],
            )
        except EngineError as exc:
            raise _err_to_http(exc)
        p = env["payload"]
        with connection() as c:
            cur = c.execute(
                "INSERT INTO care_plans "
                "(tenant_id, user_id, planning_status, decision_status, engine_version, input_digest_sha256, "
                "output_digest_sha256, frontier_7d_json, frontier_5d_json, payload_json, created_at) "
                "VALUES (?, ?, ?, 'PENDING', ?, ?, ?, ?, ?, ?, ?)",
                (
                    u["tenant_id"], u["id"], p["planning_status"], env["engine_version"],
                    env["input_digest_sha256"], env["output_digest_sha256"],
                    json.dumps(p["developmental_7d_frontier"]),
                    json.dumps(p["foresight_5d_frontier"]),
                    json.dumps(p), utc_now(),
                ),
            )
            pid = cur.lastrowid
            log_event(c, u["tenant_id"], u["id"], "care.plan_generated", {"plan_id": pid, "status": p["planning_status"]})
        return {"plan_id": pid, "decision_status": "PENDING", **env}

    @app.get("/api/engines/care/plans", tags=["engines"])
    def care_list_plans(u=Depends(principal_dep)):
        role_check_fn(u, "student", "reviewer", "officer", "college_admin")
        with connection() as c:
            if u["role"] == "student":
                rows = c.execute(
                    "SELECT * FROM care_plans WHERE tenant_id=? AND user_id=? ORDER BY id DESC LIMIT 50",
                    (u["tenant_id"], u["id"]),
                ).fetchall()
            else:
                rows = c.execute(
                    "SELECT * FROM care_plans WHERE tenant_id=? ORDER BY id DESC LIMIT 50",
                    (u["tenant_id"],),
                ).fetchall()
        out = []
        for r in rows:
            d = as_dict(r)
            d["developmental_7d_frontier"] = _loads(d.pop("frontier_7d_json", "[]"), [])
            d["foresight_5d_frontier"] = _loads(d.pop("frontier_5d_json", "[]"), [])
            d["payload"] = _loads(d.pop("payload_json", "{}"), {})
            out.append(d)
        return {"plans": out}

    @app.post("/api/engines/care/plans/{plan_id}/decision", tags=["engines"])
    def care_decide_plan(plan_id: int, body: CareDecisionIn, u=Depends(principal_dep)):
        # NEW-08: Only the owning student may record ACCEPT/REJECT/DISMISS on their voluntary CARE plan
        role_check_fn(u, "student")
        with connection() as c:
            row = c.execute(
                "SELECT id, user_id FROM care_plans WHERE id=? AND tenant_id=?",
                (plan_id, u["tenant_id"]),
            ).fetchone()
            if not row:
                raise HTTPException(404, "CARE plan not found.")
            if int(row["user_id"]) != int(u["id"]):
                raise HTTPException(403, "Cannot modify another learner's CARE plan.")
            now = utc_now()
            c.execute(
                "UPDATE care_plans SET decision_status=?, decided_at=? WHERE id=? AND tenant_id=?",
                (body.decision, now, plan_id, u["tenant_id"]),
            )
            log_event(c, u["tenant_id"], u["id"], "care.plan_decided", {"plan_id": plan_id, "decision": body.decision})
        return {"plan_id": plan_id, "decision_status": body.decision, "decided_at": now}

    @app.post("/api/engines/care/mastery-step", tags=["engines"])
    def care_mastery_step(body: CareMasteryStepIn, u=Depends(principal_dep)):
        role_check_fn(u, "student", "reviewer", "officer", "college_admin")
        try:
            mv = care.MasteryVector5D(K=body.K, P=body.P, R=body.R, T=body.T, I=body.I)
            return care.pomdp_mastery_step(
                current=mv,
                action=body.action,
                assistance_level=body.assistance_level,
                observed_score=body.observed_score,
                context=body.context,
                prior_verified_mastery=body.prior_verified_mastery,
                tenant_id=u["tenant_id"],
            )
        except EngineError as exc:
            raise _err_to_http(exc)

    # ==================== FAIR ====================
    @app.post("/api/engines/fair/evaluate", tags=["engines"])
    def fair_evaluate(body: FairEvaluateIn, u=Depends(principal_dep)):
        role_check_fn(u, "student", "reviewer", "officer", "college_admin")
        target_uid = body.user_id if (body.user_id is not None and u["role"] != "student") else u["id"]
        try:
            env = fair.evaluate_fair_matrix(
                learner_ref=f"user:{target_uid}",
                opportunity_id=body.opportunity_id,
                requirements=body.requirements,
                evidence_by_requirement=body.evidence_by_requirement,
                pay_to_rank_requested=body.pay_to_rank_requested,
                tenant_id=u["tenant_id"],
            )
            disclosure = fair.apply_selective_disclosure(
                evaluation_payload=env["payload"],
                consented_requirement_ids=body.consented_requirement_ids,
                learner_attributes=body.learner_attributes,
                blind_mode=body.blind_mode,
            )
        except EngineError as exc:
            raise _err_to_http(exc)
        p = env["payload"]
        disclosure = {
            **disclosure,
            "consented_requirement_ids_explicit": body.consented_requirement_ids is not None,
        }
        stored_payload = {**p, "selective_disclosure_view": disclosure}
        disp_status = p["disposition"]["status"]
        with connection() as c:
            cur = c.execute(
                "INSERT INTO fair_evaluations "
                "(tenant_id, user_id, actor_id, opportunity_id, disposition_status, blind_mode, "
                "engine_version, input_digest_sha256, output_digest_sha256, matrix_json, payload_json, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    u["tenant_id"], target_uid, u["id"], body.opportunity_id, disp_status,
                    bool(body.blind_mode), env["engine_version"],
                    env["input_digest_sha256"], env["output_digest_sha256"],
                    json.dumps(p["requirement_evaluation"]["matrix"]),
                    json.dumps(stored_payload), utc_now(),
                ),
            )
            eid = cur.lastrowid
            log_event(c, u["tenant_id"], u["id"], "fair.evaluation_recorded", {"evaluation_id": eid, "disposition": disp_status})
        return {"evaluation_id": eid, **env, "selective_disclosure": disclosure}

    @app.post("/api/engines/fair/opportunities/{opportunity_id}/owners", tags=["engines"])
    def fair_set_opportunity_owner(opportunity_id: str, body: FairOpportunityOwnerIn, u=Depends(principal_dep)):
        """Assign or deactivate server-side recruiter ownership for a FAIR opportunity (NEW-07)."""
        role_check_fn(u, "officer", "college_admin")
        opp_id = opportunity_id.strip()
        if not opp_id:
            raise HTTPException(422, "opportunity_id is required.")
        now = utc_now()
        with connection() as c:
            rec_row = c.execute(
                "SELECT id FROM users WHERE id=? AND tenant_id=? AND role='recruiter' AND is_active=? AND erased_at IS NULL",
                (body.recruiter_id, u["tenant_id"], True),
            ).fetchone()
            if not rec_row:
                raise HTTPException(404, "Active recruiter not found in tenant.")
            existing = c.execute(
                "SELECT id FROM fair_opportunity_owners WHERE tenant_id=? AND opportunity_id=? AND recruiter_id=?",
                (u["tenant_id"], opp_id, body.recruiter_id),
            ).fetchone()
            if existing:
                c.execute(
                    "UPDATE fair_opportunity_owners SET is_active=?, updated_at=? WHERE id=? AND tenant_id=?",
                    (bool(body.is_active), now, existing["id"], u["tenant_id"]),
                )
                oid = existing["id"]
            else:
                cur = c.execute(
                    "INSERT INTO fair_opportunity_owners "
                    "(tenant_id, opportunity_id, recruiter_id, is_active, created_by, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (u["tenant_id"], opp_id, body.recruiter_id, bool(body.is_active), u["id"], now, now),
                )
                oid = cur.lastrowid
            log_event(
                c,
                u["tenant_id"],
                u["id"],
                "fair.opportunity_owner_updated",
                {"opportunity_id": opp_id, "recruiter_id": body.recruiter_id, "is_active": bool(body.is_active)},
            )
        return {"id": oid, "opportunity_id": opp_id, "recruiter_id": body.recruiter_id, "is_active": bool(body.is_active)}

    @app.get("/api/engines/fair/evaluations", tags=["engines"])
    def fair_list_evaluations(u=Depends(principal_dep)):
        role_check_fn(u, "student", "reviewer", "officer", "college_admin", "recruiter")
        with connection() as c:
            if u["role"] == "student":
                rows = c.execute(
                    "SELECT * FROM fair_evaluations WHERE tenant_id=? AND user_id=? ORDER BY id DESC LIMIT 50",
                    (u["tenant_id"], u["id"]),
                ).fetchall()
            elif u["role"] == "recruiter":
                # AUD17-03 / AUD17-15 / NEW-07: Recruiter ONLY receives consented learners' blind-filtered
                # selective disclosure for active opportunities explicitly owned by THIS recruiter.
                rows = c.execute(
                    "SELECT fe.id, fe.user_id, fe.opportunity_id, fe.disposition_status, fe.engine_version, "
                    "fe.output_digest_sha256, fe.payload_json, fe.created_at "
                    "FROM fair_evaluations fe "
                    "JOIN fair_opportunity_owners fo "
                    "  ON fo.tenant_id = fe.tenant_id AND fo.opportunity_id = fe.opportunity_id "
                    "  AND fo.recruiter_id = ? AND fo.is_active = ? "
                    "JOIN users usr ON usr.id = fe.user_id AND usr.tenant_id = fe.tenant_id "
                    "WHERE fe.tenant_id=? AND usr.share_with_recruiters=? "
                    "AND usr.is_active=? AND usr.erased_at IS NULL "
                    "ORDER BY fe.id DESC LIMIT 50",
                    (u["id"], True, u["tenant_id"], True, True),
                ).fetchall()
                sanitized_out = []
                revoked_cache: dict[int, bool] = {}
                for r in rows:
                    subject_id = int(r["user_id"])
                    if subject_id not in revoked_cache:
                        ch_row = c.execute(
                            "SELECT granted FROM consent_history "
                            "WHERE tenant_id=? AND user_id=? AND consent_type='recruiter_share' "
                            "ORDER BY recorded_at DESC, id DESC LIMIT 1",
                            (u["tenant_id"], subject_id),
                        ).fetchone()
                        revoked_cache[subject_id] = bool(ch_row is not None and not _to_bool(ch_row["granted"]))
                    if revoked_cache[subject_id]:
                        continue

                    opp_id_str = str(r["opportunity_id"])
                    job_num = opp_id_str[4:] if opp_id_str.startswith("job-") else opp_id_str
                    if job_num.isdigit():
                        jrow = c.execute(
                            "SELECT state FROM jobs WHERE id=? AND tenant_id=?",
                            (int(job_num), u["tenant_id"]),
                        ).fetchone()
                        if jrow and str(jrow["state"]) in {"closed", "completed"}:
                            continue

                    raw_p = _loads(r["payload_json"], {})
                    raw_matrix = (raw_p.get("requirement_evaluation") or {}).get("matrix") or []
                    sd = raw_p.get("selective_disclosure_view")
                    if not isinstance(sd, dict):
                        # Fail closed: if no explicit selective disclosure view exists, disclose zero requirement rows
                        sd = {
                            "blind_mode": True,
                            "disclosed_matrix": [],
                            "withheld_requirements_count": len(raw_matrix),
                            "visible_attributes": {},
                            "masked_proxy_and_pii_keys": [],
                            "disposition": raw_p.get("disposition"),
                            "human_hiring_decision": None,
                        }
                    else:
                        # Re-strip any nested protected attributes defensively
                        dropped: set[str] = set()
                        explicit_req_consent = sd.get("consented_requirement_ids_explicit") is True
                        disclosed_matrix = (
                            list(sd.get("disclosed_matrix") or []) if explicit_req_consent else []
                        )
                        withheld_count = (
                            int(sd.get("withheld_requirements_count", 0))
                            if explicit_req_consent
                            else len(raw_matrix)
                        )
                        sd = {
                            **sd,
                            "blind_mode": True,
                            "disclosed_matrix": disclosed_matrix,
                            "withheld_requirements_count": withheld_count,
                            "visible_attributes": fair._strip_protected_recursive(sd.get("visible_attributes") or {}, dropped),
                            "human_hiring_decision": None,
                        }
                    sanitized_out.append({
                        "id": r["id"],
                        "opportunity_id": r["opportunity_id"],
                        "disposition_status": r["disposition_status"],
                        "engine_version": r["engine_version"],
                        "output_digest_sha256": r["output_digest_sha256"],
                        "created_at": r["created_at"],
                        "blind_mode": True,
                        "selective_disclosure": sd,
                    })
                return {"evaluations": sanitized_out}
            else:
                rows = c.execute(
                    "SELECT * FROM fair_evaluations WHERE tenant_id=? ORDER BY id DESC LIMIT 50",
                    (u["tenant_id"],),
                ).fetchall()
        out = []
        for r in rows:
            d = as_dict(r)
            d["matrix"] = _loads(d.pop("matrix_json", "[]"), [])
            d["payload"] = _loads(d.pop("payload_json", "{}"), {})
            out.append(d)
        return {"evaluations": out}

    @app.post("/api/engines/fair/disparity-audit", tags=["engines"])
    def fair_disparity_audit(body: FairDisparityIn, u=Depends(principal_dep)):
        role_check_fn(u, "officer", "college_admin")
        try:
            return fair.compute_disparity_audit(
                group_counts=body.group_counts,
                min_group_size=body.min_group_size,
            )
        except EngineError as exc:
            raise _err_to_http(exc)

    # ==================== RISE ====================
    @app.post("/api/engines/rise/facilities", tags=["engines"])
    def rise_create_facility(body: RiseFacilityIn, u=Depends(principal_dep)):
        role_check_fn(u, "officer", "college_admin")
        if body.partner_vetting_status not in rise.PARTNER_VETTING_STATES:
            raise HTTPException(422, f"Invalid partner_vetting_status '{body.partner_vetting_status}'.")
        try:
            with connection() as c:
                cur = c.execute(
                    "INSERT INTO rise_facilities "
                    "(tenant_id, facility_code, name, cluster_region, partner_name, partner_vetting_status, "
                    "capacity, availability_state, safety_hold_active, version, created_by, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, 'AVAILABLE', ?, 1, ?, ?)",
                    (
                        u["tenant_id"], body.facility_code.strip(), body.name.strip(), body.cluster_region.strip(),
                        body.partner_name.strip(), body.partner_vetting_status, body.capacity, False, u["id"], utc_now(),
                    ),
                )
                fid = cur.lastrowid
                log_event(c, u["tenant_id"], u["id"], "rise.facility_created", {"facility_id": fid, "code": body.facility_code})
        except Exception as exc:
            if _is_unique_error(exc):
                raise HTTPException(409, f"Facility code '{body.facility_code}' already exists.")
            raise
        return {"id": fid, "facility_code": body.facility_code, "availability_state": "AVAILABLE", "version": 1}

    @app.get("/api/engines/rise/facilities", tags=["engines"])
    def rise_list_facilities(u=Depends(principal_dep)):
        role_check_fn(u, "student", "reviewer", "officer", "college_admin")
        with connection() as c:
            rows = c.execute(
                "SELECT * FROM rise_facilities WHERE tenant_id=? ORDER BY id DESC LIMIT 100",
                (u["tenant_id"],),
            ).fetchall()
        return {"facilities": [as_dict(r) for r in rows]}

    @app.post("/api/engines/rise/facilities/{facility_id}/availability", tags=["engines"])
    def rise_update_availability(facility_id: int, body: RiseAvailabilityIn, u=Depends(principal_dep)):
        # NEW-03 / NEW-10: Role check BEFORE any facility lookup to prevent existence enumeration
        role_check_fn(u, "reviewer", "officer", "college_admin")
        lock_clause = " FOR UPDATE" if is_postgres() else ""
        try:
            with connection(immediate=True) as c:
                row = c.execute(
                    f"SELECT * FROM rise_facilities WHERE id=? AND tenant_id=?{lock_clause}",
                    (facility_id, u["tenant_id"]),
                ).fetchone()
                if not row:
                    raise HTTPException(404, "Facility not found.")
                fac = as_dict(row)
                try:
                    nxt = rise.validate_availability_transition(
                        facility=fac,
                        expected_version=body.expected_version,
                        target_state=body.availability_state,
                        reason_code=body.reason_code,
                        actor_id=u["id"],
                        actor_role=u["role"],
                    )
                except EngineError as exc:
                    raise _err_to_http(exc)
                # Preserve original safety_hold_reporter_id on re-post; clear only when hold lifted
                if fac.get("safety_hold_active") and nxt["safety_hold_active"]:
                    reporter_id = fac.get("safety_hold_reporter_id")
                elif nxt.get("protective_hold_triggered"):
                    reporter_id = u["id"]
                else:
                    reporter_id = None
                cur = c.execute(
                    "UPDATE rise_facilities SET availability_state=?, safety_hold_active=?, safety_hold_reporter_id=?, "
                    "unavailable_reason=?, version=? WHERE id=? AND tenant_id=? AND version=?",
                    (
                        nxt["availability_state"],
                        bool(nxt["safety_hold_active"]),
                        reporter_id,
                        nxt["unavailable_reason"],
                        nxt["new_version"],
                        facility_id,
                        u["tenant_id"],
                        body.expected_version,
                    ),
                )
                if cur.rowcount == 0:
                    raise HTTPException(409, "Concurrent update conflict on facility availability.")
                audit_detail = {
                    "facility_id": facility_id,
                    **nxt,
                    "safety_hold_reporter_id": (
                        fac.get("safety_hold_reporter_id") if nxt.get("safety_hold_cleared") else reporter_id
                    ),
                    "actor_id": u["id"],
                }
                log_event(c, u["tenant_id"], u["id"], "rise.facility_availability_updated", audit_detail)
        except Exception as exc:
            if _is_lock_contention(exc):
                raise HTTPException(409, detail={"code": "RISE_RESERVATION_CONTENTION", "message": "Concurrent facility lock contention; retry."})
            raise
        return {"facility_id": facility_id, **nxt}

    @app.post("/api/engines/rise/facilities/{facility_id}/capacity", tags=["engines"])
    def rise_update_capacity(facility_id: int, body: RiseCapacityIn, u=Depends(principal_dep)):
        role_check_fn(u, "officer", "college_admin")
        lock_clause = " FOR UPDATE" if is_postgres() else ""
        try:
            with connection(immediate=True) as c:
                row = c.execute(
                    f"SELECT * FROM rise_facilities WHERE id=? AND tenant_id=?{lock_clause}",
                    (facility_id, u["tenant_id"]),
                ).fetchone()
                if not row:
                    raise HTTPException(404, "Facility not found.")
                fac = as_dict(row)
                res_rows = [
                    as_dict(r)
                    for r in c.execute(
                        f"SELECT * FROM rise_reservations WHERE facility_id=? AND tenant_id=?{lock_clause}",
                        (facility_id, u["tenant_id"]),
                    ).fetchall()
                ]
                try:
                    rec = rise.reconcile_capacity_reduction(
                        facility=fac,
                        expected_version=body.expected_version,
                        new_capacity=body.new_capacity,
                        reservations=res_rows,
                    )
                except EngineError as exc:
                    raise _err_to_http(exc)
                cur = c.execute(
                    "UPDATE rise_facilities SET capacity=?, version=? WHERE id=? AND tenant_id=? AND version=?",
                    (body.new_capacity, rec["new_version"], facility_id, u["tenant_id"], body.expected_version),
                )
                if cur.rowcount == 0:
                    raise HTTPException(409, "Concurrent update conflict on facility capacity.")
                now = utc_now()
                for item in rec["cancelled_reservations"]:
                    c.execute(
                        "UPDATE rise_reservations SET status='CANCELLED', reason_code='CAPACITY_REDUCTION', "
                        "version=version+1, updated_at=? WHERE id=? AND tenant_id=?",
                        (now, item["reservation_id"], u["tenant_id"]),
                    )
                    c.execute(
                        "INSERT INTO engine_handoff_events "
                        "(tenant_id, actor_id, handoff_id, contract_version, idempotency_key, status, payload_digest_sha256, projection_json, created_at) "
                        "VALUES (?, ?, 'HO-03', 'v1.0', ?, 'EMITTED', ?, ?, ?)",
                        (
                            u["tenant_id"], u["id"],
                            f"cap-cancel-{facility_id}-{item['reservation_id']}-v{rec['new_version']}",
                            canonical_digest_sha256(item), json.dumps(item), now,
                        ),
                    )
                log_event(c, u["tenant_id"], u["id"], "rise.capacity_reconciled", rec)
        except Exception as exc:
            if _is_lock_contention(exc):
                raise HTTPException(409, detail={"code": "RISE_RESERVATION_CONTENTION", "message": "Concurrent capacity lock contention; retry."})
            raise
        return rec

    @app.post("/api/engines/rise/reservations", tags=["engines"])
    def rise_create_reservation(body: RiseReservationIn, u=Depends(principal_dep)):
        role_check_fn(u, "student", "reviewer", "officer", "college_admin")
        try:
            digest = rise.build_reservation_idempotency_digest(
                actor_id=u["id"],
                tenant_id=u["tenant_id"],
                operation="CREATE_HOLD",
                facility_id=body.facility_id,
                start_utc=body.start_utc,
                end_utc=body.end_utc,
                seats=body.seats,
                ttl_seconds=body.ttl_seconds,
                idempotency_key=body.idempotency_key,
            )
        except EngineError as exc:
            raise _err_to_http(exc)

        # AUD17-04 / NEW-05: Lock facility FIRST (consistent lock ordering), THEN check idempotency & capacity
        lock_clause = " FOR UPDATE" if is_postgres() else ""
        try:
            with connection(immediate=True) as c:
                frow = c.execute(
                    f"SELECT * FROM rise_facilities WHERE id=? AND tenant_id=?{lock_clause}",
                    (body.facility_id, u["tenant_id"]),
                ).fetchone()
                if not frow:
                    raise HTTPException(404, "Facility not found.")
                existing = c.execute(
                    "SELECT * FROM rise_reservations WHERE tenant_id=? AND idempotency_digest=?",
                    (u["tenant_id"], digest),
                ).fetchone()
                if existing:
                    return {"idempotent_replay": True, "reservation": as_dict(existing)}

                fac = as_dict(frow)
                res_rows = [
                    as_dict(r)
                    for r in c.execute(
                        "SELECT * FROM rise_reservations WHERE facility_id=? AND tenant_id=?",
                        (body.facility_id, u["tenant_id"]),
                    ).fetchall()
                ]
                now_dt = datetime.now(timezone.utc)
                now = now_dt.isoformat(timespec="seconds")
                try:
                    check = rise.check_facility_bookable(
                        facility=fac,
                        reservations=res_rows,
                        start_utc=body.start_utc,
                        end_utc=body.end_utc,
                        seats=body.seats,
                        paid_priority_requested=body.paid_priority_requested,
                        now_utc=now,
                    )
                except EngineError as exc:
                    raise _err_to_http(exc)

                exp = (now_dt + timedelta(seconds=body.ttl_seconds)).isoformat(timespec="seconds")
                cur = c.execute(
                    "INSERT INTO rise_reservations "
                    "(tenant_id, facility_id, learner_id, start_utc, end_utc, seats, status, ttl_seconds, "
                    "expires_at_utc, idempotency_digest, version, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, 'HELD', ?, ?, ?, 1, ?, ?)",
                    (
                        u["tenant_id"], body.facility_id, u["id"], body.start_utc, body.end_utc,
                        body.seats, body.ttl_seconds, exp, digest, now, now,
                    ),
                )
                rid = cur.lastrowid
                log_event(c, u["tenant_id"], u["id"], "rise.reservation_held", {"reservation_id": rid, "facility_id": body.facility_id})
        except Exception as exc:
            if _is_unique_error(exc):
                with connection() as c_replay:
                    existing = c_replay.execute(
                        "SELECT * FROM rise_reservations WHERE tenant_id=? AND idempotency_digest=?",
                        (u["tenant_id"], digest),
                    ).fetchone()
                    if existing:
                        return {"idempotent_replay": True, "reservation": as_dict(existing)}
                raise HTTPException(409, detail={"code": "RISE_RESERVATION_CONFLICT", "message": "Duplicate reservation constraint conflict."})
            if _is_lock_contention(exc):
                raise HTTPException(409, detail={"code": "RISE_RESERVATION_CONTENTION", "message": "Concurrent reservation lock contention; retry."})
            raise
        return {"idempotent_replay": False, "reservation_id": rid, "status": "HELD", "expires_at_utc": exp, "version": 1, "capacity_check": check}

    @app.get("/api/engines/rise/reservations", tags=["engines"])
    def rise_list_reservations(u=Depends(principal_dep)):
        role_check_fn(u, "student", "reviewer", "officer", "college_admin")
        with connection() as c:
            if u["role"] == "student":
                rows = c.execute(
                    "SELECT * FROM rise_reservations WHERE tenant_id=? AND learner_id=? ORDER BY id DESC LIMIT 100",
                    (u["tenant_id"], u["id"]),
                ).fetchall()
            else:
                rows = c.execute(
                    "SELECT * FROM rise_reservations WHERE tenant_id=? ORDER BY id DESC LIMIT 100",
                    (u["tenant_id"],),
                ).fetchall()
        return {"reservations": [as_dict(r) for r in rows]}

    @app.post("/api/engines/rise/reservations/{reservation_id}/transition", tags=["engines"])
    def rise_transition_reservation(reservation_id: int, body: RiseTransitionIn, u=Depends(principal_dep)):
        role_check_fn(u, "student", "reviewer", "officer", "college_admin")
        lock_clause = " FOR UPDATE" if is_postgres() else ""
        try:
            with connection(immediate=True) as c:
                # NEW-04: Lock parent rise_facilities FIRST (same order as create/capacity/availability) to prevent deadlocks & TOCTOU
                frow = c.execute(
                    "SELECT f.* FROM rise_facilities f "
                    "WHERE f.tenant_id=? AND f.id = ("
                    "  SELECT r.facility_id FROM rise_reservations r WHERE r.id=? AND r.tenant_id=?"
                    f"){lock_clause}",
                    (u["tenant_id"], reservation_id, u["tenant_id"]),
                ).fetchone()
                row = c.execute(
                    f"SELECT * FROM rise_reservations WHERE id=? AND tenant_id=?{lock_clause}",
                    (reservation_id, u["tenant_id"]),
                ).fetchone()
                if not row or not frow:
                    raise HTTPException(404, "Reservation not found.")
                res = as_dict(row)
                fac = as_dict(frow)
                if u["role"] == "student" and int(res["learner_id"]) != int(u["id"]):
                    raise HTTPException(403, "Cannot transition another learner's reservation.")
                if str(res["status"]).upper() == "HELD" and body.target_status == "CONFIRMED_RESERVED":
                    if (
                        str(fac.get("availability_state", "")).upper() != "AVAILABLE"
                        or bool(fac.get("safety_hold_active"))
                        or str(fac.get("partner_vetting_status", "")).upper() != "ACTIVE_VETTED"
                    ):
                        raise HTTPException(
                            409,
                            detail={
                                "code": "FACILITY_UNAVAILABLE",
                                "message": f"Cannot confirm reservation while facility is UNAVAILABLE or under SAFETY_HOLD ({fac.get('unavailable_reason') or 'SAFETY_HOLD'}).",
                            },
                        )
                try:
                    nxt = rise.validate_reservation_transition(
                        reservation=res,
                        expected_version=body.expected_version,
                        target_status=body.target_status,
                        reason_code=body.reason_code,
                    )
                except EngineError as exc:
                    raise _err_to_http(exc)
                now = utc_now()
                cur = c.execute(
                    "UPDATE rise_reservations SET status=?, reason_code=?, version=?, updated_at=? "
                    "WHERE id=? AND tenant_id=? AND version=?",
                    (nxt["new_status"], nxt["reason_code"], nxt["new_version"], now, reservation_id, u["tenant_id"], body.expected_version),
                )
                if cur.rowcount == 0:
                    raise HTTPException(409, "Concurrent reservation update conflict.")
                if nxt["emit_ho03"]:
                    proj = {"reservation_id": reservation_id, "status": nxt["new_status"], "reason_code": nxt["reason_code"]}
                    c.execute(
                        "INSERT INTO engine_handoff_events "
                        "(tenant_id, actor_id, handoff_id, contract_version, idempotency_key, status, payload_digest_sha256, projection_json, created_at) "
                        "VALUES (?, ?, 'HO-03', 'v1.0', ?, 'EMITTED', ?, ?, ?)",
                        (
                            u["tenant_id"], u["id"],
                            f"res-{reservation_id}-v{nxt['new_version']}",
                            canonical_digest_sha256(proj), json.dumps(proj), now,
                        ),
                    )
                log_event(c, u["tenant_id"], u["id"], "rise.reservation_transitioned", {"reservation_id": reservation_id, **nxt})
        except Exception as exc:
            if _is_lock_contention(exc):
                raise HTTPException(409, detail={"code": "RISE_RESERVATION_CONTENTION", "message": "Concurrent reservation lock contention; retry."})
            raise
        return {"reservation_id": reservation_id, **nxt}

    @app.post("/api/engines/rise/reservations/{reservation_id}/execution-proof", tags=["engines"])
    def rise_submit_execution_proof(reservation_id: int, body: RiseExecutionProofIn, u=Depends(principal_dep)):
        role_check_fn(u, "reviewer", "officer", "college_admin")
        lock_clause = " FOR UPDATE" if is_postgres() else ""
        try:
            with connection(immediate=True) as c:
                row = c.execute(
                    f"SELECT * FROM rise_reservations WHERE id=? AND tenant_id=?{lock_clause}",
                    (reservation_id, u["tenant_id"]),
                ).fetchone()
                if not row:
                    raise HTTPException(404, "Reservation not found.")
                res = as_dict(row)
                tok = body.token_digest_sha256.strip().lower()
                used = c.execute(
                    "SELECT 1 FROM rise_execution_proofs WHERE tenant_id=? AND token_digest_sha256=?",
                    (u["tenant_id"], tok),
                ).fetchone() is not None
                existing_proof = c.execute(
                    "SELECT 1 FROM rise_execution_proofs WHERE tenant_id=? AND reservation_id=?",
                    (u["tenant_id"], reservation_id),
                ).fetchone()
                if existing_proof is not None:
                    raise HTTPException(
                        409,
                        detail={
                            "code": "EXECUTION_PROOF_ALREADY_RECORDED",
                            "message": "An execution proof already exists for this reservation.",
                        },
                    )
                try:
                    env = rise.verify_execution_proof(
                        reservation=res,
                        learner_id=int(res["learner_id"]),
                        supervisor_id=int(u["id"]),
                        supervisor_role=u["role"],
                        actual_start_utc=body.actual_start_utc,
                        actual_end_utc=body.actual_end_utc,
                        token_digest_sha256=tok,
                        nda_safe_feedback=body.nda_safe_feedback,
                        token_already_used=used,
                        tenant_id=u["tenant_id"],
                    )
                except EngineError as exc:
                    raise _err_to_http(exc)
                now = utc_now()
                expected_res_ver = int(res["version"])
                try:
                    cur = c.execute(
                        "INSERT INTO rise_execution_proofs "
                        "(tenant_id, reservation_id, learner_id, supervisor_id, token_digest_sha256, "
                        "actual_start_utc, actual_end_utc, nda_safe_feedback, csm13_state, created_at) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'TOKEN_BURNED_VERIFIED', ?)",
                        (
                            u["tenant_id"], reservation_id, res["learner_id"], u["id"], tok,
                            env["payload"]["actual_start_utc"], env["payload"]["actual_end_utc"],
                            body.nda_safe_feedback.strip(), now,
                        ),
                    )
                except Exception as exc:
                    if _is_unique_error(exc):
                        raise HTTPException(
                            409,
                            detail={
                                "code": "EXECUTION_PROOF_ALREADY_RECORDED_OR_TOKEN_USED",
                                "message": "Duplicate execution proof for reservation or token already used.",
                            },
                        )
                    raise
                pid = cur.lastrowid
                upd = c.execute(
                    "UPDATE rise_reservations SET status='CONSUMED', version=version+1, updated_at=? "
                    "WHERE id=? AND tenant_id=? AND status='CONFIRMED_RESERVED' AND version=?",
                    (now, reservation_id, u["tenant_id"], expected_res_ver),
                )
                if upd.rowcount != 1:
                    raise HTTPException(
                        409,
                        detail={
                            "code": "RESERVATION_STATE_CONFLICT",
                            "message": "Reservation state or version changed concurrently.",
                        },
                    )
                c.execute(
                    "INSERT INTO engine_handoff_events "
                    "(tenant_id, actor_id, handoff_id, contract_version, idempotency_key, status, payload_digest_sha256, projection_json, created_at) "
                    "VALUES (?, ?, 'HO-04', 'v1.0', ?, 'EMITTED', ?, ?, ?)",
                    (
                        u["tenant_id"], u["id"], f"proof-{pid}-{tok[:16]}",
                        env["output_digest_sha256"], json.dumps(env["payload"]), now,
                    ),
                )
                log_event(c, u["tenant_id"], u["id"], "rise.execution_proof_verified", {"proof_id": pid, "reservation_id": reservation_id})
        except Exception as exc:
            if _is_lock_contention(exc):
                raise HTTPException(409, detail={"code": "RISE_RESERVATION_CONTENTION", "message": "Concurrent reservation lock contention; retry."})
            raise
        return {"proof_id": pid, **env}

    # ==================== CROSS-ENGINE HANDOFFS (HO-01..HO-12) ====================
    @app.post("/api/engines/handoffs/{handoff_id}", tags=["engines"])
    def execute_engine_handoff(handoff_id: str, body: HandoffIn, u=Depends(principal_dep)):
        # AUD17-02: Derive consent, revocation, G1-G8, minor status, dual-control & COI exclusively from DB
        hid = handoff_id.upper().strip()
        subject_uid = (
            body.target_user_id
            if (body.target_user_id is not None and u["role"] in {"reviewer", "officer", "college_admin"})
            else u["id"]
        )
        with connection() as c:
            if subject_uid != u["id"]:
                tgt = c.execute("SELECT id FROM users WHERE id=? AND tenant_id=?", (subject_uid, u["tenant_id"])).fetchone()
                if not tgt:
                    raise HTTPException(404, "Target learner not found in tenant.")
            facts = _derive_server_handoff_facts(
                c,
                tenant_id=u["tenant_id"],
                actor_id=u["id"],
                subject_uid=subject_uid,
                handoff_id=hid,
                payload=body.payload,
            )

        try:
            rec = integration.execute_handoff(
                handoff_id=hid,
                tenant_id=u["tenant_id"],
                actor_id=u["id"],
                actor_role=u["role"],
                idempotency_key=body.idempotency_key,
                payload=body.payload,
                consent_active=facts["consent_active"],
                revocation_active=facts["revocation_active"],
                g1_g8_admitted=facts["g1_g8_admitted"],
                contains_minor_data=facts["contains_minor_data"],
                dual_control_approvals=facts["dual_control_approvals"],
                coi_cleared=facts["coi_cleared"],
            )
        except EngineError as exc:
            log_security_failure(
                tenant_id=u["tenant_id"],
                actor_id=u["id"],
                operation=f"handoff.{hid.lower()}",
                failure_code=exc.code,
                http_status=exc.http_status,
                detail=str(exc),
            )
            raise _err_to_http(exc)

        with connection() as c:
            # Store metadata-only sanitized projection (no sensitive raw payloads)
            meta_proj = {
                "handoff_id": rec["handoff_id"],
                "status": rec["status"],
                "write_authority_transferred": False,
                "keys": sorted(str(k) for k in (rec.get("sanitized_projection") or {}).keys()),
            }
            cur = c.execute(
                "INSERT INTO engine_handoff_events "
                "(tenant_id, actor_id, handoff_id, contract_version, idempotency_key, status, payload_digest_sha256, projection_json, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    u["tenant_id"], u["id"], rec["handoff_id"], rec["contract_version"],
                    rec["idempotency_key"], rec["status"], rec["payload_digest_sha256"],
                    json.dumps(meta_proj), rec["executed_at_utc"],
                ),
            )
            eid = cur.lastrowid
        return {"event_id": eid, **rec}

    @app.get("/api/engines/handoffs", tags=["engines"])
    def list_engine_handoffs(u=Depends(principal_dep)):
        role_check_fn(u, "officer", "college_admin")
        with connection() as c:
            rows = c.execute(
                "SELECT * FROM engine_handoff_events WHERE tenant_id=? ORDER BY id DESC LIMIT 100",
                (u["tenant_id"],),
            ).fetchall()
        out = []
        for r in rows:
            d = as_dict(r)
            d["projection"] = _loads(d.pop("projection_json", "{}"), {})
            out.append(d)
        return {"handoffs": out, "registry_size": len(integration.HANDOFF_REGISTRY)}
