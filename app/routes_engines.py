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
    care,
    fair,
    integration,
    rise,
    ucev,
)
from .store import as_dict, connection, log_event, log_security_failure, utc_now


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


# --- Request models ---
class UcevNodeIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    node_key: str = Field(min_length=1, max_length=128)
    node_type: str
    record_kind: Literal["HISTORICAL_CONTRIBUTION", "CURRENT_PROFICIENCY", "GENERAL"] = "GENERAL"
    status: str = "ACTIVE"
    role_label: str = Field(default="EVIDENCE", max_length=64)
    property_name: str = Field(default="competency", max_length=64)
    proficiency_level: Literal["L1", "L2", "L3", "L4", "L5"] | None = None
    currency_state: str = "CURRENCY_UNKNOWN"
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
    coi_cleared: bool = False
    has_verified_evidence: bool = False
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
    model_config = ConfigDict(extra="forbid")
    idempotency_key: str = Field(min_length=1, max_length=128)
    payload: dict[str, Any] = Field(default_factory=dict)
    consent_active: bool = False
    revocation_active: bool = False
    g1_g8_admitted: bool = False
    contains_minor_data: bool | None = None
    dual_control_approvals: int = Field(default=0, ge=0)
    coi_cleared: bool = False


def register_engines_routes(app: FastAPI, principal_dep: Callable[..., Any], role_check_fn: Callable[..., Any]) -> None:
    @app.get("/api/engines/status", tags=["engines"])
    def engines_status(u=Depends(principal_dep)):
        with connection() as c:
            tid = u["tenant_id"]
            counts = {
                "ucev_nodes": c.execute("SELECT COUNT(*) FROM ucev_cacg_nodes WHERE tenant_id=?", (tid,)).fetchone()[0],
                "ucev_open_contradictions": c.execute(
                    "SELECT COUNT(*) FROM ucev_contradictions WHERE tenant_id=? AND status='OPEN'", (tid,)
                ).fetchone()[0],
                "care_plans": c.execute("SELECT COUNT(*) FROM care_plans WHERE tenant_id=?", (tid,)).fetchone()[0],
                "fair_evaluations": c.execute("SELECT COUNT(*) FROM fair_evaluations WHERE tenant_id=?", (tid,)).fetchone()[0],
                "rise_facilities": c.execute("SELECT COUNT(*) FROM rise_facilities WHERE tenant_id=?", (tid,)).fetchone()[0],
                "rise_reservations": c.execute("SELECT COUNT(*) FROM rise_reservations WHERE tenant_id=?", (tid,)).fetchone()[0],
                "handoff_events": c.execute("SELECT COUNT(*) FROM engine_handoff_events WHERE tenant_id=?", (tid,)).fetchone()[0],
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
        try:
            # Validate via domain dataclasses
            trust = ucev.TrustVector(**body.trust)
            u6 = ucev.UncertaintyVector6D(**body.uncertainty_6d)
            node = ucev.CACGNode(
                node_id=body.node_key,
                node_type=body.node_type.upper(),
                status=body.status.upper(),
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
                cur = c.execute(
                    "INSERT INTO ucev_cacg_nodes "
                    "(tenant_id, user_id, node_key, node_type, record_kind, status, role_label, property_name, "
                    "proficiency_level, currency_state, trust_json, uncertainty_6d_json, metadata_json, created_by, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        u["tenant_id"], u["id"], node.node_id, node.node_type, body.record_kind, node.status,
                        node.role, node.property_name, body.proficiency_level, body.currency_state.upper(),
                        json.dumps(trust.to_dict()), json.dumps(u6.to_dict()), json.dumps(body.metadata),
                        u["id"], now,
                    ),
                )
                nid = cur.lastrowid
                log_event(c, u["tenant_id"], u["id"], "ucev.node_created", {"node_id": nid, "node_key": node.node_id})
        except Exception as exc:
            if _is_unique_error(exc):
                raise HTTPException(409, f"UCEV node_key '{body.node_key}' already exists in tenant.")
            raise
        return {"id": nid, "node_key": node.node_id, "record_kind": body.record_kind, "trust": trust.to_dict(), "uncertainty_6d": u6.to_dict()}

    @app.get("/api/engines/ucev/nodes", tags=["engines"])
    def ucev_list_nodes(u=Depends(principal_dep)):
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
        with connection() as c:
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
        with connection() as c:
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
        try:
            ucev.authorize_human_resolution(
                actor_role=u["role"],
                coi_cleared=body.coi_cleared,
                has_verified_evidence=body.has_verified_evidence,
                is_reinstatement=body.is_reinstatement,
            )
        except EngineError as exc:
            raise _err_to_http(exc)
        with connection() as c:
            row = c.execute(
                "SELECT id, status, version FROM ucev_contradictions WHERE id=? AND tenant_id=?",
                (contradiction_id, u["tenant_id"]),
            ).fetchone()
            if not row:
                raise HTTPException(404, "Contradiction not found.")
            if int(row["version"]) != body.expected_version:
                raise HTTPException(409, f"Stale version: expected {body.expected_version}, current {row['version']}.")
            now = utc_now()
            c.execute(
                "UPDATE ucev_contradictions SET status=?, resolution_note=?, resolved_by=?, resolved_at=?, version=version+1 "
                "WHERE id=? AND tenant_id=? AND version=?",
                (body.status, body.resolution_note, u["id"], now, contradiction_id, u["tenant_id"], body.expected_version),
            )
            log_event(c, u["tenant_id"], u["id"], "ucev.contradiction_resolved", {"contradiction_id": contradiction_id, "status": body.status})
        return {"id": contradiction_id, "status": body.status, "version": body.expected_version + 1, "resolved_at": now}

    # ==================== CARE ====================
    @app.post("/api/engines/care/plan", tags=["engines"])
    def care_create_plan(body: CarePlanIn, u=Depends(principal_dep)):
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
        with connection() as c:
            row = c.execute(
                "SELECT id, user_id FROM care_plans WHERE id=? AND tenant_id=?",
                (plan_id, u["tenant_id"]),
            ).fetchone()
            if not row:
                raise HTTPException(404, "CARE plan not found.")
            if u["role"] == "student" and int(row["user_id"]) != int(u["id"]):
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
        disp_status = p["disposition"]["status"]
        with connection() as c:
            cur = c.execute(
                "INSERT INTO fair_evaluations "
                "(tenant_id, user_id, actor_id, opportunity_id, disposition_status, blind_mode, "
                "engine_version, input_digest_sha256, output_digest_sha256, matrix_json, payload_json, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    u["tenant_id"], target_uid, u["id"], body.opportunity_id, disp_status,
                    1 if body.blind_mode else 0, env["engine_version"],
                    env["input_digest_sha256"], env["output_digest_sha256"],
                    json.dumps(p["requirement_evaluation"]["matrix"]),
                    json.dumps(p), utc_now(),
                ),
            )
            eid = cur.lastrowid
            log_event(c, u["tenant_id"], u["id"], "fair.evaluation_recorded", {"evaluation_id": eid, "disposition": disp_status})
        return {"evaluation_id": eid, **env, "selective_disclosure": disclosure}

    @app.get("/api/engines/fair/evaluations", tags=["engines"])
    def fair_list_evaluations(u=Depends(principal_dep)):
        with connection() as c:
            if u["role"] == "student":
                rows = c.execute(
                    "SELECT * FROM fair_evaluations WHERE tenant_id=? AND user_id=? ORDER BY id DESC LIMIT 50",
                    (u["tenant_id"], u["id"]),
                ).fetchall()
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
                    "VALUES (?, ?, ?, ?, ?, ?, ?, 'AVAILABLE', 0, 1, ?, ?)",
                    (
                        u["tenant_id"], body.facility_code.strip(), body.name.strip(), body.cluster_region.strip(),
                        body.partner_name.strip(), body.partner_vetting_status, body.capacity, u["id"], utc_now(),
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
        with connection() as c:
            rows = c.execute(
                "SELECT * FROM rise_facilities WHERE tenant_id=? ORDER BY id DESC LIMIT 100",
                (u["tenant_id"],),
            ).fetchall()
        return {"facilities": [as_dict(r) for r in rows]}

    @app.post("/api/engines/rise/facilities/{facility_id}/availability", tags=["engines"])
    def rise_update_availability(facility_id: int, body: RiseAvailabilityIn, u=Depends(principal_dep)):
        with connection() as c:
            row = c.execute(
                "SELECT * FROM rise_facilities WHERE id=? AND tenant_id=?",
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
            reporter_id = u["id"] if nxt.get("protective_hold_triggered") else (None if not nxt["safety_hold_active"] else fac.get("safety_hold_reporter_id"))
            cur = c.execute(
                "UPDATE rise_facilities SET availability_state=?, safety_hold_active=?, safety_hold_reporter_id=?, "
                "unavailable_reason=?, version=? WHERE id=? AND tenant_id=? AND version=?",
                (
                    nxt["availability_state"],
                    1 if nxt["safety_hold_active"] else 0,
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
            log_event(c, u["tenant_id"], u["id"], "rise.facility_availability_updated", {"facility_id": facility_id, **nxt})
        return {"facility_id": facility_id, **nxt}

    @app.post("/api/engines/rise/facilities/{facility_id}/capacity", tags=["engines"])
    def rise_update_capacity(facility_id: int, body: RiseCapacityIn, u=Depends(principal_dep)):
        role_check_fn(u, "officer", "college_admin")
        with connection() as c:
            row = c.execute(
                "SELECT * FROM rise_facilities WHERE id=? AND tenant_id=?",
                (facility_id, u["tenant_id"]),
            ).fetchone()
            if not row:
                raise HTTPException(404, "Facility not found.")
            fac = as_dict(row)
            res_rows = [
                as_dict(r)
                for r in c.execute(
                    "SELECT * FROM rise_reservations WHERE facility_id=? AND tenant_id=?",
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
                        json.dumps(item), json.dumps(item), now,
                    ),
                )
            log_event(c, u["tenant_id"], u["id"], "rise.capacity_reconciled", rec)
        return rec

    @app.post("/api/engines/rise/reservations", tags=["engines"])
    def rise_create_reservation(body: RiseReservationIn, u=Depends(principal_dep)):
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

        with connection() as c:
            existing = c.execute(
                "SELECT * FROM rise_reservations WHERE tenant_id=? AND idempotency_digest=?",
                (u["tenant_id"], digest),
            ).fetchone()
            if existing:
                return {"idempotent_replay": True, "reservation": as_dict(existing)}

            frow = c.execute(
                "SELECT * FROM rise_facilities WHERE id=? AND tenant_id=?",
                (body.facility_id, u["tenant_id"]),
            ).fetchone()
            if not frow:
                raise HTTPException(404, "Facility not found.")
            fac = as_dict(frow)
            res_rows = [
                as_dict(r)
                for r in c.execute(
                    "SELECT * FROM rise_reservations WHERE facility_id=? AND tenant_id=?",
                    (body.facility_id, u["tenant_id"]),
                ).fetchall()
            ]
            try:
                check = rise.check_facility_bookable(
                    facility=fac,
                    reservations=res_rows,
                    start_utc=body.start_utc,
                    end_utc=body.end_utc,
                    seats=body.seats,
                    paid_priority_requested=body.paid_priority_requested,
                )
            except EngineError as exc:
                raise _err_to_http(exc)

            now_dt = datetime.now(timezone.utc)
            now = now_dt.isoformat(timespec="seconds")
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
        return {"idempotent_replay": False, "reservation_id": rid, "status": "HELD", "expires_at_utc": exp, "version": 1, "capacity_check": check}

    @app.get("/api/engines/rise/reservations", tags=["engines"])
    def rise_list_reservations(u=Depends(principal_dep)):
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
        with connection() as c:
            row = c.execute(
                "SELECT * FROM rise_reservations WHERE id=? AND tenant_id=?",
                (reservation_id, u["tenant_id"]),
            ).fetchone()
            if not row:
                raise HTTPException(404, "Reservation not found.")
            res = as_dict(row)
            if u["role"] == "student" and int(res["learner_id"]) != int(u["id"]):
                raise HTTPException(403, "Cannot transition another learner's reservation.")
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
                        json.dumps(proj), json.dumps(proj), now,
                    ),
                )
            log_event(c, u["tenant_id"], u["id"], "rise.reservation_transitioned", {"reservation_id": reservation_id, **nxt})
        return {"reservation_id": reservation_id, **nxt}

    @app.post("/api/engines/rise/reservations/{reservation_id}/execution-proof", tags=["engines"])
    def rise_submit_execution_proof(reservation_id: int, body: RiseExecutionProofIn, u=Depends(principal_dep)):
        with connection() as c:
            row = c.execute(
                "SELECT * FROM rise_reservations WHERE id=? AND tenant_id=?",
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
            pid = cur.lastrowid
            c.execute(
                "UPDATE rise_reservations SET status='CONSUMED', version=version+1, updated_at=? WHERE id=? AND tenant_id=?",
                (now, reservation_id, u["tenant_id"]),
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
        return {"proof_id": pid, **env}

    # ==================== CROSS-ENGINE HANDOFFS (HO-01..HO-12) ====================
    @app.post("/api/engines/handoffs/{handoff_id}", tags=["engines"])
    def execute_engine_handoff(handoff_id: str, body: HandoffIn, u=Depends(principal_dep)):
        try:
            rec = integration.execute_handoff(
                handoff_id=handoff_id,
                tenant_id=u["tenant_id"],
                actor_id=u["id"],
                actor_role=u["role"],
                idempotency_key=body.idempotency_key,
                payload=body.payload,
                consent_active=body.consent_active,
                revocation_active=body.revocation_active,
                g1_g8_admitted=body.g1_g8_admitted,
                contains_minor_data=body.contains_minor_data,
                dual_control_approvals=body.dual_control_approvals,
                coi_cleared=body.coi_cleared,
            )
        except EngineError as exc:
            log_security_failure(
                tenant_id=u["tenant_id"],
                actor_id=u["id"],
                operation=f"handoff.{handoff_id.lower()}",
                failure_code=exc.code,
                http_status=exc.http_status,
                detail=str(exc),
            )
            raise _err_to_http(exc)

        with connection() as c:
            cur = c.execute(
                "INSERT INTO engine_handoff_events "
                "(tenant_id, actor_id, handoff_id, contract_version, idempotency_key, status, payload_digest_sha256, projection_json, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    u["tenant_id"], u["id"], rec["handoff_id"], rec["contract_version"],
                    rec["idempotency_key"], rec["status"], rec["payload_digest_sha256"],
                    json.dumps(rec.get("sanitized_projection", {})), rec["executed_at_utc"],
                ),
            )
            eid = cur.lastrowid
        return {"event_id": eid, **rec}

    @app.get("/api/engines/handoffs", tags=["engines"])
    def list_engine_handoffs(u=Depends(principal_dep)):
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
