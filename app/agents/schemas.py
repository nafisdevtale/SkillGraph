"""Closed Pydantic I/O schemas for the shared local AI runtime and A0-A7 (IV-06 v1.1 / IV-07 v2.1).

Every schema enforces ConfigDict(extra="forbid") so unexpected fields fail closed.
Every agent output explicitly declares advisory_only=True, human_approval_required=True,
and authoritative_write_performed=False.
"""
from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

AgentId = Literal["A0", "A1", "A2", "A3", "A4", "A5", "A6", "A7"]

PrincipalRoleIV06 = Literal[
    "LEARNER",
    "FACILITATOR",
    "ASSESSOR",
    "INSTITUTION_ADMIN",
    "EMPLOYER_REP",
    "RESEARCHER",
    "GOV_OFFICER",
    "SAFETY_CLEARANCE_AUTHORITY",
]

CSM26State = Literal[
    "INVOCATION_REQUESTED",
    "POLICY_AND_BUDGET_CHECKED",
    "QUEUED_LOCAL_INFERENCE",
    "INFERENCE_EXECUTING",
    "SCHEMA_AND_PROVENANCE_VALIDATING",
    "ADVISORY_OUTPUT_DELIVERED",
    "ABSTAINED_LOW_CONFIDENCE",
    "REJECTED_SCHEMA_OR_POLICY_VIOLATION",
    "TIMED_OUT_OR_CANCELLED",
    "UNAVAILABLE_DETERMINISTIC_FALLBACK_ACTIVE",
    "STALE_SUPERSEDED",
]

# Mapping from SkillGraph application roles to IV-06 canonical principal roles
APP_ROLE_TO_IV06: dict[str, PrincipalRoleIV06] = {
    "student": "LEARNER",
    "reviewer": "ASSESSOR",
    "officer": "FACILITATOR",
    "college_admin": "INSTITUTION_ADMIN",
    "recruiter": "EMPLOYER_REP",
}


class ClosedModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class EvidenceCitation(ClosedModel):
    projection_snapshot_id: str = Field(min_length=1, max_length=128)
    source_record_version: int = Field(ge=1)
    source_digest_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    span_ref: str = Field(min_length=1, max_length=128)


class TrustedBrokerExecutionContext(ClosedModel):
    broker_ticket_id: str = Field(min_length=1, max_length=128)
    subject_pseudonym_or_scope: str = Field(min_length=1, max_length=128)
    tenant_uuid: str = Field(min_length=1, max_length=64)
    session_epoch: int = Field(ge=1)
    policy_version_id: str = Field(min_length=1, max_length=128)
    consent_grant_id: str | None = Field(default=None, max_length=128)
    projection_snapshot_id: str = Field(min_length=1, max_length=128)
    source_manifest_digests: list[str] = Field(default_factory=list)
    expires_at_utc: str = Field(min_length=1, max_length=64)
    origin_service: str = Field(min_length=1, max_length=64)
    correlation_id: str = Field(min_length=1, max_length=128)


class BaseAdvisoryOutput(ClosedModel):
    advisory_only: Literal[True] = True
    human_approval_required: Literal[True] = True
    authoritative_write_performed: Literal[False] = False
    csm26_state: CSM26State
    fallback_used: bool = True
    summary: str = Field(min_length=1, max_length=2000)
    citations: list[EvidenceCitation] = Field(default_factory=list)


# --- A0: Central Orchestrator ---
class A0Input(ClosedModel):
    intent_text: str = Field(min_length=1, max_length=1000)
    requested_agent: AgentId | None = None
    depth: int = Field(default=0, ge=0, le=2)
    fan_out: int = Field(default=1, ge=1, le=3)


class A0Output(BaseAdvisoryOutput):
    routed_agent: Literal["A0", "A1", "A2", "A3", "A4", "A5", "A6"] | None = None
    suggested_purpose: str | None = None
    blocked_reason: str | None = None
    quota_remaining: int = Field(ge=0)


# --- A1: Evidence Ingestion ---
class A1Input(ClosedModel):
    artifact_title: str = Field(min_length=1, max_length=256)
    artifact_kind: Literal["repository", "document", "certificate", "project", "other"] = "other"
    extracted_text: str = Field(default="", max_length=8000)
    artifact_sha256: str = Field(default="0" * 64, pattern=r"^[0-9a-f]{64}$")


class A1Output(BaseAdvisoryOutput):
    suggested_metadata: dict[str, Any] = Field(default_factory=dict)
    candidate_cacg_edges: list[dict[str, str]] = Field(default_factory=list)
    identity_merge_performed: Literal[False] = False
    attribution_approved: Literal[False] = False


# --- A2: Skill Verification ---
class A2Input(ClosedModel):
    competency_id: str = Field(min_length=1, max_length=128)
    rubric_label: str = Field(default="BARS-default", max_length=128)
    uncertainty_6d: dict[str, float] = Field(default_factory=dict)


class A2Output(BaseAdvisoryOutput):
    clarification_points: list[str] = Field(default_factory=list)
    suggested_micro_probes: list[str] = Field(default_factory=list)
    authoritative_grade_assigned: Literal[False] = False
    credential_signed: Literal[False] = False


# --- A3: Industry Intelligence ---
class A3Input(ClosedModel):
    query_skill: str = Field(min_length=1, max_length=128)
    channel: Literal["CH-1", "CH-2", "CH-3", "CH-4", "CH-5", "CH-6", "CH-7"] = "CH-1"


class A3Output(BaseAdvisoryOutput):
    crosswalk_suggestions: list[dict[str, str]] = Field(default_factory=list)
    data_status: Literal["SYNTHETIC_COLD_START_NOT_AUTHORITATIVE", "VERSIONED_SOURCE_LINKED"] = (
        "SYNTHETIC_COLD_START_NOT_AUTHORITATIVE"
    )
    labour_forecast_fabricated: Literal[False] = False


# --- A4: Gap-Bridging ---
class A4Input(ClosedModel):
    competency_id: str = Field(min_length=1, max_length=128)
    scaffold_stage: Literal[
        "WORKED_EXAMPLE", "GUIDED_COMPLETION", "INDEPENDENT_BUILD", "PERTURBED_TRANSFER"
    ] = "GUIDED_COMPLETION"
    assistance_level: Literal["L5", "L4", "L3", "L2", "L1", "L0"] = "L3"
    learner_attempt_summary: str = Field(default="", max_length=2000)
    resource_confirmed: bool = False


class A4Output(BaseAdvisoryOutput):
    socratic_prompts: list[str] = Field(default_factory=list)
    constraint_notes: list[str] = Field(default_factory=list)
    unconfirmed_resource_promised: Literal[False] = False
    direct_answer_spoonfed: Literal[False] = False


# --- A5: Mock Drive ---
class A5Input(ClosedModel):
    role_title: str = Field(min_length=1, max_length=200)
    topic: str = Field(min_length=1, max_length=200)
    learner_response: str = Field(default="", max_length=4000)


class A5Output(BaseAdvisoryOutput):
    follow_up_question: str = Field(min_length=1, max_length=1000)
    formative_feedback_points: list[str] = Field(default_factory=list)
    formative_only: Literal[True] = True
    summative_screening_leakage: Literal[False] = False


# --- A6: Placement Orchestration ---
class A6Input(ClosedModel):
    opportunity_id: str = Field(min_length=1, max_length=128)
    fair_state_counts: dict[str, int] = Field(default_factory=dict)
    disposition_status: str = Field(default="UNKNOWN", max_length=64)


class A6Output(BaseAdvisoryOutput):
    checklist_items: list[str] = Field(default_factory=list)
    plain_language_notice: str = Field(min_length=1, max_length=2000)
    proxy_filtering_applied: Literal[False] = False
    hiring_decision_made: Literal[False] = False


# --- A7: Predictive Analytics (CONTRACTS ONLY — MANDATORILY_DISABLED) ---
class A7Input(ClosedModel):
    aggregate_view: Literal[
        "zone_e_research.vw_a7_model_cards_summary",
        "zone_e_research.vw_a7_dif_drift_aggregates",
        "zone_e_research.vw_a7_ope_ess_aggregates",
    ]
    cohort_size: int = Field(ge=0)


class A7Output(BaseAdvisoryOutput):
    model_promoted: Literal[False] = False
    threshold_altered: Literal[False] = False
    appeal_closed: Literal[False] = False
    activation_status: Literal["MANDATORILY_DISABLED"] = "MANDATORILY_DISABLED"


AGENT_INPUT_SCHEMAS: dict[str, type[ClosedModel]] = {
    "A0": A0Input,
    "A1": A1Input,
    "A2": A2Input,
    "A3": A3Input,
    "A4": A4Input,
    "A5": A5Input,
    "A6": A6Input,
    "A7": A7Input,
}

AGENT_OUTPUT_SCHEMAS: dict[str, type[BaseAdvisoryOutput]] = {
    "A0": A0Output,
    "A1": A1Output,
    "A2": A2Output,
    "A3": A3Output,
    "A4": A4Output,
    "A5": A5Output,
    "A6": A6Output,
    "A7": A7Output,
}
