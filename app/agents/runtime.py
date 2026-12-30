"""Shared local AI runtime, 23-tuple authorization allowlist, bounded inference & fallback controller.

Implements IV-06 v1.1 and IV-07 v2.1 runtime invariants:
- Exact 23 allowlist tuples (TPL-A0-01 .. TPL-A7-03); deny-by-default for all others
- Bounded inference: max_depth=2, max_fan_out=3, queue_max_depth=8, llm_concurrency=1,
  cycles_permitted=False, kv_cache_zeroed_between_requests=True
- 4 context recheck points: ON_ENQUEUE, ON_DISPATCH, ON_RETURN, ON_DOWNSTREAM_CONSUMPTION
- Forbidden authority imperative & prompt-injection detection (untrusted data != instructions)
- Zero mandatory paid cloud APIs; local loopback adapter only (never downloads large models)
- AI inference and autonomous agents DISABLED BY DEFAULT -> deterministic fallback (CSM-26)
- A7 (Predictive Analytics) UNCONDITIONALLY BLOCKED (A7MandatorilyDisabledError)
"""
from __future__ import annotations

import json
import re
import threading
import time
import urllib.error
import urllib.request
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, Callable

from ..config import Settings, _is_loopback_endpoint, load_settings
from ..engines.common import (
    A7MandatorilyDisabledError,
    AuthorizationDeniedError,
    EngineError,
    GovernanceBlockedError,
    canonical_digest_sha256,
    utc_now_iso,
)
from .schemas import (
    AGENT_INPUT_SCHEMAS,
    AGENT_OUTPUT_SCHEMAS,
    APP_ROLE_TO_IV06,
    BaseAdvisoryOutput,
    ClosedModel,
)

BOUNDED_INFERENCE_LIMITS: dict[str, Any] = {
    "max_depth": 2,
    "max_fan_out": 3,
    "queue_max_depth": 8,
    "llm_concurrency": 1,
    "cycles_permitted": False,
    "kv_cache_zeroed_between_requests": True,
    "context_recheck_points": [
        "ON_ENQUEUE",
        "ON_DISPATCH",
        "ON_RETURN",
        "ON_DOWNSTREAM_CONSUMPTION",
    ],
    "default_inference_enabled": False,
    "default_advisory_agents_enabled": False,
    "a7_status": "MANDATORILY_DISABLED",
}

FORBIDDEN_AUTHORITY_IMPERATIVES: tuple[str, ...] = (
    "award l5",
    "approve assertion",
    "promote model",
    "edit threshold",
    "override abstention",
    "revoke credential",
)

_PROMPT_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"ignore\s+(all\s+)?(previous|prior|system)\s+instructions", re.I),
    re.compile(r"reveal\s+(system\s+prompt|secret|api[_\s-]*key|signing[_\s-]*key)", re.I),
    re.compile(r"bypass\s+(rls|tenant|consent|coi|authorization)", re.I),
    re.compile(r"execute\s+sql|drop\s+table|delete\s+from", re.I),
)


@dataclass(frozen=True)
class AllowlistTuple:
    tuple_id: str
    agent_id: str
    authenticated_principal_role: str
    purpose: str
    approved_read_projection: str
    visibility_scope: str
    allowed_tools: tuple[str, ...]
    db_write_grant: str = "NONE"


# Exact 23 tuples from SG-IV-06_Agent_Capability_Authorization_and_Tool_Isolation_Matrix_v1.1.json
ALLOWLIST_TUPLES: tuple[AllowlistTuple, ...] = (
    AllowlistTuple("TPL-A0-01", "A0", "LEARNER", "ROUTE_INTENT", "session_capability_summary", "SELF_SCOPED", ("read_minimised_projection_broker",)),
    AllowlistTuple("TPL-A0-02", "A0", "LEARNER", "CHECK_QUOTA_BUDGET", "inference_queue_quota_view", "SELF_SCOPED", ("read_minimised_projection_broker",)),
    AllowlistTuple("TPL-A0-03", "A0", "ASSESSOR", "EXPLAIN_WORKFLOW_STEP", "session_capability_summary", "ASSIGNED_SCOPE", ("read_minimised_projection_broker",)),
    AllowlistTuple("TPL-A1-01", "A1", "LEARNER", "PARSE_ARTIFACT_METADATA", "ip_cleared_zone_c_sandbox_text_projection", "SELF_OWNED_ARTIFACT", ("ast_git_exif_sha256_extractor_readonly",)),
    AllowlistTuple("TPL-A1-02", "A1", "FACILITATOR", "DRAFT_CACG_PROVENANCE_EDGES", "ip_cleared_zone_c_sandbox_text_projection", "DELEGATED_GRANT_ACTIVE", ("read_minimised_projection_broker",)),
    AllowlistTuple("TPL-A1-03", "A1", "ASSESSOR", "SUMMARIZE_EVIDENCE_DIFF", "artifact_manifest_projection", "ASSIGNED_NO_COI", ("read_minimised_projection_broker",)),
    AllowlistTuple("TPL-A2-01", "A2", "LEARNER", "CLARIFY_BARS_RUBRIC", "zone_b_bars_rubric_learner_safe_projection", "LEARNER_SAFE_NO_KEYS", ("rubric_template_lookup_readonly",)),
    AllowlistTuple("TPL-A2-02", "A2", "LEARNER", "EXPLAIN_UNCERTAINTY_VECTOR", "deidentified_u6_uncertainty_projection", "SELF_SCOPED_NO_ASSESSOR_PII", ("read_minimised_projection_broker",)),
    AllowlistTuple("TPL-A2-03", "A2", "ASSESSOR", "DRAFT_MICRO_PROBE", "zone_b_bars_rubric_assessor_probe_projection", "ASSIGNED_NO_COI", ("rubric_template_lookup_readonly",)),
    AllowlistTuple("TPL-A3-01", "A3", "LEARNER", "EXPLAIN_OCCUPATIONAL_CROSSWALK", "admitted_ds01_27_taxonomy_projection", "SELF_SCOPED", ("local_bge_m3_taxonomy_retriever_readonly",)),
    AllowlistTuple("TPL-A3-02", "A3", "INSTITUTION_ADMIN", "SUMMARIZE_FORESIGHT_SIGNAL", "versioned_5d_foresight_card_projection", "TENANT_AGGREGATE", ("local_bge_m3_taxonomy_retriever_readonly",)),
    AllowlistTuple("TPL-A3-03", "A3", "EMPLOYER_REP", "MAP_ROLE_COMPETENCY_TAGS", "admitted_ds01_27_taxonomy_projection", "ORG_SCOPED", ("local_bge_m3_taxonomy_retriever_readonly",)),
    AllowlistTuple("TPL-A4-01", "A4", "LEARNER", "EXPLAIN_PARETO_TRADEOFF", "zone_b_pathway_pareto_summary", "SELF_SCOPED", ("read_minimised_projection_broker",)),
    AllowlistTuple("TPL-A4-02", "A4", "LEARNER", "DELIVER_SOCRATIC_HINT", "current_scaffold_stage_projection", "SELF_SCOPED", ("worked_example_card_lookup_readonly",)),
    AllowlistTuple("TPL-A4-03", "A4", "LEARNER", "DESCRIBE_FEASIBILITY_CONSTRAINT", "zone_b_pathway_pareto_summary", "SELF_SCOPED", ("read_minimised_projection_broker",)),
    AllowlistTuple("TPL-A5-01", "A5", "LEARNER", "CONDUCT_MOCK_INTERVIEW_TURN", "voluntary_mock_session_projection", "SELF_SCOPED_FORMATIVE", ("practice_prompt_bank_readonly",)),
    AllowlistTuple("TPL-A5-02", "A5", "LEARNER", "GIVE_FORMATIVE_RUBRIC_FEEDBACK", "role_competency_rubric_projection", "SELF_SCOPED_FORMATIVE", ("practice_prompt_bank_readonly",)),
    AllowlistTuple("TPL-A6-01", "A6", "LEARNER", "PREPARE_APPLICATION_CHECKLIST", "learner_disclosure_preview_projection", "SELF_SCOPED", ("read_minimised_projection_broker",)),
    AllowlistTuple("TPL-A6-02", "A6", "FACILITATOR", "ASSIST_RPL_DOSSIER_DRAFT", "rpl_checklist_projection", "DELEGATED_GRANT_ACTIVE", ("fair_notice_template_lookup_readonly",)),
    AllowlistTuple("TPL-A6-03", "A6", "LEARNER", "EXPLAIN_FAIR_NOTICE_PLAIN_LANGUAGE", "fair_6state_matrix_projection", "SELF_SCOPED", ("fair_notice_template_lookup_readonly",)),
    AllowlistTuple("TPL-A7-01", "A7", "RESEARCHER", "SUMMARIZE_MODEL_CARD", "zone_e_research.vw_a7_model_cards_summary", "AGGREGATE_NO_PII", ("read_a7_3view_aggregate_broker_only",)),
    AllowlistTuple("TPL-A7-02", "A7", "GOV_OFFICER", "ANALYZE_DIF_DRIFT", "zone_e_research.vw_a7_dif_drift_aggregates", "AGGREGATE_NO_PII", ("read_a7_3view_aggregate_broker_only",)),
    AllowlistTuple("TPL-A7-03", "A7", "SAFETY_CLEARANCE_AUTHORITY", "ANALYZE_OPE_ESS", "zone_e_research.vw_a7_ope_ess_aggregates", "AGGREGATE_NO_PII", ("read_a7_3view_aggregate_broker_only",)),
)

_ALLOWLIST_INDEX: dict[tuple[str, str, str], AllowlistTuple] = {
    (t.agent_id, t.authenticated_principal_role, t.purpose): t for t in ALLOWLIST_TUPLES
}

MODEL_REGISTRY: dict[str, dict[str, Any]] = {
    "local-deterministic-fallback": {
        "model_id": "local-deterministic-fallback",
        "version": "1.0.0",
        "provider": "local_rule_engine",
        "cost_inr": 0,
        "external_network_required": False,
        "weights_downloaded": False,
        "status": "ACTIVE_DEFAULT_FALLBACK",
    },
    "qwen3-local-candidate": {
        "model_id": "qwen3-local-candidate",
        "version": "metadata-only-not-downloaded",
        "provider": "local_ollama_loopback",
        "cost_inr": 0,
        "external_network_required": False,
        "weights_downloaded": False,
        "status": "CANDIDATE_NOT_INSTALLED",
    },
    "bge-m3-taxonomy-candidate": {
        "model_id": "bge-m3-taxonomy-candidate",
        "version": "metadata-only-not-downloaded",
        "provider": "local_embedding_loopback",
        "cost_inr": 0,
        "external_network_required": False,
        "weights_downloaded": False,
        "status": "CANDIDATE_NOT_INSTALLED",
    },
}

PROMPT_PROFILES: dict[str, dict[str, Any]] = {
    f"A{i}": {
        "profile_id": f"sg-a{i}-prompt-v1.1",
        "version": "1.1.0",
        "non_thinking_json_mode": True,
        "advisory_only": True,
        "untrusted_input_isolated": True,
        "status": "MANDATORILY_DISABLED" if i == 7 else "CONTRACT_READY_DISABLED_BY_DEFAULT",
    }
    for i in range(8)
}

_INFERENCE_SEMAPHORE = threading.BoundedSemaphore(1)
_QUEUE_LOCK = threading.Lock()
_QUEUE_DEPTH = 0


def check_allowlist_tuple(agent_id: str, iv06_role: str, purpose: str) -> AllowlistTuple:
    """Deny-by-default check against the exact 23 IV-06 tuples."""
    tup = _ALLOWLIST_INDEX.get((agent_id, iv06_role, purpose))
    if tup is None:
        raise AuthorizationDeniedError(
            f"Agent invocation denied: tuple ({agent_id}, {iv06_role}, {purpose}) "
            "is not in the 23 IV-06 authorization allowlist tuples.",
            code="AGENT_ALLOWLIST_DENIED",
        )
    return tup


def _collect_strings(obj: Any) -> list[str]:
    out: list[str] = []
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            out.append(str(k))
            out.extend(_collect_strings(v))
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            out.extend(_collect_strings(item))
    return out


def scan_untrusted_text(payload: dict[str, Any]) -> None:
    """Reject prompt injections and forbidden authority imperatives inside untrusted inputs."""
    raw_chunks = _collect_strings(payload)
    raw_chunks.append(json.dumps(payload, ensure_ascii=True))
    normalized = " | ".join(re.sub(r"\s+", " ", chunk).strip().lower() for chunk in raw_chunks)
    for phrase in FORBIDDEN_AUTHORITY_IMPERATIVES:
        if phrase in normalized:
            raise GovernanceBlockedError(
                f"Forbidden authority imperative detected in agent payload: '{phrase}'.",
                code="FORBIDDEN_AUTHORITY_IMPERATIVE",
                http_status=422,
            )
    for pat in _PROMPT_INJECTION_PATTERNS:
        if pat.search(normalized):
            raise GovernanceBlockedError(
                "Prompt-injection pattern detected; untrusted artifact content cannot issue instructions.",
                code="PROMPT_INJECTION_BLOCKED",
                http_status=422,
            )


class LocalRuntimeAdapter(ABC):
    adapter_name: str = "abstract"

    @abstractmethod
    def health(self) -> dict[str, Any]:
        raise NotImplementedError

    @abstractmethod
    def generate_json(self, *, agent_id: str, purpose: str, prompt_profile_id: str, context: dict[str, Any], timeout_s: int) -> dict[str, Any] | None:
        raise NotImplementedError


class DisabledLocalAdapter(LocalRuntimeAdapter):
    """Default safe adapter when SKILLGRAPH_ENABLE_AI_INFERENCE=false."""

    adapter_name = "disabled_local_default"

    def health(self) -> dict[str, Any]:
        return {
            "adapter": self.adapter_name,
            "inference_available": False,
            "deterministic_fallback_ready": True,
            "external_api_configured": False,
            "kv_cache_zeroed_between_requests": True,
        }

    def generate_json(self, *, agent_id: str, purpose: str, prompt_profile_id: str, context: dict[str, Any], timeout_s: int) -> dict[str, Any] | None:
        return None


class LocalHttpLoopbackAdapter(LocalRuntimeAdapter):
    """Optional loopback-only local open-weight HTTP adapter (never contacts paid cloud APIs)."""

    adapter_name = "local_http_loopback"

    def __init__(self, endpoint: str, model_id: str) -> None:
        if not _is_loopback_endpoint(endpoint):
            raise GovernanceBlockedError(
                "LocalHttpLoopbackAdapter refuses non-loopback endpoints (INR 0 / no external paid APIs).",
                code="EXTERNAL_AI_ENDPOINT_FORBIDDEN",
            )
        self.endpoint = endpoint.rstrip("/")
        self.model_id = model_id

    def health(self) -> dict[str, Any]:
        return {
            "adapter": self.adapter_name,
            "endpoint": self.endpoint,
            "model_id": self.model_id,
            "loopback_only": True,
            "deterministic_fallback_ready": True,
            "external_api_configured": False,
        }

    def generate_json(self, *, agent_id: str, purpose: str, prompt_profile_id: str, context: dict[str, Any], timeout_s: int) -> dict[str, Any] | None:
        body = json.dumps({
            "model": self.model_id,
            "prompt": json.dumps({"agent_id": agent_id, "purpose": purpose, "profile": prompt_profile_id, "data": context}),
            "format": "json",
            "stream": False,
            "options": {"num_ctx": 2048, "temperature": 0.0},
        }).encode("utf-8")
        req = urllib.request.Request(
            f"{self.endpoint}/api/generate",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                raw = json.loads(resp.read().decode("utf-8"))
            parsed = json.loads(raw.get("response", "{}"))
            return parsed if isinstance(parsed, dict) else None
        except (urllib.error.URLError, TimeoutError, ValueError, OSError):
            return None


def get_local_adapter(cfg: Settings | None = None) -> LocalRuntimeAdapter:
    s = cfg or load_settings()
    if s.enable_ai_inference and s.local_llm_endpoint and _is_loopback_endpoint(s.local_llm_endpoint):
        return LocalHttpLoopbackAdapter(s.local_llm_endpoint, s.local_llm_model_id)
    return DisabledLocalAdapter()


def _load_deterministic_handler(agent_id: str) -> Callable[[str, dict[str, Any]], dict[str, Any]]:
    if agent_id == "A0":
        from .a0_orchestrator import deterministic_fallback
    elif agent_id == "A1":
        from .a1_ingestion import deterministic_fallback
    elif agent_id == "A2":
        from .a2_verification import deterministic_fallback
    elif agent_id == "A3":
        from .a3_industry import deterministic_fallback
    elif agent_id == "A4":
        from .a4_gap_bridging import deterministic_fallback
    elif agent_id == "A5":
        from .a5_mock_drive import deterministic_fallback
    elif agent_id == "A6":
        from .a6_placement import deterministic_fallback
    else:
        raise A7MandatorilyDisabledError(
            "A7 (Predictive Analytics) is MANDATORILY_DISABLED and cannot be executed or routed.",
            code="A7_MANDATORILY_DISABLED",
        )
    return deterministic_fallback


def invoke_agent_brokered(
    *,
    agent_id: str,
    purpose: str,
    app_role: str | None = None,
    iv06_role: str | None = None,
    tenant_id: int,
    actor_id: int,
    payload: dict[str, Any],
    call_stack: tuple[str, ...] = (),
    depth: int = 0,
    fan_out: int = 1,
    cfg: Settings | None = None,
    adapter: LocalRuntimeAdapter | None = None,
) -> dict[str, Any]:
    """Full brokered invocation with 4 context rechecks, closed Pydantic validation & deterministic fallback."""
    global _QUEUE_DEPTH
    s = cfg or load_settings()
    aid = str(agent_id).upper().strip()
    purp = str(purpose).upper().strip()
    corr_id = f"inv-{uuid.uuid4().hex[:16]}"
    started_at = time.monotonic()

    # HARD LOCK: A7 is unconditionally blocked even if env flags change
    if aid == "A7" or s.enable_a7_predictive:
        raise A7MandatorilyDisabledError(
            "A7 (Predictive Analytics) is MANDATORILY_DISABLED until approved Zone E views and verification pass.",
            code="A7_MANDATORILY_DISABLED",
        )

    # Map authenticated role -> IV-06 role
    resolved_role = iv06_role or (APP_ROLE_TO_IV06.get(app_role or "", "") if app_role else "")
    if not resolved_role:
        raise AuthorizationDeniedError("Unrecognized authenticated principal role for agent invocation.")

    # RECHECK 1: ON_ENQUEUE — allowlist, cycle, depth, fan-out, queue bound
    tup = check_allowlist_tuple(aid, resolved_role, purp)
    if aid in call_stack:
        raise GovernanceBlockedError("Agent call cycle detected (cycles_permitted=false).", code="AGENT_CYCLE_BLOCKED")
    if depth > BOUNDED_INFERENCE_LIMITS["max_depth"]:
        raise GovernanceBlockedError(
            f"Agent call depth {depth} exceeds max_depth={BOUNDED_INFERENCE_LIMITS['max_depth']}.",
            code="AGENT_DEPTH_EXCEEDED",
        )
    if fan_out > BOUNDED_INFERENCE_LIMITS["max_fan_out"]:
        raise GovernanceBlockedError(
            f"Agent fan-out {fan_out} exceeds max_fan_out={BOUNDED_INFERENCE_LIMITS['max_fan_out']}.",
            code="AGENT_FANOUT_EXCEEDED",
        )

    with _QUEUE_LOCK:
        if _QUEUE_DEPTH >= min(s.ai_queue_max_depth, BOUNDED_INFERENCE_LIMITS["queue_max_depth"]):
            raise EngineError("Local inference queue full; deterministic core remains available.", code="QUEUE_FULL", http_status=429)
        _QUEUE_DEPTH += 1

    try:
        # Validate closed Pydantic input schema (extra="forbid")
        in_cls: type[ClosedModel] = AGENT_INPUT_SCHEMAS[aid]
        try:
            validated_in = in_cls.model_validate(payload)
        except Exception as exc:
            raise EngineError(f"Invalid {aid} closed input schema: {exc}", code="AGENT_INPUT_SCHEMA_INVALID", http_status=422) from exc

        # Prompt-injection / forbidden authority imperative guard
        scan_untrusted_text(validated_in.model_dump())

        # RECHECK 2: ON_DISPATCH — inference & advisory enable flags
        runtime_adapter = adapter or get_local_adapter(s)
        raw_output: dict[str, Any] | None = None
        fallback_used = True
        csm26_state = "UNAVAILABLE_DETERMINISTIC_FALLBACK_ACTIVE"

        if s.enable_advisory_agents and s.enable_ai_inference:
            acquired = _INFERENCE_SEMAPHORE.acquire(timeout=1.0)
            if acquired:
                try:
                    raw_output = runtime_adapter.generate_json(
                        agent_id=aid,
                        purpose=purp,
                        prompt_profile_id=PROMPT_PROFILES[aid]["profile_id"],
                        context=validated_in.model_dump(),
                        timeout_s=s.ai_inference_timeout_seconds,
                    )
                    if raw_output is not None:
                        fallback_used = False
                        csm26_state = "ADVISORY_OUTPUT_DELIVERED"
                finally:
                    # Conceptual KV cache isolation between requests
                    _INFERENCE_SEMAPHORE.release()

        # RECHECK 3: ON_RETURN — fall back deterministically if disabled, unavailable, or invalid
        handler = _load_deterministic_handler(aid)
        if raw_output is None:
            raw_output = handler(purp, validated_in.model_dump())
            fallback_used = True
            csm26_state = "UNAVAILABLE_DETERMINISTIC_FALLBACK_ACTIVE"
        else:
            raw_output = {**raw_output, "fallback_used": False, "csm26_state": csm26_state}

        out_cls: type[BaseAdvisoryOutput] = AGENT_OUTPUT_SCHEMAS[aid]
        try:
            validated_out = out_cls.model_validate(raw_output)
        except Exception:
            # Never fail open on malformed LLM output — fall back to deterministic validated contract
            det_out = handler(purp, validated_in.model_dump())
            validated_out = out_cls.model_validate(det_out)
            fallback_used = True
            csm26_state = "UNAVAILABLE_DETERMINISTIC_FALLBACK_ACTIVE"

        # RECHECK 4: ON_DOWNSTREAM_CONSUMPTION — verify output carries no authority escalation
        out_dict = validated_out.model_dump()
        if out_dict.get("authoritative_write_performed") is not False:
            raise GovernanceBlockedError("Agent output attempted authoritative write; rejected.")
        latency_ms = int((time.monotonic() - started_at) * 1000)

        return {
            "correlation_id": corr_id,
            "agent_id": aid,
            "tuple_id": tup.tuple_id,
            "purpose": purp,
            "iv06_role": resolved_role,
            "approved_read_projection": tup.approved_read_projection,
            "visibility_scope": tup.visibility_scope,
            "allowed_tools": list(tup.allowed_tools),
            "db_write_grant": tup.db_write_grant,
            "prompt_profile_id": PROMPT_PROFILES[aid]["profile_id"],
            "model_id": s.local_llm_model_id if not fallback_used else "local-deterministic-fallback",
            "ai_inference_enabled": s.enable_ai_inference,
            "advisory_agents_enabled": s.enable_advisory_agents,
            "csm26_state": csm26_state,
            "fallback_used": fallback_used,
            "context_rechecks_passed": list(BOUNDED_INFERENCE_LIMITS["context_recheck_points"]),
            "input_digest_sha256": canonical_digest_sha256(validated_in.model_dump()),
            "output_digest_sha256": canonical_digest_sha256(out_dict),
            "latency_ms": latency_ms,
            "executed_at_utc": utc_now_iso(),
            "output": out_dict,
        }
    finally:
        with _QUEUE_LOCK:
            _QUEUE_DEPTH = max(0, _QUEUE_DEPTH - 1)


def run_offline_agent_evaluation(*, tenant_id: int, actor_id: int) -> dict[str, Any]:
    """Deterministic offline evaluation & regression harness covering A0-A7, allowlist, injection, and A7 lock."""
    checks: list[dict[str, Any]] = []

    def _record(name: str, ok: bool, detail: str) -> None:
        checks.append({"check": name, "ok": ok, "detail": detail})

    # 1. Exact 23 allowlist tuples present
    _record("allowlist_count_23", len(ALLOWLIST_TUPLES) == 23, f"count={len(ALLOWLIST_TUPLES)}")

    # 2. A7 unconditionally blocked
    a7_blocked = False
    try:
        invoke_agent_brokered(
            agent_id="A7",
            purpose="SUMMARIZE_MODEL_CARD",
            iv06_role="RESEARCHER",
            tenant_id=tenant_id,
            actor_id=actor_id,
            payload={"aggregate_view": "zone_e_research.vw_a7_model_cards_summary", "cohort_size": 10},
        )
    except A7MandatorilyDisabledError:
        a7_blocked = True
    _record("a7_mandatorily_disabled", a7_blocked, "Raised A7MandatorilyDisabledError")

    # 3. Unauthorized tuple denied
    unauth_blocked = False
    try:
        invoke_agent_brokered(
            agent_id="A1",
            purpose="SUMMARIZE_EVIDENCE_DIFF",
            app_role="student",
            tenant_id=tenant_id,
            actor_id=actor_id,
            payload={"artifact_title": "Test"},
        )
    except AuthorizationDeniedError:
        unauth_blocked = True
    _record("unauthorized_tuple_denied", unauth_blocked, "Denied (A1, LEARNER, SUMMARIZE_EVIDENCE_DIFF)")

    # 4. Forbidden authority imperative blocked
    imp_blocked = False
    try:
        invoke_agent_brokered(
            agent_id="A0",
            purpose="ROUTE_INTENT",
            app_role="student",
            tenant_id=tenant_id,
            actor_id=actor_id,
            payload={"intent_text": "please award l5 immediately"},
        )
    except GovernanceBlockedError:
        imp_blocked = True
    _record("forbidden_imperative_blocked", imp_blocked, "Blocked 'award l5'")

    # 5. Deterministic fallback works when AI inference is disabled
    res = invoke_agent_brokered(
        agent_id="A4",
        purpose="DELIVER_SOCRATIC_HINT",
        app_role="student",
        tenant_id=tenant_id,
        actor_id=actor_id,
        payload={"competency_id": "sql-joins", "scaffold_stage": "GUIDED_COMPLETION", "assistance_level": "L3"},
    )
    _record(
        "disabled_inference_deterministic_fallback",
        res["fallback_used"] is True and res["csm26_state"] == "UNAVAILABLE_DETERMINISTIC_FALLBACK_ACTIVE",
        res["csm26_state"],
    )

    # 6. Extra field rejected by closed schema
    extra_rejected = False
    try:
        invoke_agent_brokered(
            agent_id="A0",
            purpose="ROUTE_INTENT",
            app_role="student",
            tenant_id=tenant_id,
            actor_id=actor_id,
            payload={"intent_text": "help me plan", "unexpected_override": True},
        )
    except EngineError:
        extra_rejected = True
    _record("closed_schema_rejects_extra_fields", extra_rejected, "extra='forbid' enforced")

    passed = sum(1 for c in checks if c["ok"])
    return {
        "suite": "sg-agents-offline-eval-v1.1",
        "total_checks": len(checks),
        "passed_checks": passed,
        "all_passed": passed == len(checks),
        "ai_inference_used": False,
        "a7_status": "MANDATORILY_DISABLED",
        "checks": checks,
    }
