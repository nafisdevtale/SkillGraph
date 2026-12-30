"""FastAPI router for the shared local AI runtime, A0-A7 advisory contracts & UI-10 fail-closed guard."""
from __future__ import annotations

from typing import Any, Callable

from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from .agents import (
    ALLOWLIST_TUPLES,
    BOUNDED_INFERENCE_LIMITS,
    MODEL_REGISTRY,
    PROMPT_PROFILES,
    invoke_agent_brokered,
    run_offline_agent_evaluation,
)
from .agents.a0_orchestrator import route_intent
from .agents.runtime import get_local_adapter
from .config import load_settings
from .engines.common import EngineError
from .store import as_dict, connection, log_security_failure, utc_now


def _err_to_http(exc: EngineError) -> HTTPException:
    return HTTPException(
        status_code=exc.http_status,
        detail={"code": exc.code, "message": str(exc), "details": exc.details},
    )


class AgentInvokeIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    agent_id: str = Field(min_length=2, max_length=2)
    purpose: str = Field(min_length=3, max_length=64)
    payload: dict[str, Any] = Field(default_factory=dict)
    depth: int = Field(default=0, ge=0, le=5)
    fan_out: int = Field(default=1, ge=1, le=5)


class A0RouteIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    intent_text: str = Field(min_length=1, max_length=1000)
    requested_agent: str | None = None


def register_agents_routes(app: FastAPI, principal_dep: Callable[..., Any], role_check_fn: Callable[..., Any]) -> None:
    @app.get("/api/agents/status", tags=["agents"])
    def agents_status(u=Depends(principal_dep)):
        cfg = load_settings()
        return {
            "ai_inference_enabled": cfg.enable_ai_inference,
            "advisory_agents_enabled": cfg.enable_advisory_agents,
            "advisory_agent_contracts_ready": True,
            "autonomous_agents_active": False,
            "a7_status": "MANDATORILY_DISABLED",
            "ui_10_status": "FAIL_CLOSED",
            "conf_14_status": "OPEN_DECISION",
            "allowlist_tuple_count": len(ALLOWLIST_TUPLES),
            "bounded_inference_limits": BOUNDED_INFERENCE_LIMITS,
            "agents": [
                {"agent_id": f"A{i}", "status": "MANDATORILY_DISABLED" if i == 7 else "CONTRACT_READY_DISABLED_BY_DEFAULT"}
                for i in range(8)
            ],
        }

    @app.get("/api/agents/registry", tags=["agents"])
    def agents_registry(u=Depends(principal_dep)):
        return {
            "models": MODEL_REGISTRY,
            "prompt_profiles": PROMPT_PROFILES,
            "allowlist_tuples": [
                {
                    "tuple_id": t.tuple_id,
                    "agent_id": t.agent_id,
                    "role": t.authenticated_principal_role,
                    "purpose": t.purpose,
                    "read_projection": t.approved_read_projection,
                    "visibility_scope": t.visibility_scope,
                    "db_write_grant": t.db_write_grant,
                }
                for t in ALLOWLIST_TUPLES
            ],
        }

    @app.get("/api/agents/runtime/health", tags=["agents"])
    def agents_runtime_health(u=Depends(principal_dep)):
        cfg = load_settings()
        adapter = get_local_adapter(cfg)
        return {
            **adapter.health(),
            "ai_inference_enabled": cfg.enable_ai_inference,
            "advisory_agents_enabled": cfg.enable_advisory_agents,
            "a7_status": "MANDATORILY_DISABLED",
        }

    @app.post("/api/agents/invoke", tags=["agents"])
    def agents_invoke(body: AgentInvokeIn, u=Depends(principal_dep)):
        try:
            res = invoke_agent_brokered(
                agent_id=body.agent_id,
                purpose=body.purpose,
                app_role=u["role"],
                tenant_id=u["tenant_id"],
                actor_id=u["id"],
                payload=body.payload,
                depth=body.depth,
                fan_out=body.fan_out,
            )
        except EngineError as exc:
            log_security_failure(
                tenant_id=u["tenant_id"],
                actor_id=u["id"],
                operation="agents.invoke",
                failure_code=exc.code,
                http_status=exc.http_status,
                detail=f"agent={body.agent_id} purpose={body.purpose}",
            )
            raise _err_to_http(exc)

        # Persist metadata-only invocation record (DELTA-IV05-07: zero prompt/output transcripts)
        with connection() as c:
            c.execute(
                "INSERT INTO agent_invocations "
                "(tenant_id, actor_id, correlation_id, agent_id, tuple_id, purpose, csm26_state, "
                "fallback_used, input_digest_sha256, output_digest_sha256, model_id, latency_ms, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    u["tenant_id"], u["id"], res["correlation_id"], res["agent_id"], res["tuple_id"],
                    res["purpose"], res["csm26_state"], 1 if res["fallback_used"] else 0,
                    res["input_digest_sha256"], res["output_digest_sha256"],
                    res["model_id"], res["latency_ms"], utc_now(),
                ),
            )
        return res

    @app.post("/api/agents/a0/route", tags=["agents"])
    def agents_a0_route(body: A0RouteIn, u=Depends(principal_dep)):
        try:
            return route_intent(body.intent_text, body.requested_agent)
        except EngineError as exc:
            log_security_failure(
                tenant_id=u["tenant_id"],
                actor_id=u["id"],
                operation="agents.a0.route",
                failure_code=exc.code,
                http_status=exc.http_status,
                detail=f"requested_agent={body.requested_agent}",
            )
            raise _err_to_http(exc)

    @app.post("/api/agents/eval/run", tags=["agents"])
    def agents_eval_run(u=Depends(principal_dep)):
        role_check_fn(u, "officer", "college_admin")
        return run_offline_agent_evaluation(tenant_id=u["tenant_id"], actor_id=u["id"])

    @app.get("/api/agents/invocations", tags=["agents"])
    def agents_list_invocations(u=Depends(principal_dep)):
        role_check_fn(u, "officer", "college_admin")
        with connection() as c:
            rows = c.execute(
                "SELECT * FROM agent_invocations WHERE tenant_id=? ORDER BY id DESC LIMIT 100",
                (u["tenant_id"],),
            ).fetchall()
        return {"invocations": [as_dict(r) for r in rows]}

    @app.get("/api/ui-10/research", tags=["agents"])
    def ui10_research_fail_closed(u=Depends(principal_dep)):
        """UI-10 research surface remains strictly FAIL_CLOSED."""
        log_security_failure(
            tenant_id=u["tenant_id"],
            actor_id=u["id"],
            operation="ui10.access",
            failure_code="UI_10_FAIL_CLOSED",
            http_status=403,
            detail="UI-10 research surface is FAIL_CLOSED; A7 is MANDATORILY_DISABLED",
        )
        raise HTTPException(
            403,
            detail={
                "code": "UI_10_FAIL_CLOSED",
                "message": "UI-10 research surface is FAIL_CLOSED and A7 is MANDATORILY_DISABLED.",
                "ui_10_status": "FAIL_CLOSED",
                "a7_status": "MANDATORILY_DISABLED",
            },
        )
