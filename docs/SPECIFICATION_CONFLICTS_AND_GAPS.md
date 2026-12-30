# SkillGraph — Specification Conflicts, Unresolved Gaps & Fail-Closed Handling

This document records every known conflict or unresolved specification boundary between the authoritative R25.12 research package (`/Users/nafisdevtale/Documents/SkillGraph/`) and Phase IV engineering specifications (`IV-01` through `IV-08`). No formula, legal deadline, rubric mapping, or empirical figure has been invented to mask these gaps.

| ID | Area | Status | Authoritative Source | Runtime Behaviour (Fail-Closed) |
|---|---|---|---|---|
| **ENG-RB-06** | FAIR multi-unresolved mandatory state precedence table | `LOCAL_CANONICAL_PENDING_EXTERNAL_RATIFICATION` | `05_Engine_Mathematics.md`, `07_Engineering_Specification.md` | Applies conservative protective precedence in `app/engines/fair.py`: `HOLD_DISPUTE_ADJUDICATION` > `HOLD_TEMP_OUTAGE` > `PENDING_STATUTORY_VERIFY` > `ROUTE_ALT_ASSESSMENT` > `REJECT_UNMET_HARD` > `ELIGIBLE_SHORTLIST`. Never auto-maps `UNKNOWN` to `GAP`. |
| **CONF-14** | Cross-source competency-level rubric equivalence mapping | `OPEN_DECISION` | `docs/FINAL_RELEASE_GATE_MATRIX.json` | Fail-closed; zero invented L1–L5 cross-framework equivalences. Reported explicitly across `/api/health`, `/api/privacy/notice`, `/api/agents/status`, and UI governance views. |
| **CARE-AT-7D-01** | Original detailed wording of six CARE transfer dimensions | `SOURCE_PARTIAL_PENDING_RECOVERY` | `SG-MASTER-PRD-v2.0.md` §25 | Preserves exact 5-component mastery vector `M=(K,P,R,T,I)`, 4 canonical scaffold stages, 6 assistance tiers, and separate 7D developmental vs 5D foresight Pareto frontiers. |
| **AUD17-19 (CARE-POMDP)** | Discrete belief-simplex POMDP vs full continuous/joint coupled POMDP solver | `DISCRETE_PER_DIM_SIMPLEX_IMPLEMENTED` | `05_Engine_Mathematics.md` §CARE | Upgraded `pomdp_mastery_step()` to an explicit normalized 4-state belief simplex `("LOW", "DEVELOPING", "PROFICIENT", "ADVANCED")` per mastery dimension `(K,P,R,T,I)` with row-stochastic transition matrices and separate observation likelihoods (`DISCRETE_4STATE_PER_DIMENSION_SIMPLEX`). `context` is echoed as metadata only (`context_conditioning_status: UNRESOLVED_DEFERRED_PHASE_V`); persisted cross-turn beliefs, coupled 5D joint belief tensors, context-conditioned dynamics, and full HiGHS/CP-SAT trajectory solvers remain Phase V scope (`LOCKED`). |
| **DS-01..27** | Real-world dataset acquisition & G1–G8 admission gates | `ACQUISITION_PENDING` | `SG-MASTER-PRD-v2.0.md` §18, IV-07 v2.1 | Synthetic fixtures only. Cross-engine handoff `HO-11` (Zone E research ETL) fails closed without `g1_g8_admitted=True`, `contains_minor_data=False`, active consent, and zero global learner IDs. |
| **LEG-COR-01..11** | DPDP / minor safeguarding / jurisdiction legal sign-off | `PENDING_QUALIFIED_LEGAL_REVIEW` | `SG-MASTER-PRD-v2.0.md` §14, IV-07 v2.1 | No real learner or minor (`<18`) data permitted. Internal 14-day appeal SLA is explicitly flagged `statutory_deadline=False`. |
| **R23-GATES** | Empirical sustainability & field efficacy gates (E1–E4-R) | `0/10_NOT_EXECUTED` | `SG-MASTER-PRD-v2.0.md` §19, §22 | Zero empirical claims of field efficacy, learning gains, profitability, or solvency. |
| **ENG-RB-07** | UCEV live rule-update and dangling dependency verification | `MITIGATED_BY_INDEPENDENT_ORACLE` | `07_Engineering_Specification.md` | `app/engines/ucev.py` includes `independent_dnf_oracle()` sharing zero helpers or caches with M1–M5 recomputation engines, distinguishing `MALFORMED_DEP`, `SUPPORT_LOST`, and `CYCLE_DETECTED`. |
| **A7 / UI-10** | Predictive analytics (Zone E views) & research UI | `MANDATORILY_DISABLED` / `FAIL_CLOSED` | IV-06 v1.1, IV-07 v2.1 | `A7` raises `A7MandatorilyDisabledError` unconditionally in `app/agents/a7_predictive.py`, `app/agents/runtime.py`, `app/agents/a0_orchestrator.py`, and config validator. `GET /api/ui-10/research` returns HTTP 403 `UI_10_FAIL_CLOSED`. |
| **IV-09..IV-12 / Phase V** | Downstream programme work packages & release designation | `LOCKED` | Programme governance | Locked pending external independent reviews and institutional authorizations. |
| **Patent / IP** | Patentability / IP filing posture | `NO-GO / DEFERRED` | Programme governance | Unchanged. |

## Immutable Pre-Build / Release Locks

- `ai_inference_default`: `DISABLED` (`SKILLGRAPH_ENABLE_AI_INFERENCE=false`)
- `autonomous_agents_default`: `DISABLED` (`SKILLGRAPH_ENABLE_ADVISORY_AGENTS=false`)
- `personal_expenditure`: `INR 0`
- `mandatory_external_ai_apis`: `0`
- `institutional_pilot`: `NO-GO`
- `public_production`: `NO-GO`
