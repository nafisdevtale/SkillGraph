# QUASAR 5.0 PS03 requirement coverage

Based on the organiser's official 29-page problem-statement pack, EdTech pages **13–18**, and the public PS03 webpage.

| Official requirement | Current demonstrator | Status |
|---|---|---|
| Student-owned profile independent of PDF resume | Dynamic claim/evidence profile; printable resume | **Working, narrow** |
| Consent-based repository import | Public GitHub metadata opt-in; no OAuth/private repos | **Working, narrow** |
| Evidence verification / expiration | Reviewer-approved scored assessment + 365-day expiry | **Working** (reviewer attestation, not independent external verification) |
| Non-code evidence | Lab, projects, tests, mentor attestation, certificates | **Working** (metadata only) |
| Standards taxonomy / portable credentials | Local skill strings; no ESCO/O*NET/NSQF or VC issuance | **Not built** |
| Company-role gap analysis | Compares verified skills to authored drive rules | **Working, narrow** |
| Live industry-demand agent | Only locally registered college drive requirements | **Not built** |
| AI-curated personal learning path | Deterministic skill-to-practice recommendations | **Working, non-AI** |
| Cohort gap analytics | Coverage and current-drive demand reporting | **Working, narrow** |
| Three-round mock drive | Aptitude (30), knowledge check (2 × 10), interview reflection | **Prototype** (no code execution or interview assessment) |
| Predictive placement analytics | No credible historical training data | **Not built** |
| Eligibility rules and appeals | Versioned thresholds, explanations, pending officer review | **Working** |
| Drive management | Create and update drives; list job requirements and dates | **Working, narrow** |
| Scheduling, auto allocation, email replies | No actual calendar/email connector | **Not built** |
| Recruiter discovery | Opt-in, tenant-scoped, verified-skill lists only | **Working, narrow** |
| Multi-college tenancy | Backend tenant scoping; two synthetic colleges; API tests | **Working demo** (PostgreSQL RLS pending) |
| Human approval of agentic decisions | Review-required skills and candidate decisions | **Working** (no actual agent yet) |
| Tamper-evident audit | Hash-linked events with chain validation | **Working demo** (no independent anchoring) |
| Fairness monitoring | Explicit limitation: no statistics from tiny synthetic population | **Not built** |
| NAAC/NIRF reporting | No validated institutional data source | **Not built** |
| Privacy / DPDP | Explicit consent, role controls, basic withdrawal | **Partial**; **not compliance-certified** |
| Full AI agentic platform | No LLM provider or trained model configured | **Not built** |

## Why the above distinctions matter

A working rule engine is not an AI agent. A public repository is not proof that its submitter wrote it. An officer's rubric is not automatically a legally or institutionally accepted certification. Placement eligibility is not a job offer. A cryptographic hash chain is not immune to a database administrator rewriting the full chain. A local two-tenant demo is not production RLS. These differences are central to SkillGraph's credibility.

## Next implementation milestones

1. **Production data model / trust**: DB-level tenant constraints and PostgreSQL RLS, consent lifecycle, verified logins, typed skill taxonomy, content ownership attestation, tested migration procedures.
2. **Assessment validity**: real challenge bank for one domain, sandboxed code evaluation, assessor-rubric calibration, objective skill progression and expiry handling.
3. **Agentic workflow**: source-supported job ingestion, structured skill extraction, model-based suggestions behind explicit human review and systematic evaluation.
4. **Placement orchestration**: recruitment calendar, officer-controlled invitations, scheduling, status transitions, candidate communications, offers, appeals and signed exports.
5. **Institutional readiness**: real accredited-report inputs, fair outcome metrics where lawful and statistically meaningful, threat modelling and documented privacy practices.

## Measurable acceptance goals for the next iteration (targets, not achievements)

- 100% of published verified skills link to evaluator notes and evidence IDs.
- 0 cross-tenant exposures in automated access tests, including fuzzed input IDs.
- 100% of candidacy-affecting changes require explicit officer action.
- Test whether at least two independent assessors agree on practical competency rubrics (design a real calibration study).
- Demonstrate proof-to-opportunity workflow on permissioned non-synthetic engineering artifacts without falsely attributing authorship.
