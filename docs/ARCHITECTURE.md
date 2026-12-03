# System architecture and trust boundaries

## Domain model

- **Tenant**: a college. A signed-in user belongs to one tenant and a single role: student, T&P officer, recruiter.
- **Claim**: student's declared skill. It is never a verified outcome by itself.
- **Evidence**: source record with kind, title, source URL, details and immutable user/tenant linkage in normal workflows. A submission is *not* a demonstration of competence.
- **Assessment**: reviewer action on evidence with selected method, rubric (0–4 in understanding, independent execution and validation), result, comments, reviewer identity, and expiration time.
- **Profile**: derived from claims and evidence, not a resume PDF. Only reviewer-approved unexpired evidence results in `verified` state.
- **Drive**: employer, role, required skills, academic thresholds and rule version.
- **Eligibility**: server-derived reasons and rule version. A successful check allows *pending* application, not automatic acceptance.
- **Application**: stores a copy of current eligibility for later explanation and appeal.
- **Audit**: per-tenant session-authenticated actor actions with SHA-256 hash-chained logs.

## Actual execution path

```mermaid
flowchart TD
  U[Signed in student] -->|Claim/submit| E[Evidence record: submitted]
  E -->|Assessment by T&P officer| R[Rubric and notes]
  R -->|All >=3 / 4| V[Verified, 365 day expiry]
  R -->|Failed/insufficient| P[Not verified]
  V --> G[Derived skill profile]
  G --> J[Versioned eligibility checks]
  J -->|Not eligible| A[Appeal to human reviewer]
  J -->|Eligible| C[Application pending review]
  C --> O[T&P officer approval/rejection]
  G -->|Explicit student opt-in| Q[Recruiter sees limited skill profile]
  E --> L[Per-tenant audit log]
  R --> L
  O --> L
```

## What the public GitHub import establishes

The integration permits only `https://github.com/owner/repository` URLs and queries the fixed `api.github.com/repos/{owner}/{repo}` endpoint. It retrieves public metadata (repository identity, language and stars). It does **not** independently establish account ownership, original authorship, build correctness, or programming proficiency. Imported evidence is `submitted` until assessed.

## API policy controls

- Every permissioned handler runs `principal` to validate bearer session and load authoritative role/tenant context.
- `student_scope` and `get_job` use tenant checks; off-tenant lookups intentionally return 404.
- Students cannot access other students' profiles; officers can only inspect their own tenant; recruiters only inspect opted-in profile summaries.
- Candidate-affecting decisions require the officer role.
- Verification requires independent evaluator role, explicit assessment method, three sufficient rubric values and a detailed note.
- Backend computes eligibility from reviewed, unexpired skills only.
- Consent revocation is enforced and repository evidence records are removed from the demo database. This needs a fuller production deletion/retention policy.

## Building a genuine agentic layer in the next iteration

The official problem requests agentic orchestration. Build narrowly scoped **suggestion agents**, each with evidence references and human approval boundaries:

1. **Source intelligence agent** — collects only authorised data; generates *proposed* skill claims with extraction evidence, never verifies skills.
2. **Role-gap agent** — normalises consenting job descriptions and compares required skills with independently approved competencies; retains source dates and explicit uncertainty.
3. **Intervention agent** — selects measurable learning tasks producing relevant new evidence; avoids claiming improvement until reassessed.
4. **Placement operations agent** — suggests dates, messages and shortlists, but awaits T&P confirmation before any external outreach or candidacy impact.

Agent outputs should be versioned JSON including source IDs, rationale, model/version, policy checks, reviewer, and disposition. Provide a complete deterministic fallback and refuse to silently auto-approve. Evaluations must track hallucination and verification rates against human-reviewed ground truth.

## Production upgrade path

Replace SQLite with PostgreSQL and database-enforced tenant RLS. Use migrations and composite tenant-scoped foreign keys, institutional SSO or verified enrolment, real read-only OAuth, scoped tokens, encrypted storage, key management, retention and consent deletion, hosted sandboxed coding execution, security/penetration tests, real human-assessment rubrics, and calibrated offline evaluation for proposed model components.
