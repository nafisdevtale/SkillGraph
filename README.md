# SkillGraph — Proof to Opportunity

**QUASAR 5.0 / PS03 EdTech · Runnable, synthetic-data first prototype**

A transparent proof-to-placement workflow for engineering students, placement officers and authorised recruiters. The objective is to make skill claims inspectable, gaps actionable, eligibility decisions understandable and officer action auditable. This is an early **demonstrator**, not a production campus placement platform or a trained AI system.

## Quick start

Requires Python **3.11+**. No paid cloud services or frontend build step is necessary.

```bash
cd skillgraph-quasar-mvp
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# macOS/Linux:
source .venv/bin/activate
python -m pip install -r requirements.txt
# Recommended for persistent tokens across restarts: set SKILLGRAPH_SIGNING_KEY
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Visit **http://127.0.0.1:8000/**. API documentation: **http://127.0.0.1:8000/docs**.

The database is initialized and seeded automatically on the first boot. To reset synthetic demo data, stop the server and delete `skillgraph.db` from the project folder. Never delete a real user database as a reset strategy.

### Demo accounts (fictional)

All accounts use password **`DemoPass123!`**, *only in the local demo*.

| Persona | Email | Tenant |
|---|---|---|
| Student Rahul | `rahul@northstar.demo` | Northstar Engineering College |
| Student Priya | `priya@northstar.demo` | Northstar Engineering College |
| Placement officer | `officer@northstar.demo` | Northstar Engineering College |
| Recruiter | `recruiter@northstar.demo` | Northstar Engineering College |
| Student Aarav | `aarav@harbor.demo` | Harbor Institute of Technology |
| Placement officer | `officer@harbor.demo` | Harbor Institute of Technology |

## What actually works today

- **Three role-specific interfaces**: student, T&P officer and recruiter.
- **Two synthetic college tenants**. Every protected query is scoped by authenticated tenant ID. Cross-college access is tested; production database row-level security is a planned hardening step.
- **Evidence-backed skills**: declared → evidence-linked → reviewer-verified → expired. A repository or uploaded file *never automatically verifies competence*.
- **Independent reviewer-scored rubric**: understanding, independent execution, validation, with explicit notes, reviewer attribution and one-year demo expiration. This verifies a demonstrated capability, *not historical file authorship*.
- **GitHub public metadata ingestion**: read-only, only after opt-in; uses GitHub's public repository REST endpoint. No OAuth/private repositories; metadata remains unverified until human review.
- **Evidence-to-opportunity gap checks**: jobs define verified required skills plus CGPA and backlog thresholds. Every rule failure receives a reason and suggested proof-producing practice tasks.
- **Versioned eligibility checks and appeals**: job rule version saved with every application, applications await officer approval, student appeals receive officer review.
- **Campus drive management**: officers can create drives and update qualification rules; derived skill-gap coverage uses only the college's registered job requirements.
- **Practice rounds**: 30 per-student aptitude practice items + 2 technical-reasoning knowledge checks + unscored interview reflection. This is *not* an independently validated coding or interview evaluation.
- **Recruiter consent**: recruiters see only students explicitly opted in within the same college, and only their unexpired reviewer-verified skills.
- **Printable resume**: student-controlled printable profile reflecting actual verification states. Browser Print can save to PDF.
- **Governance**: role checks, scoped queries, audit events with SHA-256 hash links and a verification endpoint, no black-box candidate ranking.

## Demonstration script (end-to-end)

1. Sign in as **Rahul**. Open **Skill passport**: Python and REST API demo evidence are marked `evidence-linked`, not verified. SQL is just `claimed`.
2. Open **Opportunities** → Nimbus Systems. Observe `Missing verified skills: Python, SQL, REST APIs` and the proof-generating learning path. An application is not approved by the system.
3. On **Skill passport**, submit evidence for **SQL** (`lab`, `SQL integration task`, with an illustrative description).
4. Sign out and enter **officer@northstar.demo**. In **Evidence reviews**, assess Python, SQL and REST APIs using a simulated educational assessment and **record honest notes** and rubric scores. In a real setting, these scores must only be entered after observing an actual practical challenge. For competition demonstration, clearly state the review is simulated.
5. Return as **Rahul**. Nimbus eligibility can now pass the current rules. Select **Apply**. The application status becomes `pending_officer_review`.
6. As the **officer**, open **Applications & appeals** and explicitly approve or reject the application. Change a job rule and observe the incremented rule version; the previous application keeps its original rule snapshot.
7. As **Rahul**, open **Consent & privacy** and enable recruiter sharing. The **recruiter** can now see only Rahul's reviewer-verified skills. Revoke sharing and he disappears from discovery.
8. As the **officer**, open **Governance** to inspect the audit chain verification. Sign into **Harbor** to show there is no access to Northstar students or drives.

## Run automated tests

```bash
python -m pytest tests -q
```

The suite covers authentication, tenant boundaries, evidence status transitions, reviewer rubric rules, GitHub consent, recruiter access, eligibility snapshots, human decision gates, appeals, audit chain checks and mock-assessment boundaries.

## Technical layout

```text
skillgraph-quasar-mvp/
├── app/
│   ├── main.py             # FastAPI, routes, policy, eligibility and audits
│   └── store.py            # SQLite schema, seed, password hashing, audit writes
├── web/
│   ├── index.html          # Application shell
│   ├── styles.css          # Responsive UI
│   └── app.js              # Interactive role-based frontend (no build step)
├── tests/test_workflows.py # End-to-end API/security acceptance tests
├── docs/
│   ├── REQUIREMENTS.md     # Official PS03 coverage and missing capabilities
│   ├── ARCHITECTURE.md     # Data flows, safety and production migration
│   └── SUBMISSION.md       # QUASAR positioning and evidence-first approach
├── .env.example
└── requirements.txt
```

## Credibility / important limitations

**Do not advertise this prototype as already implementing** agentic LLM workflows, live industry-demand analytics, production-grade identity verification, real LeetCode OAuth, full coding sandboxes, automated interview assessment, calendar/email orchestration, live salary/placement predictions, calibrated fairness monitoring, production verifiable credentials or GDPR/DPDP compliance certification. These are future requirements tracked in [`docs/REQUIREMENTS.md`](docs/REQUIREMENTS.md).

- All seeded names, institutions, companies, and historical achievements are **fictional**.
- The application uses SQLite and app-level tenant scoping, suitable for a local proof of concept. A real multi-tenant release requires PostgreSQL RLS, tested migrations, server-side account provisioning and defence-in-depth isolation.
- Demo credentials are intentionally published. Do not expose this application to the public Internet, or upload real student information, project secrets or recruiting records.
- The JWT-like HMAC session is intentionally minimal, uses an in-memory secret unless configured, and needs stronger security controls for real deployment: TLS, hardened sessions, CSRF strategy, rate limiting, secure cookie policy, password reset/MFA, key rotation, logging, retention and deletion APIs.
- Audit hash chains detect accidental modifications to records but are **not independently tamper-proof** unless externally anchored.
- No ML training or model inference runs; the 'gap engine' is **deterministic and explainable**, not an autonomous AI agent. A reviewer-approval agent workflow is specified for a later phase.

## Competition fit

Official PS: https://quasar-vppcoe.vercel.app/tracks/t-3

Use this artifact as the **technical core** for your presentation and subsequent build. Avoid claiming features merely because they appear in the event's requirements. The honest differentiation is verified skill provenance plus reversible human-reviewed progress from evidence to opportunity.
