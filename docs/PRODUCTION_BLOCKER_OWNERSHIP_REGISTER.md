# SkillGraph — Production Blocker & Governance Ownership Register

**Date:** `2026-12-28`  
**Purpose:** Single consolidated register of every governance, legal, institutional, product, and programme decision required before moving beyond local synthetic verification (`Decision A/B`). None of these items can be resolved solely by code or autonomous engineering execution.

Status key: `PENDING_DECISION` · `BLOCKED` · `PENDING_EXTERNAL_REVIEW` · `PASS`

---

| Owner ID | Decision / Blocker | Current Status | Existing Technical / Research Evidence | Exact Missing Decision / Evidence | Authorized Owner(s) | Blocks Scope(s) |
|---|---|---|---|---|---|---|
| `OWN-01` | **Institutional Pilot Authorization** | `PENDING_DECISION` | Working 17-step pilot workflow (`test_complete_17_step_synthetic_institutional_pilot_rehearsal`), multi-role isolation | Written institutional MoU / approval letter defining cohort size, synthetic vs live boundary, and faculty reviewer capacity | Partner college Principal / Head of Training & Placement (TPO) | **C** (Pilot), **D** (Production) |
| `OWN-02` | **DPDP Act Compliance, `<18` Verifiable Parental Consent & Legal Review** | `PENDING_DECISION` | Consent tracking (`consent_history`), data export, erasure + redaction (`M3`/`M4`/`DEF-09`); fail-closed self-registration in prod | Verifiable parental/guardian consent workflow (Rule 10 if any student `<18`), legal privacy notice, `1`-year DPDP log retention configuration, `MPL-2.0` (`certifi`) compatibility check, repo `LICENSE` selection, and human-vs-AI authorship provenance attestation (`Nafis Devtale`) + Copyright Form XIV review if applicable | Parent/Guardian + Qualified Indian Legal Counsel | **C** (Pilot), **D** (Production) |
| `OWN-03` | **`CONF-14` Canonical Programme Decision** | `PENDING_DECISION` | Explicitly preserved as `CONF-14: OPEN_DECISION` across IV-08 and application code; zero fabricated enum mappings | Formal programme-owner resolution recorded in canonical spec ledger | Authorized SkillGraph Programme Owner | **C** (Pilot), **D** (Production) |
| `OWN-04` | **Competency-Level Rubric Equivalence Contract (`proficient` / `advanced`)** | `PENDING_DECISION` | `M5-DEF-01` fails closed (`status="unknown_pending_verification"`, `eligible=false`, populates `unresolved_level_requirements`) whenever a drive requires non-`"verified"` skill levels | Approved human academic mapping defining exact rubric scores (`0–4`), validity window, and inter-rater calibration criteria for `proficient` and `advanced` | Academic Review Board + Product Owner | **C** (if using advanced/proficient rules), **D** |
| `OWN-05` | **Hosting VM, Domain, TLS, Off-Host Backup & CERT-In 6h Ops** | `BLOCKED` | Hardened `Dockerfile`, `docker-compose.yml`, `scripts/backup_restore.py`, structured UTC JSON logging | Provisioned college host/VM, approved subdomain & TLS 1.2/1.3 reverse proxy, encrypted off-host backup destination & tested RTO/RPO SLA, NIC/NPL NTP sync, `180`-day India log retention storage, and named incident-response owner for CERT-In `6`-hour reporting | Partner College IT Infrastructure Lead + Named Security / DPO Officer | **C** (Pilot), **D** (Production) |
| `OWN-06` | **External Audit-Log Cryptographic Anchoring** | `PENDING_DECISION` | Per-tenant (`audit_events`) and platform (`platform_audit_events`) SHA-256 hash chains + append-only triggers + `/api/audit/verify` | Architectural/governance sign-off selecting off-host root-hash anchoring or WORM log shipping (triggers alone cannot defeat host DBA file rewrite) | Product Owner + Institutional Governance | **C** (recommended), **D** (mandatory) |
| `OWN-07` | **Independent External Security Review / Penetration Test** | `PENDING_EXTERNAL_REVIEW` | Offline adversarial tests (`M5`/`M6`), headers, log redaction, bounded uploads, `verify_local_rc.py` | Signed penetration test report covering auth, RBAC, IDOR, uploads, SSRF, and deployment config on staging host | Qualified Independent Security Reviewer | **C** (Pilot), **D** (Production) |
| `OWN-08` | **Patent, Trademark & IP Filing Readiness (`SG-PATENT-06`, `SG-IP-41/42`)** | `PENDING_DECISION` | Locked at `NO-GO / DEFERRED`; `SG-IP-41/42: NOT READY` (`0` filings cleared); no IP India Class `9/41/42` trademark clearance | Formal legal trademark clearance (`SKILLGRAPH` in Classes 9, 41, 42), originality/provenance sign-off, and explicit go/no-go decision before commercial/public launch | Nafis Devtale + Guardian + Qualified IP Counsel | **D** (Public / Commercial Launch) |

---

## Preserved Locked Boundaries (Do Not Unlock Without Formal Sign-Off)
- `A7: MANDATORILY_DISABLED`
- `IV-09..IV-12: LOCKED`
- `Phase V: LOCKED`
- `UI-10: FAIL_CLOSED`
- Zero mandatory paid external AI APIs; INR 0 development expenditure.
