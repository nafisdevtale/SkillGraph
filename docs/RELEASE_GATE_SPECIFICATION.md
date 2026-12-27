# SkillGraph — Enforceable Release Gate Specification

- **Current Authoritative Matrix:** [`docs/FINAL_RELEASE_GATE_MATRIX.json`](./FINAL_RELEASE_GATE_MATRIX.json) (`milestone: "M9"`)
- **Historical Milestone 8 Origin:** `docs/RELEASE_GATE_EVIDENCE.json` (`milestone: "M8"`, preserved historically; rejected with exit `1` by `scripts/evaluate_release_gate.py` via `ensure_authoritative_evidence()`)
- **Enforcement Principle:** **Strictly Fail-Closed** — zero manual override, `--force`, or waiver bypass flags exist; `PASS` checks additionally enforce timezone-aware UTC timestamps (`<=30` days old, no future skew `>5m`), repo evidence paths, and `independently_reviewed=true` on external reviews.

---

## 1. Status Evaluation Rules

1. **Only `PASS` satisfies a gate requirement.**
2. Any of the following states **immediately blocks** every release scope flagged by that check:
   - `FAIL`
   - `BLOCKED`
   - `PENDING_EXTERNAL_REVIEW`
   - `PENDING_DECISION`
   - `NOT_APPLICABLE` (if listed as required or blocking)
   - Missing check ID
3. **Timestamp & evidence enforcement:** A record claiming `status == "PASS"` without a non-empty `executed_at` UTC timestamp or `evidence_location` invalidates schema validation and forces **`NO-GO`** across all four scopes.
4. **Immutable Lock Assertion:** `programme_locks` in `docs/RELEASE_GATE_EVIDENCE.json` must preserve exact locked states (`ai_features_enabled=false`, `ai_agents_enabled=false`, `a7_status=MANDATORILY_DISABLED`, `iv09_to_iv12=LOCKED`, `phase_v=LOCKED`, `ui10=FAIL_CLOSED`, `conf14=OPEN_DECISION`, `competency_level_equivalence=UNRESOLVED_FAIL_CLOSED`, `patent_ip=NO_GO_DEFERRED`). Any alteration fails all gates.
5. **No promotion by proxy:** Passing `local_synthetic_dev` or `local_synthetic_rc` never promotes `institutional_pilot` or `public_production`. Passing CI never constitutes legal, institutional, or independent security approval.

---

## 2. Release Scope Definitions

| Scope Key | Release Scope | Required Check IDs | Non-Bypassable Rule |
|---|---|---|---|
| `local_synthetic_dev` | Local synthetic development | `CHK-PYTEST-SUITE`, `CHK-SQLITE-INTEGRITY`, `CHK-SQLITE-BACKUPS`, `CHK-JS-SYNTAX`, `CHK-LOCAL-SECURITY-STATIC`, `CHK-SBOM-PARITY`, `CHK-PROGRAMME-LOCKS` | Synthetic data only; zero external paid AI APIs. |
| `local_synthetic_rc` | Local synthetic release candidate | All `local_synthetic_dev` checks + `CHK-PIP-AUDIT-CVE`, `CHK-DOCKER-BUILD-RUNTIME`, `CHK-BROWSER-E2E`, `CHK-BROWSER-A11Y-AUTO` | Must never be labelled an institutional pilot or production release. |
| `institutional_pilot` | Institutional pilot (real student data) | All `local_synthetic_rc` checks + `CHK-PG-RLS-LIVE`, `CHK-MANUAL-AT-WCAG`, `CHK-INSTITUTIONAL-AUTH`, `CHK-DPDP-LEGAL-GUARDIAN`, `CHK-CONF14-RUBRIC-DECISION`, `CHK-HOSTING-TLS-BACKUP-IR`, `CHK-INDEPENDENT-PENTEST` | Blocked until all technical, institutional, legal (`<18` consent), and independent review checks are `PASS`. |
| `public_production` | Public production deployment | All `institutional_pilot` checks + `CHK-AUDIT-ANCHORING`, `CHK-OPS-MONITORING-DR`, `CHK-IP-TRADEMARK-CLEARANCE`, `CHK-PUBLIC-PROD-AUTH` | Blocked until multi-instance storage/rate-limit, external anchoring, DR, IP/trademark, and formal launch auth are `PASS`. |

---

## 3. Execution Commands

```bash
# Full evaluation report across all 4 release scopes:
python3 scripts/evaluate_release_gate.py

# Fail-closed enforcement against a target scope (exits non-zero if NO-GO):
python3 scripts/evaluate_release_gate.py --target-scope local_synthetic_rc
python3 scripts/evaluate_release_gate.py --target-scope institutional_pilot   # exits 2 (NO-GO)
python3 scripts/evaluate_release_gate.py --target-scope public_production     # exits 2 (NO-GO)
```
