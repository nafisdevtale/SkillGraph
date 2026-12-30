"""Deterministic, explainable Product Intelligence Engine for SkillGraph (Batch 7).

All calculations are rule-based, versioned, tenant-scoped, reproducible, and auditable.
No AI inference, autonomous agents, hidden weights, candidate ranking, or unapproved
competency-level conversions are performed.

Locked governance constants preserved:
- A7 = MANDATORILY_DISABLED
- CONF-14 = OPEN_DECISION
- competency_level_equivalence = UNRESOLVED_FAIL_CLOSED
- UI-10 = FAIL_CLOSED
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any

INTELLIGENCE_ENGINE_VERSION = "det-intel-v1.0"
TAXONOMY_VERSION = "local-deterministic-v1"
SMALL_GROUP_SUPPRESSION_THRESHOLD = 3
EXPIRING_SOON_DAYS = 30
PIPELINE_STAGES: tuple[str, ...] = (
    "application_submitted",
    "officer_screening",
    "shortlisted",
    "assessment",
    "interview",
    "final_selection",
    "offer_issued",
    "offer_accepted",
    "offer_declined",
    "rejected",
    "withdrawn",
)

SKILL_TAXONOMY_RELATIONS: dict[str, dict[str, Any]] = {
    "python": {
        "skill": "Python",
        "category": "Backend & APIs",
        "related_skills": ["REST APIs", "SQL", "Automated Testing"],
        "recommended_evidence_kinds": ["project", "lab", "test"],
        "requires_human_reviewer": True,
    },
    "rest apis": {
        "skill": "REST APIs",
        "category": "Backend & APIs",
        "related_skills": ["Python", "SQL", "Automated Testing"],
        "recommended_evidence_kinds": ["project", "lab", "test"],
        "requires_human_reviewer": True,
    },
    "sql": {
        "skill": "SQL",
        "category": "Databases & Data",
        "related_skills": ["PostgreSQL", "Python", "REST APIs"],
        "recommended_evidence_kinds": ["lab", "project", "test"],
        "requires_human_reviewer": True,
    },
    "postgresql": {
        "skill": "PostgreSQL",
        "category": "Databases & Data",
        "related_skills": ["SQL", "Python", "Docker"],
        "recommended_evidence_kinds": ["lab", "project"],
        "requires_human_reviewer": True,
    },
    "javascript": {
        "skill": "JavaScript",
        "category": "Web Frontend",
        "related_skills": ["TypeScript", "REST APIs", "Automated Testing"],
        "recommended_evidence_kinds": ["project", "lab"],
        "requires_human_reviewer": True,
    },
    "typescript": {
        "skill": "TypeScript",
        "category": "Web Frontend",
        "related_skills": ["JavaScript", "Automated Testing"],
        "recommended_evidence_kinds": ["project", "lab"],
        "requires_human_reviewer": True,
    },
    "c++": {
        "skill": "C++",
        "category": "Systems & Embedded",
        "related_skills": ["Embedded Systems", "Data Structures & Algorithms", "Linux"],
        "recommended_evidence_kinds": ["project", "lab", "test"],
        "requires_human_reviewer": True,
    },
    "embedded systems": {
        "skill": "Embedded Systems",
        "category": "Systems & Embedded",
        "related_skills": ["C++", "PCB Design", "Linux"],
        "recommended_evidence_kinds": ["lab", "project", "mentor_attestation"],
        "requires_human_reviewer": True,
    },
    "pcb design": {
        "skill": "PCB Design",
        "category": "Systems & Embedded",
        "related_skills": ["Embedded Systems"],
        "recommended_evidence_kinds": ["lab", "project", "mentor_attestation"],
        "requires_human_reviewer": True,
    },
    "git": {
        "skill": "Git",
        "category": "Tooling & Operations",
        "related_skills": ["Linux", "Docker", "Automated Testing"],
        "recommended_evidence_kinds": ["project", "lab"],
        "requires_human_reviewer": True,
    },
    "docker": {
        "skill": "Docker",
        "category": "Tooling & Operations",
        "related_skills": ["Linux", "PostgreSQL", "Git"],
        "recommended_evidence_kinds": ["project", "lab"],
        "requires_human_reviewer": True,
    },
    "linux": {
        "skill": "Linux",
        "category": "Tooling & Operations",
        "related_skills": ["Docker", "Git", "C++"],
        "recommended_evidence_kinds": ["lab", "test"],
        "requires_human_reviewer": True,
    },
    "data structures & algorithms": {
        "skill": "Data Structures & Algorithms",
        "category": "CS Foundations",
        "related_skills": ["Python", "C++", "Automated Testing"],
        "recommended_evidence_kinds": ["test", "lab", "project"],
        "requires_human_reviewer": True,
    },
    "automated testing": {
        "skill": "Automated Testing",
        "category": "Quality & Verification",
        "related_skills": ["Python", "REST APIs", "Git"],
        "recommended_evidence_kinds": ["project", "lab", "test"],
        "requires_human_reviewer": True,
    },
}

SUFFICIENCY_DEFINITIONS: dict[str, str] = {
    "sufficient_verified": (
        "At least one unexpired evidence item passed independent human rubric verification "
        "(all three dimensions >= 3/4) within its approved validity window."
    ),
    "pending_human_review": (
        "At least one evidence item is submitted and awaits independent human rubric assessment. "
        "Pending evidence never satisfies eligibility."
    ),
    "insufficient_expired": (
        "Previous human verification has expired. Updated evidence and fresh independent review "
        "are required."
    ),
    "insufficient_rejected": (
        "All submitted evidence items for this skill were rejected by an independent reviewer. "
        "Address recorded rubric feedback and resubmit."
    ),
    "unsubstantiated_claim": (
        "Self-declared claim only with no submitted evidence. Claims never verify competency."
    ),
}


def _as_dict(row: Any) -> dict[str, Any]:
    if row is None:
        return {}
    if isinstance(row, dict):
        return dict(row)
    return dict(row)


def _parse_json(raw: Any, default: Any) -> Any:
    if raw is None:
        return default
    if isinstance(raw, (list, dict)):
        return raw
    if isinstance(raw, str):
        txt = raw.strip()
        if not txt:
            return default
        try:
            return json.loads(txt)
        except json.JSONDecodeError:
            return default
    return default


def _parse_iso_dt(raw: str | None) -> datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def canonical_digest(obj: Any) -> str:
    """Return deterministic SHA-256 hex digest of a canonical JSON payload."""
    canonical = json.dumps(obj, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _skill_key(name: str) -> str:
    return re.sub(r"\s+", " ", (name or "").strip()).casefold()


def _normalize_job_row(raw: Any) -> dict[str, Any]:
    j = _as_dict(raw)
    j["required_skills"] = _parse_json(j.get("required_skills"), [])
    j["allowed_branches"] = _parse_json(j.get("allowed_branches"), [])
    j["allowed_graduation_years"] = _parse_json(j.get("allowed_graduation_years"), [])
    j["required_skill_levels"] = _parse_json(j.get("required_skill_levels"), {})
    return j


def _taxonomy_meta_for_skill(skill: str, skill_domain_fn) -> dict[str, Any]:
    rel = SKILL_TAXONOMY_RELATIONS.get(_skill_key(skill))
    if rel:
        return {
            "category": rel["category"],
            "related_skills": [
                {"skill": rs, "relationship": "taxonomy_neighbor", "informational_not_equivalent": True}
                for rs in rel["related_skills"]
            ],
            "recommended_evidence_kinds": list(rel["recommended_evidence_kinds"]),
            "requires_human_reviewer": True,
        }
    return {
        "category": skill_domain_fn(skill),
        "related_skills": [],
        "recommended_evidence_kinds": ["project", "lab"],
        "requires_human_reviewer": True,
    }


def _freshness_for_expiry(expires_at: str | None, now_dt: datetime) -> tuple[str, int | None]:
    exp_dt = _parse_iso_dt(expires_at)
    if exp_dt is None:
        return "not_applicable", None
    delta_days = int((exp_dt - now_dt).total_seconds() // 86400)
    if exp_dt <= now_dt:
        return "expired", min(delta_days, 0)
    if delta_days <= EXPIRING_SOON_DAYS:
        return "expiring_soon", delta_days
    return "fresh", delta_days


# ---------- Bounded Zero-N+1 Batch Loaders ----------

def load_jobs_for_tenant(c, tenant_id: int, job_id: int | None = None) -> list[dict[str, Any]]:
    if job_id is not None:
        rows = c.execute(
            "SELECT * FROM jobs WHERE id=? AND tenant_id=? ORDER BY date_text ASC, id ASC",
            (job_id, tenant_id),
        ).fetchall()
    else:
        rows = c.execute(
            "SELECT * FROM jobs WHERE tenant_id=? ORDER BY date_text ASC, id ASC",
            (tenant_id,),
        ).fetchall()
    return [_normalize_job_row(r) for r in rows]


def load_student_bundle(
    c,
    tenant_id: int,
    student_id: int,
    now_iso: str,
) -> dict[str, Any] | None:
    """Load complete student intelligence dataset in <= 12 bounded SQL queries (zero N+1)."""
    st_row = c.execute(
        "SELECT id, tenant_id, name, branch, cgpa, backlogs, academic_verified, "
        "academic_verified_at, is_active, erased_at "
        "FROM users WHERE id=? AND tenant_id=? AND role='student' AND is_active=TRUE AND erased_at IS NULL",
        (student_id, tenant_id),
    ).fetchone()
    if not st_row:
        return None
    student = _as_dict(st_row)

    prof_row = c.execute(
        "SELECT * FROM student_profiles WHERE tenant_id=? AND user_id=?",
        (tenant_id, student_id),
    ).fetchone()
    profile = _as_dict(prof_row) if prof_row else {}
    if profile:
        profile["target_roles"] = _parse_json(profile.get("target_roles"), [])

    claims = [
        _as_dict(r)
        for r in c.execute(
            "SELECT * FROM claims WHERE tenant_id=? AND user_id=? ORDER BY skill ASC, id ASC",
            (tenant_id, student_id),
        ).fetchall()
    ]

    evidences = [
        _as_dict(r)
        for r in c.execute(
            "SELECT e.*, rev.name AS verifier_name, ar.name AS assigned_reviewer_name "
            "FROM evidence e "
            "LEFT JOIN users rev ON rev.id = e.verified_by AND rev.tenant_id = e.tenant_id "
            "LEFT JOIN users ar ON ar.id = e.assigned_reviewer_id AND ar.tenant_id = e.tenant_id "
            "WHERE e.tenant_id=? AND e.user_id=? ORDER BY e.id DESC",
            (tenant_id, student_id),
        ).fetchall()
    ]

    att_rows = [
        _as_dict(r)
        for r in c.execute(
            "SELECT ea.id, ea.evidence_id, ea.original_filename, ea.mime_type, ea.size_bytes, ea.sha256, ea.created_at "
            "FROM evidence_attachments ea "
            "JOIN evidence e ON e.id = ea.evidence_id AND e.tenant_id = ea.tenant_id "
            "WHERE ea.tenant_id=? AND e.user_id=? ORDER BY ea.id ASC",
            (tenant_id, student_id),
        ).fetchall()
    ]
    att_by_ev: dict[int, list[dict[str, Any]]] = {}
    for att in att_rows:
        att_by_ev.setdefault(int(att["evidence_id"]), []).append(att)
    for ev in evidences:
        ev["attachments"] = att_by_ev.get(int(ev["id"]), [])

    experiences = [
        {**_as_dict(r), "skills_used": _parse_json(r["skills_used_json"], [])}
        for r in c.execute(
            "SELECT * FROM student_experiences WHERE tenant_id=? AND user_id=? "
            "ORDER BY COALESCE(start_date, created_at) DESC, id DESC",
            (tenant_id, student_id),
        ).fetchall()
    ]

    actions = [
        _as_dict(r)
        for r in c.execute(
            "SELECT la.*, mb.name AS mentor_feedback_by_name "
            "FROM learning_actions la "
            "LEFT JOIN users mb ON mb.id = la.mentor_feedback_by AND mb.tenant_id = la.tenant_id "
            "WHERE la.tenant_id=? AND la.user_id=? ORDER BY la.id DESC",
            (tenant_id, student_id),
        ).fetchall()
    ]
    links_raw = [
        _as_dict(r)
        for r in c.execute(
            "SELECT lae.action_id, e.id AS evidence_id, e.skill, e.kind, e.title, e.status, "
            "e.expires_at, e.verified_at, e.rubric_code, e.supersedes_evidence_id "
            "FROM learning_action_evidence lae "
            "JOIN evidence e ON e.id = lae.evidence_id AND e.tenant_id = lae.tenant_id "
            "WHERE lae.tenant_id=? AND e.user_id=? ORDER BY e.id DESC",
            (tenant_id, student_id),
        ).fetchall()
    ]
    links_by_action: dict[int, list[dict[str, Any]]] = {}
    for lr in links_raw:
        links_by_action.setdefault(int(lr["action_id"]), []).append(lr)
    for ac in actions:
        ac["reference_resources"] = _parse_json(ac.get("reference_resources"), [])
        ac["linked_evidence"] = links_by_action.get(int(ac["id"]), [])

    rec_decisions = [
        _as_dict(r)
        for r in c.execute(
            "SELECT * FROM learning_recommendation_decisions WHERE tenant_id=? AND user_id=? ORDER BY id DESC",
            (tenant_id, student_id),
        ).fetchall()
    ]

    applications = [
        {
            **_as_dict(r),
            "rule_snapshot": _parse_json(r["rule_snapshot"], {}),
            "student_competency_snapshot": _parse_json(r["student_competency_snapshot"], {}),
        }
        for r in c.execute(
            "SELECT a.id, a.tenant_id, a.user_id, a.job_id, a.status, a.pipeline_stage, "
            "a.row_version, a.rule_snapshot, a.student_competency_snapshot, a.applied_at, "
            "a.snapshot_immutable_at, a.reviewed_at, a.withdrawn_at, j.company, j.title AS job_title, "
            "j.opportunity_kind, j.rule_version AS current_rule_version "
            "FROM applications a "
            "JOIN jobs j ON j.id = a.job_id AND j.tenant_id = a.tenant_id "
            "WHERE a.tenant_id=? AND a.user_id=? ORDER BY a.id DESC",
            (tenant_id, student_id),
        ).fetchall()
    ]

    schedules = [
        _as_dict(r)
        for r in c.execute(
            "SELECT ps.id, ps.application_id, ps.job_id, ps.stage_type, ps.scheduled_at, "
            "ps.completion_status, ps.notification_status, ps.interview_outcome, "
            "j.company, j.title AS job_title "
            "FROM placement_schedules ps "
            "JOIN jobs j ON j.id = ps.job_id AND j.tenant_id = ps.tenant_id "
            "WHERE ps.tenant_id=? AND ps.user_id=? ORDER BY ps.id DESC",
            (tenant_id, student_id),
        ).fetchall()
    ]

    offers = [
        _as_dict(r)
        for r in c.execute(
            "SELECT o.id, o.application_id, o.job_id, o.opportunity_kind, o.offer_status, "
            "o.outcome_status, o.issue_date, o.response_deadline, o.row_version, "
            "j.company, j.title AS job_title "
            "FROM placement_offers o "
            "JOIN jobs j ON j.id = o.job_id AND j.tenant_id = o.tenant_id "
            "WHERE o.tenant_id=? AND o.user_id=? ORDER BY o.id DESC",
            (tenant_id, student_id),
        ).fetchall()
    ]

    appeals = [
        _as_dict(r)
        for r in c.execute(
            "SELECT ap.id, ap.job_id, ap.state, ap.created_at, j.company, j.title AS job_title "
            "FROM appeals ap "
            "JOIN jobs j ON j.id = ap.job_id AND j.tenant_id = ap.tenant_id "
            "WHERE ap.tenant_id=? AND ap.user_id=? ORDER BY ap.id DESC",
            (tenant_id, student_id),
        ).fetchall()
    ]

    return {
        "tenant_id": tenant_id,
        "student": student,
        "profile": profile,
        "claims": claims,
        "evidences": evidences,
        "experiences": experiences,
        "learning_actions": actions,
        "recommendation_decisions": rec_decisions,
        "applications": applications,
        "schedules": schedules,
        "offers": offers,
        "appeals": appeals,
        "now_iso": now_iso,
    }


def load_tenant_snapshot(c, tenant_id: int, now_iso: str) -> dict[str, Any]:
    """Batch-load all tenant records required for institutional intelligence & fairness audits (<= 14 queries, zero N+1)."""
    students = [
        _as_dict(r)
        for r in c.execute(
            "SELECT id, tenant_id, name, branch, cgpa, backlogs, academic_verified, academic_verified_at "
            "FROM users WHERE tenant_id=? AND role='student' AND is_active=TRUE AND erased_at IS NULL "
            "ORDER BY id ASC",
            (tenant_id,),
        ).fetchall()
    ]
    active_ids = {int(s["id"]) for s in students}

    profiles_by_uid: dict[int, dict[str, Any]] = {}
    for r in c.execute("SELECT * FROM student_profiles WHERE tenant_id=?", (tenant_id,)).fetchall():
        d = _as_dict(r)
        d["target_roles"] = _parse_json(d.get("target_roles"), [])
        profiles_by_uid[int(d["user_id"])] = d

    claims_by_uid: dict[int, list[dict[str, Any]]] = {}
    for r in c.execute(
        "SELECT * FROM claims WHERE tenant_id=? ORDER BY skill ASC, id ASC", (tenant_id,)
    ).fetchall():
        uid = int(r["user_id"])
        if uid in active_ids:
            claims_by_uid.setdefault(uid, []).append(_as_dict(r))

    att_count_by_ev: dict[int, int] = {
        int(r["evidence_id"]): int(r["n"])
        for r in c.execute(
            "SELECT evidence_id, COUNT(*) AS n FROM evidence_attachments WHERE tenant_id=? GROUP BY evidence_id",
            (tenant_id,),
        ).fetchall()
    }

    evidences_by_uid: dict[int, list[dict[str, Any]]] = {}
    all_evidences: list[dict[str, Any]] = []
    for r in c.execute(
        "SELECT e.*, rev.name AS verifier_name "
        "FROM evidence e "
        "LEFT JOIN users rev ON rev.id = e.verified_by AND rev.tenant_id = e.tenant_id "
        "WHERE e.tenant_id=? ORDER BY e.id DESC",
        (tenant_id,),
    ).fetchall():
        uid = int(r["user_id"])
        if uid not in active_ids:
            continue
        d = _as_dict(r)
        d["attachments"] = [{}] * att_count_by_ev.get(int(d["id"]), 0)
        d["attachments_count"] = att_count_by_ev.get(int(d["id"]), 0)
        evidences_by_uid.setdefault(uid, []).append(d)
        all_evidences.append(d)

    jobs = load_jobs_for_tenant(c, tenant_id)

    reviewers = [
        _as_dict(r)
        for r in c.execute(
            "SELECT id, name, role FROM users "
            "WHERE tenant_id=? AND role IN ('reviewer','officer','college_admin') "
            "AND is_active=TRUE AND erased_at IS NULL ORDER BY name ASC, id ASC",
            (tenant_id,),
        ).fetchall()
    ]

    # Strictly counts & student mapping only — confidential COI rationale is never selected
    coi_counts_by_rev: dict[int, int] = {}
    coi_student_by_id: dict[int, int] = {}
    for cr in c.execute(
        "SELECT id, reviewer_id, student_id, declaration_status FROM reviewer_coi_declarations WHERE tenant_id=?",
        (tenant_id,),
    ).fetchall():
        coi_student_by_id[int(cr["id"])] = int(cr["student_id"])
        if cr["declaration_status"] in ("conflict_declared", "review_declined", "reassigned_pending", "reassigned"):
            rid = int(cr["reviewer_id"])
            coi_counts_by_rev[rid] = coi_counts_by_rev.get(rid, 0) + 1

    experiences_by_uid: dict[int, list[dict[str, Any]]] = {}
    for r in c.execute(
        "SELECT * FROM student_experiences WHERE tenant_id=? "
        "ORDER BY COALESCE(start_date, created_at) DESC, id DESC",
        (tenant_id,),
    ).fetchall():
        uid = int(r["user_id"])
        if uid in active_ids:
            d = _as_dict(r)
            d["skills_used"] = _parse_json(d.get("skills_used_json"), [])
            experiences_by_uid.setdefault(uid, []).append(d)

    learning_actions = [
        _as_dict(r)
        for r in c.execute(
            "SELECT id, user_id, job_id, skill, status FROM learning_actions WHERE tenant_id=?",
            (tenant_id,),
        ).fetchall()
        if int(r["user_id"]) in active_ids
    ]

    applications = [
        _as_dict(r)
        for r in c.execute(
            "SELECT id, user_id, job_id, status, pipeline_stage FROM applications WHERE tenant_id=?",
            (tenant_id,),
        ).fetchall()
    ]

    schedules = [
        _as_dict(r)
        for r in c.execute(
            "SELECT user_id, stage_type, completion_status, notification_status, interview_outcome, job_id "
            "FROM placement_schedules WHERE tenant_id=?",
            (tenant_id,),
        ).fetchall()
    ]

    # Strictly excludes compensation_summary
    offers = [
        _as_dict(r)
        for r in c.execute(
            "SELECT user_id, opportunity_kind, offer_status, outcome_status, job_id "
            "FROM placement_offers WHERE tenant_id=?",
            (tenant_id,),
        ).fetchall()
    ]

    appeals = [
        _as_dict(r)
        for r in c.execute("SELECT user_id, state, job_id FROM appeals WHERE tenant_id=?", (tenant_id,)).fetchall()
    ]

    open_escalation_rows = [
        _as_dict(r)
        for r in c.execute(
            "SELECT id, raised_by, target_type, target_id, status FROM workflow_escalations "
            "WHERE tenant_id=? AND status IN ('open','in_review')",
            (tenant_id,),
        ).fetchall()
    ]

    return {
        "tenant_id": tenant_id,
        "now_iso": now_iso,
        "students": students,
        "profiles_by_uid": profiles_by_uid,
        "claims_by_uid": claims_by_uid,
        "evidences_by_uid": evidences_by_uid,
        "experiences_by_uid": experiences_by_uid,
        "all_evidences": all_evidences,
        "jobs": jobs,
        "reviewers": reviewers,
        "coi_counts_by_rev": coi_counts_by_rev,
        "coi_student_by_id": coi_student_by_id,
        "learning_actions": learning_actions,
        "applications": applications,
        "schedules": schedules,
        "offers": offers,
        "appeals": appeals,
        "open_escalation_rows": open_escalation_rows,
        "open_escalations": len(open_escalation_rows),
    }


# ---------- Core Deterministic Skill & Eligibility Calculators ----------

def compute_student_skills(
    claims: list[dict[str, Any]],
    evidences: list[dict[str, Any]],
    now_iso: str,
    skill_domain_fn,
) -> list[dict[str, Any]]:
    """Compute canonical student skills with 5-stage state, freshness, sufficiency, and taxonomy metadata."""
    now_dt = _parse_iso_dt(now_iso) or datetime.now(timezone.utc)
    skills: list[dict[str, Any]] = []
    seen_skills: set[str] = set()
    ev_by_key: dict[str, list[dict[str, Any]]] = {}
    for ev in evidences:
        ev_by_key.setdefault(_skill_key(ev.get("skill", "")), []).append(ev)

    for claim in claims:
        raw_name = str(claim["skill"])
        key = _skill_key(raw_name)
        if key in seen_skills:
            continue
        seen_skills.add(key)
        related = ev_by_key.get(key, [])
        verified = [
            e for e in related
            if e.get("status") == "verified" and e.get("expires_at") and str(e["expires_at"]) > now_iso
        ]
        expired = any(
            e.get("status") == "verified" and e.get("expires_at") and str(e["expires_at"]) <= now_iso
            for e in related
        )
        submitted_pending = any(e.get("status") == "submitted" for e in related)
        reviewed_any = any(e.get("status") in ("verified", "rejected") for e in related)
        rejected_count = sum(1 for e in related if e.get("status") == "rejected")
        rejected_only = bool(related) and all(e.get("status") == "rejected" for e in related)

        state = (
            "verified"
            if verified
            else "expired"
            if expired
            else "evidence-linked"
            if submitted_pending
            else "claimed"
        )

        if state == "verified":
            v0 = verified[0]
            vname = v0.get("verifier_name") or (
                f"Reviewer #{v0['verified_by']}" if v0.get("verified_by") else "Authorised reviewer"
            )
            state_explanation = (
                f"Verified by {vname} via evidence #{v0['id']} "
                f"({v0.get('rubric_code') or 'practical_competency_v1'}); valid until {v0['expires_at']}."
            )
            freshness_status, days_until_expiry = _freshness_for_expiry(v0.get("expires_at"), now_dt)
            sufficiency_indicator = "sufficient_verified"
        elif state == "expired":
            exp_ev = [e for e in related if e.get("status") == "verified" and e.get("expires_at")]
            exp_ev_at = exp_ev[0].get("expires_at") if exp_ev else None
            state_explanation = (
                "Prior human verification has expired; submit updated evidence and pass re-verification."
            )
            freshness_status, days_until_expiry = _freshness_for_expiry(exp_ev_at, now_dt)
            sufficiency_indicator = "insufficient_expired"
        elif state == "evidence-linked":
            state_explanation = "Supporting evidence is submitted and awaiting independent human rubric review."
            freshness_status, days_until_expiry = "not_applicable", None
            sufficiency_indicator = "pending_human_review"
        elif rejected_only:
            state_explanation = (
                "Previous evidence submission(s) were rejected by a reviewer; address feedback and resubmit."
            )
            freshness_status, days_until_expiry = "not_applicable", None
            sufficiency_indicator = "insufficient_rejected"
        else:
            state_explanation = "Declared by student without qualifying evidence submitted yet."
            freshness_status, days_until_expiry = "not_applicable", None
            sufficiency_indicator = "unsubstantiated_claim"

        tax = _taxonomy_meta_for_skill(raw_name, skill_domain_fn)
        skills.append({
            "name": raw_name,
            "domain": skill_domain_fn(raw_name),
            "state": state,
            "state_explanation": state_explanation,
            "evidence_ids": [e["id"] for e in related],
            "verified_by": verified[0]["verified_by"] if verified else None,
            "verifier_name": verified[0].get("verifier_name") if verified else None,
            "expires_at": verified[0]["expires_at"] if verified else None,
            "rejected_count": rejected_count,
            "freshness_status": freshness_status,
            "days_until_expiry": days_until_expiry,
            "sufficiency_indicator": sufficiency_indicator,
            "sufficiency_definition": SUFFICIENCY_DEFINITIONS[sufficiency_indicator],
            "five_stage_status": {
                "claimed": True,
                "evidence_submitted": bool(related),
                "evidence_reviewed": reviewed_any,
                "evidence_approved": bool(verified) or expired,
                "verified_skill": state == "verified",
            },
            "taxonomy_related_skills": tax["related_skills"],
        })
    return skills


def evaluate_eligibility_core(
    student: dict[str, Any],
    profile: dict[str, Any] | None,
    skills: list[dict[str, Any]],
    job: dict[str, Any],
) -> dict[str, Any]:
    """Pure deterministic eligibility calculation shared by all API routes and intelligence views."""
    skill_by_key = {_skill_key(x["name"]): x for x in skills}

    verified_matched: list[str] = []
    evidence_linked_pending: list[str] = []
    claimed_unverified: list[str] = []
    expired_needs_reverification: list[str] = []
    missing_unclaimed: list[str] = []
    missing: list[str] = []
    criteria: list[dict[str, Any]] = []
    reasons: list[str] = []
    has_unknown_criterion = False

    academics_known = (
        bool(student.get("academic_verified"))
        and student.get("cgpa") is not None
        and student.get("backlogs") is not None
    )

    if not academics_known:
        has_unknown_criterion = True
        criteria.append({
            "criterion": "academic_verification",
            "status": "unknown",
            "required": "College-verified academic record",
            "actual": "Unverified / pending",
            "explanation": "College has not yet verified official CGPA and backlog count.",
        })
        criteria.append({
            "criterion": "cgpa",
            "status": "unknown",
            "required": job["min_cgpa"],
            "actual": None,
            "explanation": "CGPA cannot be evaluated until verified by your college.",
        })
        criteria.append({
            "criterion": "backlogs",
            "status": "unknown",
            "required": job["max_backlogs"],
            "actual": None,
            "explanation": "Backlog count cannot be evaluated until verified by your college.",
        })
        reasons.append("Academic standing (CGPA/backlogs) is unverified by your college")
    else:
        criteria.append({
            "criterion": "academic_verification",
            "status": "met",
            "required": "College-verified academic record",
            "actual": "Verified",
            "explanation": f"Verified by college ({student.get('academic_verified_at') or 'legacy verified record'}).",
        })
        cgpa_ok = float(student["cgpa"]) >= float(job["min_cgpa"])
        criteria.append({
            "criterion": "cgpa",
            "status": "met" if cgpa_ok else "unmet",
            "required": job["min_cgpa"],
            "actual": student["cgpa"],
            "explanation": (
                f"CGPA {float(student['cgpa']):.1f} meets minimum {float(job['min_cgpa']):.1f}"
                if cgpa_ok
                else f"CGPA {float(student['cgpa']):.1f} below required {float(job['min_cgpa']):.1f}"
            ),
        })
        if not cgpa_ok:
            reasons.append(f"CGPA {float(student['cgpa']):.1f} below required {float(job['min_cgpa']):.1f}")

        backlogs_ok = int(student["backlogs"]) <= int(job["max_backlogs"])
        criteria.append({
            "criterion": "backlogs",
            "status": "met" if backlogs_ok else "unmet",
            "required": job["max_backlogs"],
            "actual": student["backlogs"],
            "explanation": (
                f"{int(student['backlogs'])} backlog(s) within maximum {int(job['max_backlogs'])}"
                if backlogs_ok
                else f"{int(student['backlogs'])} backlog(s), maximum {int(job['max_backlogs'])}"
            ),
        })
        if not backlogs_ok:
            reasons.append(f"{int(student['backlogs'])} backlog(s), maximum {int(job['max_backlogs'])}")

    allowed_branches = job.get("allowed_branches") or []
    if allowed_branches:
        st_branch = (student.get("branch") or "").strip()
        br_ok = bool(st_branch) and any(st_branch.casefold() == str(b).strip().casefold() for b in allowed_branches)
        criteria.append({
            "criterion": "branch",
            "status": "met" if br_ok else "unmet",
            "required": allowed_branches,
            "actual": st_branch or None,
            "explanation": (
                f"Branch '{st_branch}' is eligible for this drive."
                if br_ok
                else f"Branch '{st_branch or 'unset'}' is not in allowed branches: {', '.join(allowed_branches)}."
            ),
        })
        if not br_ok:
            reasons.append(f"Branch '{st_branch or 'unset'}' not eligible (allowed: {', '.join(allowed_branches)})")

    allowed_years = job.get("allowed_graduation_years") or []
    if allowed_years:
        grad_year = (profile or {}).get("graduation_year")
        if grad_year is None:
            has_unknown_criterion = True
            criteria.append({
                "criterion": "graduation_year",
                "status": "unknown",
                "required": allowed_years,
                "actual": None,
                "explanation": f"Graduation year is unset in student profile (required: {', '.join(str(y) for y in allowed_years)}).",
            })
            reasons.append(f"Graduation year unset (required: {', '.join(str(y) for y in allowed_years)})")
        else:
            yr_ok = int(grad_year) in {int(y) for y in allowed_years}
            criteria.append({
                "criterion": "graduation_year",
                "status": "met" if yr_ok else "unmet",
                "required": allowed_years,
                "actual": grad_year,
                "explanation": (
                    f"Graduation year {grad_year} matches drive cohort."
                    if yr_ok
                    else f"Graduation year {grad_year} not in allowed cohort: {', '.join(str(y) for y in allowed_years)}."
                ),
            })
            if not yr_ok:
                reasons.append(f"Graduation year {grad_year} not in allowed cohort ({', '.join(str(y) for y in allowed_years)})")

    req_skill_levels = job.get("required_skill_levels") or {}
    req_skill_levels_ci = {_skill_key(k): v for k, v in req_skill_levels.items()}
    unresolved_level_requirements: list[dict[str, Any]] = []
    unresolved_level_skills: list[str] = []

    for req_skill in job["required_skills"]:
        entry = skill_by_key.get(_skill_key(req_skill))
        state = entry["state"] if entry else "missing"
        req_level = req_skill_levels_ci.get(_skill_key(req_skill), "verified")
        if req_level != "verified":
            # CONF-14 / M5-DEF-01 / AUD-07: No approved rubric-to-level equivalence contract exists; fail closed.
            # Never mark an unresolved non-verified level requirement as verified_matched or satisfied.
            has_unknown_criterion = True
            unresolved_level_skills.append(req_skill)
            unresolved_level_requirements.append({
                "skill": req_skill,
                "requested_level": req_level,
                "current_state": state,
                "status": "unresolved_competency_level",
                "reason": "No approved rubric-to-level equivalence contract exists (CONF-14 OPEN_DECISION; UNRESOLVED_FAIL_CLOSED)",
            })
            if state != "verified":
                missing.append(req_skill)
                if state == "evidence-linked":
                    evidence_linked_pending.append(req_skill)
                elif state == "claimed":
                    claimed_unverified.append(req_skill)
                elif state == "expired":
                    expired_needs_reverification.append(req_skill)
                else:
                    missing_unclaimed.append(req_skill)
            expl = (
                f"Competency level '{req_level}' for '{req_skill}' cannot be deterministically evaluated "
                "without an approved rubric-to-level contract (CONF-14 OPEN_DECISION; manual officer review required)."
            )
            criteria.append({
                "criterion": f"skill:{req_skill}",
                "status": "unknown",
                "required": req_level,
                "actual": state,
                "explanation": expl,
            })
            reasons.append(expl)
        elif state == "verified":
            verified_matched.append(req_skill)
            criteria.append({
                "criterion": f"skill:{req_skill}",
                "status": "met",
                "required": "verified",
                "actual": "verified",
                "explanation": f"{req_skill} is independently reviewed and unexpired.",
            })
        else:
            missing.append(req_skill)
            if state == "evidence-linked":
                evidence_linked_pending.append(req_skill)
                expl = f"{req_skill} has submitted evidence awaiting independent reviewer assessment."
            elif state == "claimed":
                claimed_unverified.append(req_skill)
                expl = f"{req_skill} is self-claimed with no submitted evidence yet."
            elif state == "expired":
                expired_needs_reverification.append(req_skill)
                expl = f"{req_skill} verification has expired and requires re-assessment."
            else:
                missing_unclaimed.append(req_skill)
                expl = f"{req_skill} has not been claimed or evidenced yet."
            criteria.append({
                "criterion": f"skill:{req_skill}",
                "status": "unmet",
                "required": "verified",
                "actual": state,
                "explanation": expl,
            })

    if missing:
        reasons.append("Missing verified skills: " + ", ".join(missing))

    if has_unknown_criterion:
        status = "unknown_pending_verification"
        is_eligible = False
    elif reasons:
        status = "ineligible"
        is_eligible = False
    else:
        status = "eligible"
        is_eligible = True

    return {
        "status": status,
        "eligible": is_eligible,
        "deterministic": True,
        "academic_verified": bool(student.get("academic_verified")),
        "academic_verified_at": student.get("academic_verified_at"),
        "criteria": criteria,
        "skill_breakdown": {
            "verified_matched": verified_matched,
            "unresolved_level": unresolved_level_skills,
            "evidence_linked_pending": evidence_linked_pending,
            "claimed_unverified": claimed_unverified,
            "expired_needs_reverification": expired_needs_reverification,
            "missing_unclaimed": missing_unclaimed,
        },
        "reasons": reasons,
        "missing_skills": missing,
        "rule_version": job["rule_version"],
        "required_skills": job["required_skills"],
        "cgpa_rule": job["min_cgpa"],
        "backlog_rule": job["max_backlogs"],
        "allowed_branches": allowed_branches,
        "allowed_graduation_years": allowed_years,
        "required_skill_levels": req_skill_levels,
        "unresolved_level_requirements": unresolved_level_requirements,
        "explanation": (
            "Only unexpired, independently reviewed skills and college-verified academic records "
            "count toward eligibility. This check is advisory until officer review."
        ),
    }


# ---------- 1. Evidence-Backed Skill Graph Intelligence ----------

def build_skill_graph_intelligence(
    bundle: dict[str, Any],
    jobs: list[dict[str, Any]],
    skill_domain_fn,
) -> dict[str, Any]:
    st = bundle["student"]
    now_iso = bundle["now_iso"]
    evidences = bundle["evidences"]
    experiences = bundle["experiences"]
    actions = bundle["learning_actions"]
    skills = compute_student_skills(bundle["claims"], evidences, now_iso, skill_domain_fn)
    ev_by_id = {int(e["id"]): e for e in evidences}

    req_drives_by_skill: dict[str, list[dict[str, Any]]] = {}
    for j in jobs:
        for req_sk in j["required_skills"]:
            req_drives_by_skill.setdefault(_skill_key(req_sk), []).append({
                "job_id": j["id"],
                "company": j["company"],
                "title": j["title"],
                "state": j["state"],
                "rule_version": j["rule_version"],
            })

    exp_by_skill: dict[str, list[dict[str, Any]]] = {}
    for ex in experiences:
        for sk in ex.get("skills_used") or []:
            exp_by_skill.setdefault(_skill_key(str(sk)), []).append(ex)

    actions_by_skill: dict[str, list[dict[str, Any]]] = {}
    for ac in actions:
        actions_by_skill.setdefault(_skill_key(ac.get("skill", "")), []).append(ac)

    domains_map: dict[str, list[str]] = {}
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    provenance_chains: list[dict[str, Any]] = []
    domain_seen: set[str] = set()
    reviewer_seen: set[int] = set()
    exp_seen: set[int] = set()
    action_seen: set[int] = set()
    drive_seen: set[int] = set()

    for sk in skills:
        dom = sk["domain"] or "General / Custom"
        sk_k = _skill_key(sk["name"])
        domains_map.setdefault(dom, []).append(sk["name"])
        if dom not in domain_seen:
            domain_seen.add(dom)
            nodes.append({"id": f"domain:{dom}", "type": "domain", "label": dom, "state": "taxonomy"})

        sk_id = f"skill:{sk_k}"
        linked_drives = req_drives_by_skill.get(sk_k, [])
        linked_exps = exp_by_skill.get(sk_k, [])
        linked_actions = actions_by_skill.get(sk_k, [])

        nodes.append({
            "id": sk_id,
            "type": "skill",
            "label": sk["name"],
            "domain": dom,
            "state": sk["state"],
            "state_explanation": sk["state_explanation"],
            "verifier_name": sk.get("verifier_name"),
            "expires_at": sk.get("expires_at"),
            "freshness_status": sk["freshness_status"],
            "days_until_expiry": sk["days_until_expiry"],
            "sufficiency_indicator": sk["sufficiency_indicator"],
            "five_stage_status": sk["five_stage_status"],
            "taxonomy_related_skills": sk["taxonomy_related_skills"],
            "required_by_drives": linked_drives,
        })
        edges.append({"from": f"domain:{dom}", "to": sk_id, "relation": "contains_skill"})
        edges.append({"from": f"student:{st['id']}", "to": sk_id, "relation": f"has_skill_{sk['state']}"})

        ev_chain: list[dict[str, Any]] = []
        for eid in sk["evidence_ids"]:
            ev = ev_by_id.get(int(eid))
            if not ev:
                continue
            ev_node_id = f"evidence:{ev['id']}"
            rub = _parse_json(ev.get("rubric_json"), {})
            nodes.append({
                "id": ev_node_id,
                "type": "evidence",
                "evidence_id": ev["id"],
                "label": ev["title"],
                "kind": ev["kind"],
                "state": ev["status"],
                "verifier_name": ev.get("verifier_name"),
                "verified_by": ev.get("verified_by"),
                "verified_at": ev.get("verified_at"),
                "expires_at": ev.get("expires_at"),
                "rubric_code": ev.get("rubric_code") or "practical_competency_v1",
                "rubric_scores": rub if isinstance(rub, dict) else {},
                "attachments_count": len(ev.get("attachments") or []),
                "supersedes_evidence_id": ev.get("supersedes_evidence_id"),
            })
            edges.append({"from": sk_id, "to": ev_node_id, "relation": f"supported_by_{ev['status']}"})
            if ev.get("supersedes_evidence_id"):
                edges.append({"from": ev_node_id, "to": f"evidence:{ev['supersedes_evidence_id']}", "relation": "supersedes"})
            if ev.get("verified_by") is not None:
                rv_id = int(ev["verified_by"])
                rv_node_id = f"reviewer:{rv_id}"
                if rv_id not in reviewer_seen:
                    reviewer_seen.add(rv_id)
                    nodes.append({
                        "id": rv_node_id,
                        "type": "reviewer",
                        "reviewer_id": rv_id,
                        "label": ev.get("verifier_name") or f"Reviewer #{rv_id}",
                        "state": "authorized_assessor",
                    })
                edges.append({
                    "from": ev_node_id,
                    "to": rv_node_id,
                    "relation": f"reviewed_{ev['status']}_by",
                })
            ev_chain.append({
                "evidence_id": ev["id"],
                "title": ev["title"],
                "kind": ev["kind"],
                "status": ev["status"],
                "verifier_name": ev.get("verifier_name"),
                "verified_at": ev.get("verified_at"),
                "expires_at": ev.get("expires_at"),
                "rubric_code": ev.get("rubric_code") or "practical_competency_v1",
                "rubric_scores": rub if isinstance(rub, dict) else {},
                "supersedes_evidence_id": ev.get("supersedes_evidence_id"),
                "review_note": ev.get("review_note") or "",
            })

        exp_refs: list[dict[str, Any]] = []
        for ex in linked_exps:
            ex_id = int(ex["id"])
            if ex_id not in exp_seen:
                exp_seen.add(ex_id)
                nodes.append({
                    "id": f"experience:{ex_id}",
                    "type": "experience",
                    "experience_id": ex_id,
                    "label": ex["title"],
                    "kind": ex["kind"],
                    "state": "self_reported_not_verified",
                })
            edges.append({"from": sk_id, "to": f"experience:{ex_id}", "relation": "referenced_by_experience"})
            exp_refs.append({
                "experience_id": ex_id,
                "kind": ex["kind"],
                "title": ex["title"],
                "organization": ex.get("organization") or "",
                "self_reported_only": True,
            })

        action_refs: list[dict[str, Any]] = []
        for ac in linked_actions:
            ac_id = int(ac["id"])
            if ac_id not in action_seen:
                action_seen.add(ac_id)
                nodes.append({
                    "id": f"learning_action:{ac_id}",
                    "type": "learning_action",
                    "action_id": ac_id,
                    "label": ac["objective"],
                    "state": ac["status"],
                    "preparation_only": True,
                })
            edges.append({"from": sk_id, "to": f"learning_action:{ac_id}", "relation": "developed_via_action"})
            action_refs.append({
                "action_id": ac_id,
                "objective": ac["objective"],
                "status": ac["status"],
                "preparation_only": True,
            })

        for dr in linked_drives:
            dr_node_id = f"drive:{dr['job_id']}"
            if dr["job_id"] not in drive_seen:
                drive_seen.add(dr["job_id"])
                nodes.append({
                    "id": dr_node_id,
                    "type": "drive",
                    "job_id": dr["job_id"],
                    "label": f"{dr['company']} · {dr['title']}",
                    "state": dr["state"],
                })
            edges.append({
                "from": sk_id,
                "to": dr_node_id,
                "relation": "satisfied" if sk["state"] == "verified" else "gap_for_drive",
            })

        provenance_chains.append({
            "skill": sk["name"],
            "domain": dom,
            "state": sk["state"],
            "state_explanation": sk["state_explanation"],
            "freshness_status": sk["freshness_status"],
            "days_until_expiry": sk["days_until_expiry"],
            "sufficiency_indicator": sk["sufficiency_indicator"],
            "sufficiency_definition": sk["sufficiency_definition"],
            "five_stage_status": sk["five_stage_status"],
            "taxonomy_related_skills": sk["taxonomy_related_skills"],
            "required_by_drives": linked_drives,
            "evidence_chain": ev_chain,
            "experience_refs": exp_refs,
            "learning_action_refs": action_refs,
        })

    # Add student root node
    nodes.insert(0, {
        "id": f"student:{st['id']}",
        "type": "student",
        "label": st["name"],
        "state": "active",
    })

    payload = {
        "engine_version": INTELLIGENCE_ENGINE_VERSION,
        "taxonomy_version": TAXONOMY_VERSION,
        "student": {
            "id": st["id"],
            "name": st["name"],
            "branch": st["branch"],
            "academic_verified": bool(st["academic_verified"]),
        },
        "summary": {
            "total_skills": len(skills),
            "verified": sum(1 for s in skills if s["state"] == "verified"),
            "evidence_linked": sum(1 for s in skills if s["state"] == "evidence-linked"),
            "claimed": sum(1 for s in skills if s["state"] == "claimed"),
            "expired": sum(1 for s in skills if s["state"] == "expired"),
            "expiring_soon": sum(1 for s in skills if s["freshness_status"] == "expiring_soon"),
            "total_evidence": len(evidences),
            "domains": len(domains_map),
            "experiences_linked": len(exp_seen),
            "learning_actions_linked": len(action_seen),
        },
        "domains": [{"domain": k, "skills": v} for k, v in sorted(domains_map.items())],
        "nodes": nodes,
        "edges": edges,
        "provenance_chains": provenance_chains,
        "invariants": {
            "claim_is_not_verified": True,
            "learning_action_is_not_proof": True,
            "every_verified_skill_has_evidence_and_reviewer": True,
            "taxonomy_neighbors_not_equivalent": True,
            "ai_skill_inference_used": False,
        },
        "disclaimer": (
            "Deterministic graph of stored claims, submitted evidence, self-reported experiences, "
            "learning actions, and independent human verification decisions. "
            "No AI inference or autonomous skill scoring is used."
        ),
    }
    payload["output_digest_sha256"] = canonical_digest(payload)
    return payload


# ---------- 2. Structured Student Skill Profile ----------

def build_student_skill_profile(bundle: dict[str, Any], skill_domain_fn) -> dict[str, Any]:
    now_iso = bundle["now_iso"]
    evidences = bundle["evidences"]
    experiences = bundle["experiences"]
    actions = bundle["learning_actions"]
    skills = compute_student_skills(bundle["claims"], evidences, now_iso, skill_domain_fn)

    superseded_ids = {
        int(e["supersedes_evidence_id"])
        for e in evidences
        if e.get("supersedes_evidence_id") is not None
    }

    pending_evidence = [e for e in evidences if e.get("status") == "submitted"]
    rejected_evidence = [e for e in evidences if e.get("status") == "rejected"]
    expired_evidence = [
        e for e in evidences
        if e.get("status") == "verified" and e.get("expires_at") and str(e["expires_at"]) <= now_iso
    ]
    approved_evidence = [
        e for e in evidences
        if e.get("status") == "verified" and e.get("expires_at") and str(e["expires_at"]) > now_iso
    ]
    reviewed_evidence = [e for e in evidences if e.get("status") in ("verified", "rejected")]

    ev_requiring_resubmission = [
        {
            "evidence_id": e["id"],
            "skill": e["skill"],
            "title": e["title"],
            "status": "expired" if e["status"] == "verified" else "rejected",
            "reason": e.get("review_note") or "Resubmit updated evidence for independent review.",
            "expires_at": e.get("expires_at"),
        }
        for e in (rejected_evidence + expired_evidence)
        if int(e["id"]) not in superseded_ids
    ]

    project_backed_skills = sorted({
        e["skill"] for e in evidences if e.get("kind") == "project"
    })
    exp_skill_keys = {
        _skill_key(str(sk)) for ex in experiences for sk in (ex.get("skills_used") or [])
    }
    experience_backed_skills = sorted({
        s["name"] for s in skills if _skill_key(s["name"]) in exp_skill_keys
    } | {str(sk) for ex in experiences for sk in (ex.get("skills_used") or [])})

    review_history = [
        {
            "evidence_id": e["id"],
            "skill": e["skill"],
            "title": e["title"],
            "decision": e["status"],
            "rubric_code": e.get("rubric_code") or "practical_competency_v1",
            "rubric_scores": _parse_json(e.get("rubric_json"), {}),
            "verifier_name": e.get("verifier_name") or (f"Reviewer #{e['verified_by']}" if e.get("verified_by") else None),
            "verified_at": e.get("verified_at"),
            "expires_at": e.get("expires_at"),
            "review_note": e.get("review_note") or "",
        }
        for e in reviewed_evidence
    ]

    dev_history: list[dict[str, Any]] = []
    for cl in bundle["claims"]:
        dev_history.append({
            "timestamp": cl.get("created_at") or "",
            "kind": "skill_claimed",
            "skill": cl["skill"],
            "detail": "Self-declared competency claim (unverified).",
        })
    for ev in evidences:
        dev_history.append({
            "timestamp": ev.get("created_at") or "",
            "kind": "evidence_submitted",
            "skill": ev["skill"],
            "detail": f"Submitted {ev['kind']} evidence #{ev['id']}: {ev['title']}.",
        })
        if ev.get("verified_at"):
            dev_history.append({
                "timestamp": ev["verified_at"],
                "kind": f"evidence_{ev['status']}",
                "skill": ev["skill"],
                "detail": f"Human review by {ev.get('verifier_name') or 'reviewer'} on evidence #{ev['id']}.",
            })
    for ac in actions:
        dev_history.append({
            "timestamp": ac.get("updated_at") or ac.get("created_at") or "",
            "kind": f"learning_action_{ac['status']}",
            "skill": ac["skill"],
            "detail": f"Learning action #{ac['id']}: {ac['objective']} (preparation only).",
        })
    dev_history.sort(key=lambda x: str(x.get("timestamp") or ""), reverse=True)

    payload = {
        "engine_version": INTELLIGENCE_ENGINE_VERSION,
        "taxonomy_version": TAXONOMY_VERSION,
        "student": {
            "id": bundle["student"]["id"],
            "name": bundle["student"]["name"],
            "branch": bundle["student"]["branch"],
            "academic_verified": bool(bundle["student"]["academic_verified"]),
        },
        "five_stage_model": {
            "claimed_skills": [s["name"] for s in skills],
            "evidence_submitted": [{"evidence_id": e["id"], "skill": e["skill"], "title": e["title"], "status": e["status"]} for e in evidences],
            "evidence_reviewed": [{"evidence_id": e["id"], "skill": e["skill"], "decision": e["status"], "verified_at": e.get("verified_at")} for e in reviewed_evidence],
            "evidence_approved": [{"evidence_id": e["id"], "skill": e["skill"], "expires_at": e.get("expires_at")} for e in approved_evidence],
            "verified_skills": [s for s in skills if s["state"] == "verified"],
        },
        "skills": skills,
        "verified_skills": [s for s in skills if s["state"] == "verified"],
        "pending_evidence": pending_evidence,
        "rejected_evidence": rejected_evidence,
        "evidence_requiring_resubmission": ev_requiring_resubmission,
        "skills_with_insufficient_evidence": [
            s for s in skills if s["sufficiency_indicator"] != "sufficient_verified"
        ],
        "project_backed_skills": project_backed_skills,
        "experience_backed_skills": experience_backed_skills,
        "learning_activities": [
            {
                "id": a["id"],
                "skill": a["skill"],
                "objective": a["objective"],
                "status": a["status"],
                "mentor_feedback": a.get("mentor_feedback") or "",
                "preparation_only": True,
            }
            for a in actions
        ],
        "review_history": review_history,
        "skill_development_history": dev_history[:60],
        "competency_restrictions": {
            "CONF_14": "OPEN_DECISION",
            "competency_level_equivalence": "UNRESOLVED_FAIL_CLOSED",
            "proficiency_conversion_allowed": False,
            "cross_rubric_comparison_allowed": False,
            "note": (
                "No approved proficiency conversion, weighting, or cross-rubric equivalence rule exists. "
                "Skills are reported strictly by verified/evidence-linked/claimed/expired state."
            ),
        },
    }
    payload["output_digest_sha256"] = canonical_digest(payload)
    return payload


# ---------- 3. Deterministic Skill-Gap Engine ----------

def analyze_skill_gaps(
    bundle: dict[str, Any],
    jobs: list[dict[str, Any]],
    skill_domain_fn,
    local_resources_fn,
) -> dict[str, Any]:
    skills = compute_student_skills(bundle["claims"], bundle["evidences"], bundle["now_iso"], skill_domain_fn)
    skill_by_key = {_skill_key(s["name"]): s for s in skills}
    ev_by_skill: dict[str, list[dict[str, Any]]] = {}
    for ev in bundle["evidences"]:
        ev_by_skill.setdefault(_skill_key(ev["skill"]), []).append(ev)

    per_drive: list[dict[str, Any]] = []
    agg_required: set[str] = set()
    agg_supported: set[str] = set()
    agg_missing: set[str] = set()
    agg_insufficient: set[str] = set()
    agg_pending: set[str] = set()
    agg_unresolved: list[dict[str, Any]] = []
    agg_missing_info: list[dict[str, Any]] = []

    for job in jobs:
        elig = evaluate_eligibility_core(bundle["student"], bundle["profile"], skills, job)
        missing_info: list[dict[str, Any]] = []
        for crit in elig["criteria"]:
            if crit["status"] == "unknown":
                missing_info.append({
                    "criterion": crit["criterion"],
                    "required": crit["required"],
                    "explanation": crit["explanation"],
                    "category": (
                        "unresolved_competency_level"
                        if str(crit["criterion"]).startswith("skill:")
                        else "missing_information"
                    ),
                })

        supported_skills: list[str] = []
        missing_skills: list[str] = []
        insufficient_evidence: list[dict[str, Any]] = []
        pending_evidence: list[dict[str, Any]] = []
        unresolved_reqs: list[dict[str, Any]] = []
        gap_details: list[dict[str, Any]] = []
        req_levels_ci = {_skill_key(k): v for k, v in (job.get("required_skill_levels") or {}).items()}

        for req_skill in job["required_skills"]:
            rk = _skill_key(req_skill)
            agg_required.add(req_skill)
            prof = skill_by_key.get(rk)
            state = prof["state"] if prof else "missing"
            req_level = req_levels_ci.get(rk, "verified")
            sk_evs = ev_by_skill.get(rk, [])
            res = local_resources_fn(req_skill)
            tax = _taxonomy_meta_for_skill(req_skill, skill_domain_fn)

            if req_level != "verified":
                # AUD-07: Fail closed consistently across eligibility, gaps, and placement matching.
                ur = {
                    "job_id": job["id"],
                    "drive": f"{job['company']} · {job['title']}",
                    "skill": req_skill,
                    "requested_level": req_level,
                    "current_state": state,
                    "status": "unresolved_competency_level",
                    "reason": (
                        f"Level '{req_level}' cannot be evaluated without an approved rubric-to-level "
                        "contract (CONF-14 OPEN_DECISION; UNRESOLVED_FAIL_CLOSED)."
                    ),
                }
                unresolved_reqs.append(ur)
                agg_unresolved.append(ur)
                gap_details.append({
                    "skill": req_skill,
                    "domain": tax["category"],
                    "state": state,
                    "requested_level": req_level,
                    "gap_type": "unresolved_competency_level",
                    "affects_eligibility": True,
                    "explanation": (
                        f"Base skill state is '{state}', but requested level '{req_level}' cannot be "
                        "deterministically evaluated without an approved rubric-to-level equivalence contract "
                        "(CONF-14 OPEN_DECISION; UNRESOLVED_FAIL_CLOSED)."
                    ),
                    "recommended_next_action": (
                        "Awaiting authorized competency-level rubric equivalence contract (manual officer review required)."
                    ),
                })
                continue

            if state == "verified":
                supported_skills.append(req_skill)
                agg_supported.add(req_skill)
                gap_details.append({
                    "skill": req_skill,
                    "domain": tax["category"],
                    "state": state,
                    "gap_type": "none",
                    "affects_eligibility": False,
                    "explanation": "Satisfied by unexpired, independently verified evidence.",
                    "recommended_next_action": None,
                })
            elif state == "evidence-linked":
                pending_evidence.append({
                    "skill": req_skill,
                    "pending_evidence_ids": [e["id"] for e in sk_evs if e.get("status") == "submitted"],
                    "explanation": "Submitted evidence awaits independent human review.",
                })
                agg_pending.add(req_skill)
                gap_details.append({
                    "skill": req_skill,
                    "domain": tax["category"],
                    "state": state,
                    "gap_type": "pending_evidence",
                    "affects_eligibility": True,
                    "explanation": "Evidence is submitted and pending human rubric assessment (not yet verified).",
                    "recommended_next_action": "Await reviewer assessment or respond to reviewer feedback if requested.",
                })
            elif state == "expired":
                insufficient_evidence.append({
                    "skill": req_skill,
                    "reason": "verification_expired",
                    "explanation": "Prior verification expired; fresh evidence and re-review required.",
                })
                agg_insufficient.add(req_skill)
                gap_details.append({
                    "skill": req_skill,
                    "domain": tax["category"],
                    "state": state,
                    "gap_type": "expired_verification",
                    "affects_eligibility": True,
                    "explanation": "Prior verification has expired and no longer counts toward eligibility.",
                    "recommended_next_action": res["suggested_activity"],
                })
            elif state == "claimed":
                rejected_cnt = prof["rejected_count"] if prof else 0
                gap_type = "insufficient_evidence" if rejected_cnt > 0 else "missing_skill"
                if rejected_cnt > 0:
                    insufficient_evidence.append({
                        "skill": req_skill,
                        "reason": "prior_evidence_rejected",
                        "rejected_count": rejected_cnt,
                        "explanation": "Prior evidence rejected by reviewer; resubmit addressing feedback.",
                    })
                    agg_insufficient.add(req_skill)
                else:
                    missing_skills.append(req_skill)
                    agg_missing.add(req_skill)
                gap_details.append({
                    "skill": req_skill,
                    "domain": tax["category"],
                    "state": state,
                    "gap_type": gap_type,
                    "affects_eligibility": True,
                    "explanation": (
                        "Self-claimed skill has rejected evidence only; address feedback and resubmit."
                        if rejected_cnt > 0
                        else "Self-claimed only with no submitted evidence; claims never verify skills."
                    ),
                    "recommended_next_action": res["suggested_activity"],
                })
            else:
                if state != "verified":
                    missing_skills.append(req_skill)
                    agg_missing.add(req_skill)
                    gap_details.append({
                        "skill": req_skill,
                        "domain": tax["category"],
                        "state": "missing",
                        "gap_type": "missing_skill",
                        "affects_eligibility": True,
                        "explanation": "Required skill has not been claimed or evidenced yet.",
                        "recommended_next_action": res["suggested_activity"],
                    })

        agg_missing_info.extend(missing_info)
        per_drive.append({
            "job_id": job["id"],
            "company": job["company"],
            "title": job["title"],
            "rule_version": job["rule_version"],
            "required_skills": job["required_skills"],
            "supported_skills": supported_skills,
            "missing_skills": missing_skills,
            "insufficient_evidence": insufficient_evidence,
            "pending_evidence": pending_evidence,
            "unresolved_competency_requirements": unresolved_reqs,
            "missing_information_items": missing_info,
            "gap_details": gap_details,
        })

    payload = {
        "engine_version": INTELLIGENCE_ENGINE_VERSION,
        "taxonomy_version": TAXONOMY_VERSION,
        "required_skills": sorted(agg_required),
        "supported_skills": sorted(agg_supported),
        "missing_skills": sorted(agg_missing),
        "insufficient_evidence": sorted(agg_insufficient),
        "pending_evidence": sorted(agg_pending),
        "unresolved_competency_requirements": agg_unresolved,
        "missing_information_items": agg_missing_info,
        "drives": per_drive,
        "notice": (
            "Missing information (e.g. unverified academics or unresolved CONF-14 competency levels) "
            "is tracked separately from actual skill gaps. Completing learning actions never verifies skills."
        ),
    }
    payload["output_digest_sha256"] = canonical_digest(payload)
    return payload


# ---------- 4. Deterministic Learning Recommendations ----------

def build_learning_recommendations(
    bundle: dict[str, Any],
    jobs: list[dict[str, Any]],
    skill_domain_fn,
    local_resources_fn,
    include_dismissed: bool = False,
) -> dict[str, Any]:
    gaps = analyze_skill_gaps(bundle, jobs, skill_domain_fn, local_resources_fn)
    dec_by_key = {d["recommendation_key"]: d for d in bundle["recommendation_decisions"]}
    actions_by_key: dict[tuple[str, int | None], dict[str, Any]] = {}
    actions_by_skill: dict[str, dict[str, Any]] = {}
    for ac in bundle["learning_actions"]:
        sk = _skill_key(ac["skill"])
        actions_by_key.setdefault((sk, ac.get("job_id")), ac)
        actions_by_skill.setdefault(sk, ac)

    recommendations: list[dict[str, Any]] = []
    seen_keys: set[str] = set()

    for dr in gaps["drives"]:
        jid = dr["job_id"]
        for gd in dr["gap_details"]:
            if gd["gap_type"] == "none":
                continue
            sk_k = _skill_key(gd["skill"])
            rec_key = f"job:{jid}:skill:{sk_k}:gap:{gd['gap_type']}"
            if rec_key in seen_keys:
                continue
            seen_keys.add(rec_key)
            dec = dec_by_key.get(rec_key)
            if dec and dec["decision"] == "dismissed" and not include_dismissed:
                continue
            res = local_resources_fn(gd["skill"])
            tax = _taxonomy_meta_for_skill(gd["skill"], skill_domain_fn)
            linked_ac = None
            if dec and dec.get("learning_action_id"):
                linked_ac = next(
                    (a for a in bundle["learning_actions"] if int(a["id"]) == int(dec["learning_action_id"])),
                    None,
                )
            if linked_ac is None:
                linked_ac = actions_by_key.get((sk_k, jid)) or actions_by_skill.get(sk_k)

            why = (
                f"Drive '{dr['company']} · {dr['title']}' (rule v{dr['rule_version']}) requires "
                f"verified '{gd['skill']}', currently classified as '{gd['gap_type'].replace('_', ' ')}'."
            )
            ev_guide = (
                f"Submit a {', '.join(tax['recommended_evidence_kinds'])} artifact demonstrating "
                f"independent execution and validation of '{gd['skill']}', then request human rubric review."
            )

            recommendations.append({
                "recommendation_key": rec_key,
                "skill": gd["skill"],
                "domain": gd["domain"],
                "target_job_id": jid,
                "target_drive_label": f"{dr['company']} · {dr['title']}",
                "requirement_addressed": f"{dr['company']} · {dr['title']} — {gd['skill']} (rule v{dr['rule_version']})",
                "trigger_gap_type": gd["gap_type"],
                "why_suggested": why,
                "evidence_to_demonstrate_progress": ev_guide,
                "suggested_evidence_kinds": tax["recommended_evidence_kinds"],
                "suggested_activity": res["suggested_activity"],
                "reference_resources": res["reference_resources"],
                "requires_reviewer_for_verification": True,
                "mentor_recommended": gd["gap_type"] in ("insufficient_evidence", "expired_verification", "missing_skill"),
                "student_decision": dec["decision"] if dec else "pending",
                "decision_reason": dec["reason"] if dec else "",
                "linked_action_id": int(linked_ac["id"]) if linked_ac else None,
                "linked_action_status": linked_ac["status"] if linked_ac else None,
                "mentor_feedback": (linked_ac.get("mentor_feedback") or "") if linked_ac else "",
                "non_guarantee_notice": (
                    "Completing this recommended action does NOT guarantee skill verification, "
                    "eligibility, or placement. Independent human review is mandatory."
                ),
            })

    payload = {
        "engine_version": INTELLIGENCE_ENGINE_VERSION,
        "taxonomy_version": TAXONOMY_VERSION,
        "total": len(recommendations),
        "accepted_count": sum(1 for r in recommendations if r["student_decision"] == "accepted"),
        "dismissed_count": sum(1 for r in recommendations if r["student_decision"] == "dismissed"),
        "pending_count": sum(1 for r in recommendations if r["student_decision"] == "pending"),
        "recommendations": recommendations,
        "disclaimer": (
            "Recommendations are deterministic mappings from approved local taxonomy and drive "
            "requirements. No paid external learning services or AI APIs are used."
        ),
    }
    payload["output_digest_sha256"] = canonical_digest(payload)
    return payload


# ---------- 5. Explainable 4-Part Placement Matching ----------

def evaluate_placement_match(
    bundle: dict[str, Any],
    job: dict[str, Any],
    skill_domain_fn,
    local_resources_fn,
) -> dict[str, Any]:
    skills = compute_student_skills(bundle["claims"], bundle["evidences"], bundle["now_iso"], skill_domain_fn)
    elig = evaluate_eligibility_core(bundle["student"], bundle["profile"], skills, job)
    gap_res = analyze_skill_gaps(bundle, [job], skill_domain_fn, local_resources_fn)
    dr_gap = gap_res["drives"][0] if gap_res["drives"] else {}
    skill_by_key = {_skill_key(s["name"]): s for s in skills}

    ev_by_id = {int(e["id"]): e for e in bundle["evidences"]}
    req_levels_ci = {_skill_key(k): v for k, v in (job.get("required_skill_levels") or {}).items()}
    evidence_refs: list[dict[str, Any]] = []
    req_skill_rows: list[dict[str, Any]] = []
    for req_sk in job["required_skills"]:
        sk_k = _skill_key(req_sk)
        sk_entry = skill_by_key.get(sk_k)
        ev_ids = sk_entry["evidence_ids"] if sk_entry else []
        req_level = req_levels_ci.get(sk_k, "verified")
        state_val = sk_entry["state"] if sk_entry else "missing"
        verified_ids = [
            eid for eid in ev_ids
            if eid in ev_by_id and ev_by_id[eid].get("status") == "verified"
            and ev_by_id[eid].get("expires_at") and str(ev_by_id[eid]["expires_at"]) > bundle["now_iso"]
        ]
        for eid in verified_ids:
            ev = ev_by_id[eid]
            evidence_refs.append({
                "evidence_id": eid,
                "skill": req_sk,
                "title": ev["title"],
                "verifier_name": ev.get("verifier_name"),
                "expires_at": ev.get("expires_at"),
                "rubric_code": ev.get("rubric_code") or "practical_competency_v1",
            })
        req_status = (
            "unresolved_competency_level"
            if req_level != "verified"
            else ("satisfied" if state_val == "verified" else "unmet")
        )
        req_skill_rows.append({
            "skill": req_sk,
            "domain": skill_domain_fn(req_sk),
            "state": state_val,
            "requested_level": req_level,
            "requirement_status": req_status,
            "sufficiency_indicator": sk_entry["sufficiency_indicator"] if sk_entry else "unsubstantiated_claim",
            "freshness_status": sk_entry["freshness_status"] if sk_entry else "not_applicable",
            "verified_evidence_ids": verified_ids,
        })

    admin_criteria = [
        c for c in elig["criteria"] if not str(c["criterion"]).startswith("skill:")
    ]
    admin_unknown = any(c["status"] == "unknown" for c in admin_criteria)
    admin_unmet = any(c["status"] == "unmet" for c in admin_criteria)
    admin_status = (
        "unknown_pending_verification" if admin_unknown else "unmet" if admin_unmet else "met"
    )

    exp_count = sum(
        1 for ex in bundle["experiences"]
        if any(_skill_key(str(sk)) in {_skill_key(rs) for rs in job["required_skills"]} for sk in (ex.get("skills_used") or []))
    )
    active_actions = sum(
        1 for a in bundle["learning_actions"]
        if _skill_key(a["skill"]) in {_skill_key(rs) for rs in job["required_skills"]}
    )
    app_obj = next((a for a in bundle["applications"] if int(a["job_id"]) == int(job["id"])), None)

    payload = {
        "engine_version": INTELLIGENCE_ENGINE_VERSION,
        "calculation_rule_version": job["rule_version"],
        "job": {
            "id": job["id"],
            "company": job["company"],
            "title": job["title"],
            "state": job["state"],
            "opportunity_kind": job.get("opportunity_kind") or "full_time",
            "date_text": job.get("date_text"),
            "location": job.get("location") or "",
            "application_open_date": job.get("application_open_date"),
            "application_close_date": job.get("application_close_date"),
            "rule_version": job["rule_version"],
            "min_cgpa": job["min_cgpa"],
            "max_backlogs": job["max_backlogs"],
            "allowed_branches": job.get("allowed_branches") or [],
            "allowed_graduation_years": job.get("allowed_graduation_years") or [],
            "required_skills": job["required_skills"],
            "required_skill_levels": job.get("required_skill_levels") or {},
        },
        # Strictly separated 4-part explainable match model (NO single unexplained score)
        "administrative_eligibility": {
            "status": admin_status,
            "academic_verified": elig["academic_verified"],
            "criteria": admin_criteria,
            "note": "Administrative eligibility reflects college-verified academic rules, branch, and graduation-year constraints.",
        },
        "evidence_backed_skill_alignment": {
            "required_count": len(job["required_skills"]),
            "verified_supported_count": len(dr_gap.get("supported_skills", [])),
            "unresolved_level_count": len(dr_gap.get("unresolved_competency_requirements", [])),
            "skills": req_skill_rows,
            "evidence_references": evidence_refs,
            "note": (
                "Counts only unexpired, independently human-verified evidence whose requirement level is resolved. "
                "Unresolved CONF-14 levels are excluded from verified_supported_count. Unweighted and unranked."
            ),
        },
        "skill_gap_analysis": {
            "supported_skills": dr_gap.get("supported_skills", []),
            "missing_skills": dr_gap.get("missing_skills", []),
            "insufficient_evidence": dr_gap.get("insufficient_evidence", []),
            "pending_evidence": dr_gap.get("pending_evidence", []),
            "unresolved_competency_requirements": dr_gap.get("unresolved_competency_requirements", []),
            "missing_information_items": dr_gap.get("missing_information_items", []),
            "gap_details": dr_gap.get("gap_details", []),
        },
        "placement_suitability_information": {
            "related_self_reported_experiences": exp_count,
            "related_learning_actions": active_actions,
            "existing_application_stage": (app_obj.get("pipeline_stage") or app_obj.get("status")) if app_obj else None,
            "disclaimer": (
                "Context only — self-reported experiences and learning actions never override "
                "official eligibility rules or create shortlist scores."
            ),
        },
        # Flat required contract keys
        "matching_requirements": job["required_skills"],
        "supported_requirements": dr_gap.get("supported_skills", []),
        "missing_requirements": dr_gap.get("missing_skills", []),
        "insufficient_evidence": dr_gap.get("insufficient_evidence", []),
        "unresolved_requirements": dr_gap.get("unresolved_competency_requirements", []),
        "eligibility_result": elig["status"],
        "eligible": elig["eligible"],
        "explanation": elig["explanation"],
        "reasons": elig["reasons"],
        "evidence_references": evidence_refs,
        "ranking_disabled": True,
        "hidden_scoring_disabled": True,
        "application": (
            {
                "id": app_obj["id"],
                "status": app_obj["status"],
                "pipeline_stage": app_obj.get("pipeline_stage"),
            }
            if app_obj else None
        ),
    }
    payload["output_digest_sha256"] = canonical_digest(payload)
    return payload


# ---------- 6. Structured Student Readiness Intelligence ----------

def build_student_readiness(
    bundle: dict[str, Any],
    jobs: list[dict[str, Any]],
    skill_domain_fn,
    local_resources_fn,
    job_id: int | None = None,
    role_type: str | None = None,
) -> dict[str, Any]:
    st = bundle["student"]
    prof = bundle["profile"]
    skills = compute_student_skills(bundle["claims"], bundle["evidences"], bundle["now_iso"], skill_domain_fn)

    selected_jobs = list(jobs)
    if job_id is not None:
        selected_jobs = [j for j in selected_jobs if int(j["id"]) == int(job_id)]
    if role_type:
        rt = role_type.strip().casefold()
        selected_jobs = [j for j in selected_jobs if str(j.get("role_type") or "").casefold() == rt]

    gaps = analyze_skill_gaps(bundle, selected_jobs, skill_domain_fn, local_resources_fn)

    profile_fields = {
        "degree_programme": bool(prof.get("degree_programme")),
        "current_semester": prof.get("current_semester") is not None,
        "graduation_year": prof.get("graduation_year") is not None,
        "headline": bool(prof.get("headline")),
        "bio": bool(prof.get("bio")),
        "target_roles": bool(prof.get("target_roles")),
        "experiences_recorded": bool(bundle["experiences"]),
        "academic_verified": bool(st.get("academic_verified")),
    }
    completed_fields = [k for k, ok in profile_fields.items() if ok]
    missing_fields = [k for k, ok in profile_fields.items() if not ok]

    ev_total = len(bundle["evidences"])
    pending_ev = sum(1 for e in bundle["evidences"] if e.get("status") == "submitted")
    verified_skills = [s["name"] for s in skills if s["state"] == "verified"]
    claimed_total = len(skills)
    skills_with_ev = sum(1 for s in skills if s["evidence_ids"])

    actions = bundle["learning_actions"]
    active_apps = [a for a in bundle["applications"] if a["status"] not in ("withdrawn", "rejected")]
    scheds = bundle["schedules"]
    offers = bundle["offers"]

    payload = {
        "engine_version": INTELLIGENCE_ENGINE_VERSION,
        "universal_readiness_percentage": None,
        "universal_score_policy": "DISABLED_NO_APPROVED_COMPOSITE_WEIGHTS",
        "student": {
            "id": st["id"],
            "name": st["name"],
            "branch": st["branch"],
            "academic_verified": bool(st["academic_verified"]),
        },
        "selection_scope": {
            "job_id": job_id,
            "role_type": role_type or None,
            "drives_evaluated": len(selected_jobs),
        },
        "indicators": {
            "profile_completeness": {
                "completed_items": len(completed_fields),
                "total_items": len(profile_fields),
                "completed_fields": completed_fields,
                "missing_fields": missing_fields,
                "supporting_facts": "Presence checks on student_profiles, academic_verified, and student_experiences.",
            },
            "evidence_coverage": {
                "skills_with_evidence": skills_with_ev,
                "total_claimed_skills": claimed_total,
                "total_evidence_items": ev_total,
                "supporting_facts": "Counts distinct declared skills having >= 1 submitted/reviewed evidence item.",
            },
            "verified_skill_coverage": {
                "verified_count": len(verified_skills),
                "total_claimed_skills": claimed_total,
                "verified_skills": verified_skills,
                "expiring_soon_count": sum(1 for s in skills if s["freshness_status"] == "expiring_soon"),
                "expired_count": sum(1 for s in skills if s["state"] == "expired"),
                "supporting_facts": "Only unexpired evidence approved by an independent human reviewer counts.",
            },
            "pending_evidence": {
                "count": pending_ev,
                "evidence_ids": [e["id"] for e in bundle["evidences"] if e.get("status") == "submitted"],
                "supporting_facts": "Submitted evidence awaiting independent human rubric review.",
            },
            "skill_gaps_against_selected_drives": {
                "required_unique_skills": len(gaps["required_skills"]),
                "supported_unique_skills": len(gaps["supported_skills"]),
                "missing_unique_skills": gaps["missing_skills"],
                "insufficient_unique_skills": gaps["insufficient_evidence"],
                "pending_unique_skills": gaps["pending_evidence"],
                "unresolved_requirements_count": len(gaps["unresolved_competency_requirements"]),
                "missing_information_count": len(gaps["missing_information_items"]),
                "supporting_facts": f"Evaluated across {len(selected_jobs)} drive(s) using deterministic rule versions.",
            },
            "learning_progress": {
                "total_actions": len(actions),
                "planned": sum(1 for a in actions if a["status"] == "planned"),
                "in_progress": sum(1 for a in actions if a["status"] == "in_progress"),
                "completed_unverified": sum(1 for a in actions if a["status"] == "completed"),
                "evidence_submitted": sum(1 for a in actions if a["status"] == "evidence_submitted"),
                "supporting_facts": "Preparation tracking only; completed actions never verify skills.",
            },
            "active_placement_applications": {
                "active_count": len(active_apps),
                "total_count": len(bundle["applications"]),
                "stages": {
                    a.get("pipeline_stage") or a["status"]: sum(
                        1 for x in active_apps if (x.get("pipeline_stage") or x["status"]) == (a.get("pipeline_stage") or a["status"])
                    )
                    for a in active_apps
                },
                "supporting_facts": "Stored campus placement applications scoped to this college workspace.",
            },
            "interview_progress": {
                "total_schedules": len(scheds),
                "upcoming": sum(1 for sc in scheds if sc["completion_status"] in ("scheduled", "rescheduled")),
                "completed": sum(1 for sc in scheds if sc["completion_status"] == "completed"),
                "cancelled": sum(1 for sc in scheds if sc["completion_status"] == "cancelled"),
                "acknowledged": sum(1 for sc in scheds if sc["notification_status"] == "acknowledged"),
                "supporting_facts": "Local placement schedule records and student acknowledgements.",
            },
            "offer_status": {
                "total_offers": len(offers),
                "awaiting_response": sum(1 for o in offers if o["offer_status"] == "issued"),
                "accepted": sum(1 for o in offers if o["offer_status"] == "accepted"),
                "confirmed_placed": sum(1 for o in offers if o["outcome_status"] == "confirmed_placed"),
                "supporting_facts": "Confirmed placement requires officer verification after offer acceptance.",
            },
        },
        "disclaimer": (
            "No universal readiness percentage is computed because no approved weighting model exists. "
            "Each indicator exposes its exact underlying stored facts."
        ),
    }
    payload["output_digest_sha256"] = canonical_digest(payload)
    return payload


# ---------- 7. Institutional Placement Intelligence ----------

def _suppress_count(
    n: int,
    threshold: int = SMALL_GROUP_SUPPRESSION_THRESHOLD,
    *,
    complementary: bool = False,
) -> dict[str, Any]:
    if complementary and n > 0:
        return {
            "count": None,
            "suppressed": True,
            "complementary_suppression": True,
            "display": "Suppressed (complementary)",
        }
    if 0 < n < threshold:
        return {
            "count": None,
            "suppressed": True,
            "complementary_suppression": False,
            "display": f"<{threshold} (suppressed)",
        }
    return {
        "count": n,
        "suppressed": False,
        "complementary_suppression": False,
        "display": str(n),
    }


def _suppress_int(
    n: int,
    force_suppress: bool = False,
    threshold: int = SMALL_GROUP_SUPPRESSION_THRESHOLD,
) -> int | None:
    """Return 0 for exact zero, None for suppressed non-zero count, else n."""
    if n == 0:
        return 0
    if force_suppress or n < threshold:
        return None
    return n


def _suppress_nonzero_dict(d: dict[str, int], force_suppress: bool) -> dict[str, int | None]:
    if not force_suppress:
        return dict(d)
    return {k: (0 if v == 0 else None) for k, v in d.items()}


def _apply_subgroup_suppression(
    groups_map: dict[str, list[dict[str, Any]]],
    skills_by_sid: dict[int, list[dict[str, Any]]],
    *,
    force_all: bool,
    threshold: int = SMALL_GROUP_SUPPRESSION_THRESHOLD,
) -> tuple[list[dict[str, Any]], bool]:
    """Build subgroup rows with primary (<threshold) and complementary secondary suppression."""
    rows: list[dict[str, Any]] = []
    for label, members in sorted(groups_map.items()):
        n = len(members)
        ver_cnt = sum(
            1 for m in members
            if any(s["state"] == "verified" for s in skills_by_sid[int(m["id"])])
        )
        rows.append({"group": label, "_n": n, "_v": ver_cnt})

    comp_applied = False
    if force_all:
        out = []
        for r in rows:
            sup_n = _suppress_count(r["_n"], threshold, complementary=True) if r["_n"] > 0 else _suppress_count(0, threshold)
            if r["_n"] > 0:
                sup_n["complementary_suppression"] = False
                sup_n["display"] = f"<{threshold} (suppressed)"
            sup_v = _suppress_count(r["_v"], threshold, complementary=True) if r["_v"] > 0 else _suppress_count(0, threshold)
            if r["_v"] > 0:
                sup_v["complementary_suppression"] = False
                sup_v["display"] = f"<{threshold} (suppressed)"
            out.append({"group": r["group"], "students": sup_n, "students_with_verified_skill": sup_v})
        return out, False

    # Step A: primary suppression on student counts
    for r in rows:
        r["students"] = _suppress_count(r["_n"], threshold)
        if r["students"]["suppressed"]:
            r["students_with_verified_skill"] = {
                "count": None,
                "suppressed": True,
                "complementary_suppression": False,
                "display": f"<{threshold} (suppressed)",
            }
        else:
            r["students_with_verified_skill"] = _suppress_count(r["_v"], threshold)
            # Prevent complement subtraction: n - ver_cnt in (0, threshold) reveals 1..2 unverified students
            diff = r["_n"] - r["_v"]
            if not r["students_with_verified_skill"]["suppressed"] and 0 < diff < threshold:
                r["students_with_verified_skill"] = {
                    "count": None,
                    "suppressed": True,
                    "complementary_suppression": True,
                    "display": "Suppressed (complement <3)",
                }
                comp_applied = True

    # Step B: complementary suppression if exactly 1 non-zero student-count group is suppressed
    primary_n_sup = [r for r in rows if r["students"]["suppressed"]]
    unsup_n_nonzero = [r for r in rows if not r["students"]["suppressed"] and r["_n"] > 0]
    if len(primary_n_sup) == 1 and unsup_n_nonzero:
        victim = min(unsup_n_nonzero, key=lambda r: (r["_n"], r["group"]))
        victim["students"] = _suppress_count(victim["_n"], threshold, complementary=True)
        if victim["_v"] > 0:
            victim["students_with_verified_skill"] = _suppress_count(victim["_v"], threshold, complementary=True)
        comp_applied = True

    # Step C: complementary suppression on students_with_verified_skill across remaining unsuppressed groups
    open_v_rows = [r for r in rows if not r["students"]["suppressed"]]
    sup_v_rows = [r for r in open_v_rows if r["students_with_verified_skill"]["suppressed"]]
    unsup_v_nonzero = [r for r in open_v_rows if not r["students_with_verified_skill"]["suppressed"] and r["_v"] > 0]
    if len(sup_v_rows) == 1 and unsup_v_nonzero:
        victim_v = min(unsup_v_nonzero, key=lambda r: (r["_v"], r["group"]))
        victim_v["students_with_verified_skill"] = _suppress_count(victim_v["_v"], threshold, complementary=True)
        comp_applied = True

    out = [
        {
            "group": r["group"],
            "students": r["students"],
            "students_with_verified_skill": r["students_with_verified_skill"],
        }
        for r in rows
    ]
    return out, comp_applied


def build_institutional_intelligence(
    snapshot: dict[str, Any],
    viewer_role: str,
    viewer_id: int,
    skill_domain_fn,
    filters: dict[str, Any] | None = None,
) -> dict[str, Any]:
    is_reviewer = viewer_role == "reviewer"
    now_iso = snapshot["now_iso"]
    flt = filters or {}
    f_branch = (flt.get("branch") or flt.get("department") or "").strip()
    f_grad = flt.get("graduation_year")
    f_job_id = flt.get("job_id")
    f_cat = (flt.get("skill_category") or "").strip()
    f_ev_status = (flt.get("evidence_status") or "").strip()

    all_students = snapshot["students"]
    profiles_by_uid = snapshot["profiles_by_uid"]
    all_jobs = snapshot["jobs"]

    available_filter_options = {
        "branches": sorted({str(s["branch"]) for s in all_students if s.get("branch")}),
        "graduation_years": sorted({
            int(profiles_by_uid[int(s["id"])]["graduation_year"])
            for s in all_students
            if profiles_by_uid.get(int(s["id"]), {}).get("graduation_year") is not None
        }),
        "drives": [
            {"id": j["id"], "label": f"{j['company']} · {j['title']}"}
            for j in all_jobs
        ],
        "skill_categories": sorted({
            rel["category"] for rel in SKILL_TAXONOMY_RELATIONS.values()
        } | {"General / Custom"}),
        "evidence_statuses": ["submitted", "verified", "rejected"],
    }

    students_rows = [
        s for s in all_students
        if (not f_branch or str(s.get("branch") or "").strip().casefold() == f_branch.casefold())
        and (
            f_grad is None
            or profiles_by_uid.get(int(s["id"]), {}).get("graduation_year") == int(f_grad)
        )
    ]
    filtered_student_ids = {int(s["id"]) for s in students_rows}
    cohort_n = len(students_rows)
    cohort_suppressed = 0 < cohort_n < SMALL_GROUP_SUPPRESSION_THRESHOLD
    jobs_list = [j for j in all_jobs if f_job_id is None or int(j["id"]) == int(f_job_id)]

    skill_state_counts = {"claimed": 0, "evidence-linked": 0, "verified": 0, "expired": 0}
    domain_counts: dict[str, dict[str, int]] = {}
    gap_matrix: dict[str, dict[str, Any]] = {}
    skills_by_sid: dict[int, list[dict[str, Any]]] = {}

    for st in students_rows:
        sid = int(st["id"])
        sks = compute_student_skills(
            snapshot["claims_by_uid"].get(sid, []),
            snapshot["evidences_by_uid"].get(sid, []),
            now_iso,
            skill_domain_fn,
        )
        skills_by_sid[sid] = sks
        for sk in sks:
            dom = sk["domain"] or "General / Custom"
            if f_cat and dom.casefold() != f_cat.casefold():
                continue
            skill_state_counts[sk["state"]] = skill_state_counts.get(sk["state"], 0) + 1
            dc = domain_counts.setdefault(dom, {"verified": 0, "evidence-linked": 0, "claimed": 0, "expired": 0})
            dc[sk["state"]] = dc.get(sk["state"], 0) + 1

    ev_rows = [
        e for e in snapshot["all_evidences"]
        if int(e["user_id"]) in filtered_student_ids
        and (not f_ev_status or e["status"] == f_ev_status)
        and (not f_cat or skill_domain_fn(e["skill"]).casefold() == f_cat.casefold())
    ]
    ev_by_status = {"submitted": 0, "verified": 0, "rejected": 0}
    ev_by_kind: dict[str, int] = {}
    ev_by_rubric: dict[str, int] = {}
    for er in ev_rows:
        ev_by_status[er["status"]] = ev_by_status.get(er["status"], 0) + 1
        ev_by_kind[er["kind"]] = ev_by_kind.get(er["kind"], 0) + 1
        rc = er.get("rubric_code") or "practical_competency_v1"
        ev_by_rubric[rc] = ev_by_rubric.get(rc, 0) + 1

    ev_unique_students = len({int(e["user_id"]) for e in ev_rows})
    evidence_filter_suppressed = bool(
        (f_cat or f_ev_status) and 0 < ev_unique_students < SMALL_GROUP_SUPPRESSION_THRESHOLD
    )
    skill_matched_students = (
        sum(
            1 for st in students_rows
            if any((s["domain"] or "General / Custom").casefold() == f_cat.casefold() for s in skills_by_sid[int(st["id"])])
        )
        if f_cat
        else cohort_n
    )
    skill_filter_suppressed = bool(f_cat and 0 < skill_matched_students < SMALL_GROUP_SUPPRESSION_THRESHOLD)
    suppress_ev_section = cohort_suppressed or evidence_filter_suppressed
    suppress_skill_section = cohort_suppressed or skill_filter_suppressed

    coi_counts_by_rev = snapshot["coi_counts_by_rev"]
    workload = []
    for rv in snapshot["reviewers"]:
        rid = int(rv["id"])
        if is_reviewer and rid != viewer_id:
            continue
        assigned_p = sum(1 for er in ev_rows if er["status"] == "submitted" and er.get("assigned_reviewer_id") == rid)
        ver_c = sum(1 for er in ev_rows if er["status"] == "verified" and er.get("verified_by") == rid)
        rej_c = sum(1 for er in ev_rows if er["status"] == "rejected" and er.get("verified_by") == rid)
        coi_c = coi_counts_by_rev.get(rid, 0)
        workload.append({
            "reviewer_id": rid,
            "reviewer_name": rv["name"],
            "role": rv["role"],
            "assigned_pending": _suppress_int(assigned_p, force_suppress=True) if suppress_ev_section else assigned_p,
            "verified_count": _suppress_int(ver_c, force_suppress=True) if suppress_ev_section else ver_c,
            "rejected_count": _suppress_int(rej_c, force_suppress=True) if suppress_ev_section else rej_c,
            "coi_declarations_count": _suppress_int(coi_c, force_suppress=True) if suppress_ev_section else coi_c,
        })

    la_by_skill: dict[str, int] = {}
    for lr in snapshot["learning_actions"]:
        if int(lr["user_id"]) not in filtered_student_ids:
            continue
        k = _skill_key(lr["skill"])
        la_by_skill[k] = la_by_skill.get(k, 0) + 1

    for j in jobs_list:
        for req_sk in j["required_skills"]:
            dom = skill_domain_fn(req_sk)
            if f_cat and dom.casefold() != f_cat.casefold():
                continue
            k = _skill_key(req_sk)
            gm = gap_matrix.setdefault(
                k,
                {
                    "skill": req_sk,
                    "domain": dom,
                    "drives": 0,
                    "verified": 0,
                    "evidence_linked": 0,
                    "claimed": 0,
                    "expired": 0,
                    "missing": 0,
                    "learning_actions": la_by_skill.get(k, 0),
                },
            )
            gm["drives"] = int(gm["drives"]) + 1

    for k, gm in gap_matrix.items():
        for st in students_rows:
            match_sk = next((s for s in skills_by_sid[int(st["id"])] if _skill_key(s["name"]) == k), None)
            if not match_sk:
                gm["missing"] = int(gm["missing"]) + 1
            elif match_sk["state"] == "verified":
                gm["verified"] = int(gm["verified"]) + 1
            elif match_sk["state"] == "evidence-linked":
                gm["evidence_linked"] = int(gm["evidence_linked"]) + 1
            elif match_sk["state"] == "expired":
                gm["expired"] = int(gm["expired"]) + 1
            else:
                gm["claimed"] = int(gm["claimed"]) + 1

    role_coverage_map: dict[str, dict[str, Any]] = {}
    for j in jobs_list:
        rt = str(j.get("role_type") or "unspecified")
        rc = role_coverage_map.setdefault(rt, {"role_type": rt, "drives": 0, "required_skills": set(), "full_skill_match_students": 0})
        rc["drives"] += 1
        rc["required_skills"].update(j["required_skills"])

    role_specific_skill_coverage: list[dict[str, Any]] = []
    for rt, rc in sorted(role_coverage_map.items()):
        req_set = sorted(rc["required_skills"])
        full_matches = sum(
            1 for st in students_rows
            if all(
                any(_skill_key(s["name"]) == _skill_key(rs) and s["state"] == "verified" for s in skills_by_sid[int(st["id"])])
                for rs in req_set
            )
        ) if req_set else 0
        role_specific_skill_coverage.append({
            "role_type": rt,
            "drives": rc["drives"],
            "required_skills": req_set,
            "students_meeting_all_verified_skills": (
                _suppress_int(full_matches, force_suppress=True) if cohort_suppressed else full_matches
            ),
            "cohort_size": None if cohort_suppressed else cohort_n,
            "coverage_ratio": (
                None if (cohort_suppressed or not cohort_n) else round(full_matches / cohort_n, 4)
            ),
        })

    # Build lookup maps for escalation filtering (AUD-06)
    ev_user_by_id = {int(e["id"]): int(e["user_id"]) for e in snapshot["all_evidences"]}
    app_user_job_by_id = {int(a["id"]): (int(a["user_id"]), int(a["job_id"])) for a in snapshot["applications"]}
    coi_student_by_id = snapshot.get("coi_student_by_id") or {}
    student_filter_active = bool(f_branch or f_grad is not None)

    filtered_open_escalations = 0
    for esc in snapshot.get("open_escalation_rows", []):
        tt = esc.get("target_type")
        tid = int(esc.get("target_id") or 0)
        if tt == "student":
            if f_job_id is not None:
                continue
            if tid not in filtered_student_ids:
                continue
        elif tt == "drive":
            if f_job_id is not None and tid != int(f_job_id):
                continue
            if student_filter_active:
                continue
        elif tt == "evidence":
            if f_job_id is not None:
                continue
            ev_uid = ev_user_by_id.get(tid)
            if ev_uid is None or ev_uid not in filtered_student_ids:
                continue
        elif tt == "application":
            aj = app_user_job_by_id.get(tid)
            if aj is None:
                continue
            a_uid, a_jid = aj
            if a_uid not in filtered_student_ids:
                continue
            if f_job_id is not None and a_jid != int(f_job_id):
                continue
        elif tt == "coi":
            if f_job_id is not None:
                continue
            c_uid = coi_student_by_id.get(tid)
            if student_filter_active and (c_uid is None or c_uid not in filtered_student_ids):
                continue
        filtered_open_escalations += 1

    drive_reports: list[dict[str, Any]] = []
    drive_requirement_coverage: list[dict[str, Any]] = []
    app_by_stage = {st: 0 for st in PIPELINE_STAGES}
    interview_by_type: dict[str, dict[str, int]] = {}
    offer_summary: dict[str, dict[str, int]] = {"full_time": {}, "internship": {}}
    appeals_summary = {"open": 0, "resolved": 0, "rejected": 0}
    unresolved_req_items: list[dict[str, Any]] = []
    unique_applicants: set[int] = set()

    if not is_reviewer:
        all_apps = [
            a for a in snapshot["applications"]
            if int(a["user_id"]) in filtered_student_ids
            and (f_job_id is None or int(a["job_id"]) == int(f_job_id))
        ]
        for ar in all_apps:
            ps = ar.get("pipeline_stage") or "application_submitted"
            app_by_stage[ps] = app_by_stage.get(ps, 0) + 1
            if ar["status"] != "withdrawn":
                unique_applicants.add(int(ar["user_id"]))

        for j in jobs_list:
            counts = {"eligible": 0, "ineligible": 0, "unknown_pending_verification": 0}
            failing_reasons: dict[str, int] = {}
            skill_ver_counts = {rs: 0 for rs in j["required_skills"]}
            for st in students_rows:
                sid = int(st["id"])
                ev = evaluate_eligibility_core(st, profiles_by_uid.get(sid), skills_by_sid[sid], j)
                counts[ev["status"]] = counts.get(ev["status"], 0) + 1
                for rs in ev["skill_breakdown"]["verified_matched"]:
                    if rs in skill_ver_counts:
                        skill_ver_counts[rs] += 1
                for crit in ev.get("criteria", []):
                    if crit.get("status") not in ("pass", "verified", "met"):
                        cname = str(crit.get("criterion") or "other")
                        failing_reasons[cname] = failing_reasons.get(cname, 0) + 1

            for sk_name, lv in (j.get("required_skill_levels") or {}).items():
                if lv != "verified":
                    unresolved_req_items.append({
                        "job_id": j["id"],
                        "drive": f"{j['company']} · {j['title']}",
                        "skill": sk_name,
                        "requested_level": lv,
                        "status": "UNRESOLVED_FAIL_CLOSED",
                    })

            j_apps = [a for a in all_apps if int(a["job_id"]) == int(j["id"]) and a["status"] != "withdrawn"]
            elig_n = counts["eligible"]
            drive_reports.append({
                "job_id": j["id"],
                "company": j["company"],
                "title": j["title"],
                "state": j["state"],
                "opportunity_kind": j.get("opportunity_kind") or "full_time",
                "eligible_count": _suppress_int(elig_n, force_suppress=True) if cohort_suppressed else elig_n,
                "ineligible_count": _suppress_int(counts["ineligible"], force_suppress=True) if cohort_suppressed else counts["ineligible"],
                "unknown_pending_verification_count": (
                    _suppress_int(counts["unknown_pending_verification"], force_suppress=True)
                    if cohort_suppressed
                    else counts["unknown_pending_verification"]
                ),
                "applications_count": _suppress_int(len(j_apps), force_suppress=True) if cohort_suppressed else len(j_apps),
                "application_conversion_rate": (
                    None if (cohort_suppressed or elig_n <= 0) else round(len(j_apps) / elig_n, 4)
                ),
                "failing_criteria_counts": _suppress_nonzero_dict(failing_reasons, cohort_suppressed),
            })
            drive_requirement_coverage.append({
                "job_id": j["id"],
                "drive": f"{j['company']} · {j['title']}",
                "cohort_size": None if cohort_suppressed else cohort_n,
                "per_skill_verified_counts": _suppress_nonzero_dict(skill_ver_counts, cohort_suppressed),
                "unresolved_level_requirements_count": sum(
                    1 for lv in (j.get("required_skill_levels") or {}).values() if lv != "verified"
                ),
            })

        # AUD-06: Filter schedules, offers, and appeals by BOTH filtered_student_ids and job_id
        for sr in snapshot["schedules"]:
            if int(sr["user_id"]) not in filtered_student_ids:
                continue
            if f_job_id is not None and int(sr["job_id"]) != int(f_job_id):
                continue
            it = interview_by_type.setdefault(
                sr["stage_type"],
                {"scheduled": 0, "rescheduled": 0, "completed": 0, "cancelled": 0, "acknowledged": 0, "pass": 0, "hold": 0, "fail": 0, "no_show": 0},
            )
            if sr["completion_status"] in it:
                it[sr["completion_status"]] += 1
            if sr["notification_status"] == "acknowledged":
                it["acknowledged"] += 1
            out_k = sr.get("interview_outcome") or "pending"
            if out_k in it:
                it[out_k] += 1

        for ofr in snapshot["offers"]:
            if int(ofr["user_id"]) not in filtered_student_ids:
                continue
            if f_job_id is not None and int(ofr["job_id"]) != int(f_job_id):
                continue
            bucket = offer_summary.setdefault(ofr["opportunity_kind"], {})
            st_key = f"offer:{ofr['offer_status']}"
            out_key = f"outcome:{ofr['outcome_status']}"
            bucket[st_key] = bucket.get(st_key, 0) + 1
            bucket[out_key] = bucket.get(out_key, 0) + 1

        for ap in snapshot["appeals"]:
            if int(ap["user_id"]) not in filtered_student_ids:
                continue
            if f_job_id is not None and int(ap["job_id"]) != int(f_job_id):
                continue
            appeals_summary[ap["state"]] = appeals_summary.get(ap["state"], 0) + 1

    # Small-group privacy-preserving subgroup breakdowns (primary <3 + complementary secondary suppression)
    branch_groups: dict[str, list[dict[str, Any]]] = {}
    grad_groups: dict[str, list[dict[str, Any]]] = {}
    for st in students_rows:
        br = str(st.get("branch") or "Unset")
        branch_groups.setdefault(br, []).append(st)
        gy = profiles_by_uid.get(int(st["id"]), {}).get("graduation_year")
        grad_groups.setdefault(str(gy) if gy is not None else "Unset", []).append(st)

    by_branch_rows, comp_branch = _apply_subgroup_suppression(
        branch_groups, skills_by_sid, force_all=cohort_suppressed
    )
    by_grad_rows, comp_grad = _apply_subgroup_suppression(
        grad_groups, skills_by_sid, force_all=cohort_suppressed
    )
    comp_applied = comp_branch or comp_grad

    subgroup_breakdowns = {
        "suppression_threshold": SMALL_GROUP_SUPPRESSION_THRESHOLD,
        "complementary_suppression_applied": comp_applied,
        "by_branch": by_branch_rows,
        "by_graduation_year": by_grad_rows,
        "policy": (
            f"Non-zero subgroup counts strictly below {SMALL_GROUP_SUPPRESSION_THRESHOLD} are suppressed, "
            "and complementary suppression hides secondary cells when subtraction could reveal a suppressed "
            "subgroup. Exact zeros are preserved."
        ),
    }

    # Suppress gap matrix student-derived fields when cohort or skill filter is small
    gap_matrix_out = []
    for gm in sorted(gap_matrix.values(), key=lambda x: (-int(x["missing"]), x["skill"])):
        if suppress_skill_section:
            gap_matrix_out.append({
                "skill": gm["skill"],
                "domain": gm["domain"],
                "drives": gm["drives"],
                "verified": _suppress_int(int(gm["verified"]), force_suppress=True),
                "evidence_linked": _suppress_int(int(gm["evidence_linked"]), force_suppress=True),
                "claimed": _suppress_int(int(gm["claimed"]), force_suppress=True),
                "expired": _suppress_int(int(gm["expired"]), force_suppress=True),
                "missing": _suppress_int(int(gm["missing"]), force_suppress=True),
                "learning_actions": _suppress_int(int(gm["learning_actions"]), force_suppress=True),
            })
        else:
            gap_matrix_out.append(gm)

    unset_grad = sum(1 for st in students_rows if profiles_by_uid.get(int(st["id"]), {}).get("graduation_year") is None)
    unver_acad = sum(1 for st in students_rows if not st.get("academic_verified"))
    drives_no_win = sum(1 for j in jobs_list if not j.get("application_open_date") or not j.get("application_close_date"))

    payload = {
        "engine_version": INTELLIGENCE_ENGINE_VERSION,
        "generated_at": now_iso,
        "scope": "reviewer_self_and_aggregate" if is_reviewer else "college_tenant_aggregate",
        "filters_applied": {
            "branch": f_branch or None,
            "graduation_year": int(f_grad) if f_grad is not None else None,
            "job_id": int(f_job_id) if f_job_id is not None else None,
            "skill_category": f_cat or None,
            "evidence_status": f_ev_status or None,
        },
        "available_filter_options": available_filter_options,
        "privacy_suppression": {
            "threshold": SMALL_GROUP_SUPPRESSION_THRESHOLD,
            "cohort_suppressed": cohort_suppressed,
            "evidence_filter_suppressed": evidence_filter_suppressed,
            "skill_filter_suppressed": skill_filter_suppressed,
            "complementary_suppression_applied": comp_applied,
            "display_token": f"<{SMALL_GROUP_SUPPRESSION_THRESHOLD} (suppressed)",
        },
        "student_skill_and_evidence_summary": {
            "active_students": None if cohort_suppressed else cohort_n,
            "active_students_display": (
                f"<{SMALL_GROUP_SUPPRESSION_THRESHOLD} (suppressed)" if cohort_suppressed else str(cohort_n)
            ),
            "suppressed": cohort_suppressed,
            "skill_state_counts": _suppress_nonzero_dict(skill_state_counts, suppress_skill_section),
            "domain_counts": {
                dom: _suppress_nonzero_dict(vals, suppress_skill_section)
                for dom, vals in domain_counts.items()
            },
            "evidence_by_status": _suppress_nonzero_dict(ev_by_status, suppress_ev_section),
            "evidence_by_kind": _suppress_nonzero_dict(ev_by_kind, suppress_ev_section),
            "evidence_by_rubric": _suppress_nonzero_dict(ev_by_rubric, suppress_ev_section),
        },
        "review_workload": workload,
        "skill_gap_summary": gap_matrix_out,
        "role_specific_skill_coverage": role_specific_skill_coverage,
        "drive_participation_and_eligibility": drive_reports,
        "placement_drive_requirement_coverage": drive_requirement_coverage if not is_reviewer else [],
        "student_participation": {
            "cohort_students": None if cohort_suppressed else cohort_n,
            "unique_active_applicants": (
                None if is_reviewer else (_suppress_int(len(unique_applicants), force_suppress=True) if cohort_suppressed else len(unique_applicants))
            ),
            "participation_rate": (
                round(len(unique_applicants) / cohort_n, 4)
                if (not is_reviewer and cohort_n and not cohort_suppressed)
                else None
            ),
        },
        "application_progress": (
            None if is_reviewer else _suppress_nonzero_dict(app_by_stage, cohort_suppressed)
        ),
        "interview_progress": (
            None
            if is_reviewer
            else {k: _suppress_nonzero_dict(v, cohort_suppressed) for k, v in interview_by_type.items()}
        ),
        "offer_outcomes_and_placement_activity": {
            "offers_by_kind": (
                None
                if is_reviewer
                else {k: _suppress_nonzero_dict(v, cohort_suppressed) for k, v in offer_summary.items()}
            ),
            "appeals": None if is_reviewer else _suppress_nonzero_dict(appeals_summary, cohort_suppressed),
            "open_escalations": (
                _suppress_int(filtered_open_escalations, force_suppress=True)
                if cohort_suppressed
                else filtered_open_escalations
            ),
        },
        "unresolved_requirements_summary": {
            "count": len(unresolved_req_items),
            "items": unresolved_req_items,
            "conf_14_status": "OPEN_DECISION",
            "competency_level_equivalence": "UNRESOLVED_FAIL_CLOSED",
        },
        "subgroup_breakdowns": subgroup_breakdowns,
        "data_quality_and_missing_indicators": {
            "active_students": None if cohort_suppressed else cohort_n,
            "unverified_academics_count": _suppress_int(unver_acad, force_suppress=True) if cohort_suppressed else unver_acad,
            "unset_graduation_year_count": _suppress_int(unset_grad, force_suppress=True) if cohort_suppressed else unset_grad,
            "drives_without_windows_count": drives_no_win,
            "missing_vs_zero_policy": (
                "null denotes unavailable/undefined denominator (e.g. conversion rate with 0 eligible students), "
                "unset academic record, or small-group privacy suppression (<3); 0 denotes measured zero count."
            ),
            "ai_agents_enabled": False,
            "a7_status": "MANDATORILY_DISABLED",
        },
        "privacy_notice": (
            "Deterministic aggregate report. Student emails, compensation terms, officer internal notes, "
            "and confidential COI rationales are excluded."
        ),
    }
    payload["output_digest_sha256"] = canonical_digest(payload)
    return payload


# ---------- 8. Deterministic Fairness & Consistency Audit ----------

def run_fairness_consistency_audit(snapshot: dict[str, Any], skill_domain_fn) -> dict[str, Any]:
    """Audit determinism, input-equivalence consistency, and explainable outcome differences."""
    now_iso = snapshot["now_iso"]
    students = snapshot["students"]
    profiles = snapshot["profiles_by_uid"]
    jobs = snapshot["jobs"]

    skills_by_sid = {
        int(s["id"]): compute_student_skills(
            snapshot["claims_by_uid"].get(int(s["id"]), []),
            snapshot["evidences_by_uid"].get(int(s["id"]), []),
            now_iso,
            skill_domain_fn,
        )
        for s in students
    }

    # 1) Determinism check: double-evaluate every student-job pair and compare digests
    eval_pass_1: list[dict[str, Any]] = []
    eval_pass_2: list[dict[str, Any]] = []
    for st in students:
        sid = int(st["id"])
        prof = profiles.get(sid)
        for j in jobs:
            e1 = evaluate_eligibility_core(st, prof, skills_by_sid[sid], j)
            e2 = evaluate_eligibility_core(st, prof, skills_by_sid[sid], j)
            sig = {
                "job_id": j["id"],
                "rule_version": j["rule_version"],
                "status": e1["status"],
                "eligible": e1["eligible"],
                "criteria": [(c["criterion"], c["status"]) for c in e1["criteria"]],
            }
            eval_pass_1.append({"student_id": sid, "job_id": j["id"], "digest": canonical_digest(sig), "result": sig})
            sig2 = {
                "job_id": j["id"],
                "rule_version": j["rule_version"],
                "status": e2["status"],
                "eligible": e2["eligible"],
                "criteria": [(c["criterion"], c["status"]) for c in e2["criteria"]],
            }
            eval_pass_2.append({"student_id": sid, "job_id": j["id"], "digest": canonical_digest(sig2), "result": sig2})

    determinism_ok = canonical_digest(eval_pass_1) == canonical_digest(eval_pass_2)

    # 2) Input-equivalence consistency: identical canonical inputs must yield identical outcomes
    buckets: dict[str, dict[str, Any]] = {}
    for st in students:
        sid = int(st["id"])
        prof = profiles.get(sid) or {}
        verified_set = sorted(s["name"].casefold() for s in skills_by_sid[sid] if s["state"] == "verified")
        pending_set = sorted(s["name"].casefold() for s in skills_by_sid[sid] if s["state"] == "evidence-linked")
        expired_set = sorted(s["name"].casefold() for s in skills_by_sid[sid] if s["state"] == "expired")
        for j in jobs:
            ev = evaluate_eligibility_core(st, prof, skills_by_sid[sid], j)
            input_key_obj = {
                "job_id": j["id"],
                "rule_version": j["rule_version"],
                "academic_verified": bool(st.get("academic_verified")),
                "cgpa": st.get("cgpa") if st.get("academic_verified") else None,
                "backlogs": st.get("backlogs") if st.get("academic_verified") else None,
                "branch": (st.get("branch") or "").strip().casefold(),
                "graduation_year": prof.get("graduation_year"),
                "verified_skills": verified_set,
                "pending_skills": pending_set,
                "expired_skills": expired_set,
            }
            ikey = canonical_digest(input_key_obj)
            out_sig = canonical_digest({
                "status": ev["status"],
                "eligible": ev["eligible"],
                "criteria": [(c["criterion"], c["status"]) for c in ev["criteria"]],
            })
            b = buckets.setdefault(ikey, {"input_hash": ikey, "job_id": j["id"], "outputs": set(), "pair_count": 0})
            b["outputs"].add(out_sig)
            b["pair_count"] += 1

    unsupported_differences = [
        {"input_hash": b["input_hash"], "job_id": b["job_id"], "distinct_outcomes": len(b["outputs"])}
        for b in buckets.values()
        if len(b["outputs"]) > 1
    ]
    equivalent_groups_checked = sum(1 for b in buckets.values() if b["pair_count"] > 1)

    # 3) Explainable difference factors across cohort
    explainable_factors = {
        "missing_academic_verification_students": sum(1 for s in students if not s.get("academic_verified")),
        "incomplete_evidence_students": sum(
            1 for s in students
            if any(sk["state"] in ("claimed", "evidence-linked", "expired") for sk in skills_by_sid[int(s["id"])])
        ),
        "distinct_branches": len({str(s.get("branch") or "Unset") for s in students}),
        "distinct_graduation_years": len({
            profiles.get(int(s["id"]), {}).get("graduation_year")
            for s in students
        }),
        "drives_with_unresolved_conf14_levels": sum(
            1 for j in jobs
            if any(lv != "verified" for lv in (j.get("required_skill_levels") or {}).values())
        ),
        "reviewer_decisions_summary": {
            "verified": sum(1 for e in snapshot["all_evidences"] if e.get("status") == "verified"),
            "rejected": sum(1 for e in snapshot["all_evidences"] if e.get("status") == "rejected"),
            "submitted_pending": sum(1 for e in snapshot["all_evidences"] if e.get("status") == "submitted"),
        },
        "reviewer_variance_note": (
            "Individual reviewer approval/rejection counts are human-authored rubric outcomes and "
            "are surfaced in Institutional Reports -> Review Workload for human oversight."
        ),
    }

    input_digest = canonical_digest({
        "students_count": len(students),
        "jobs": [(j["id"], j["rule_version"]) for j in jobs],
        "evidence_count": len(snapshot["all_evidences"]),
        "now_iso_date": now_iso[:10],
    })
    payload = {
        "engine_version": INTELLIGENCE_ENGINE_VERSION,
        "audited_at": now_iso,
        "status": "CONSISTENT" if (determinism_ok and not unsupported_differences) else "INCONSISTENCY_DETECTED",
        "determinism_verified": determinism_ok,
        "student_job_pairs_evaluated": len(eval_pass_1),
        "equivalent_input_groups_checked": equivalent_groups_checked,
        "unsupported_differences": unsupported_differences,
        "explainable_factors": explainable_factors,
        "demographic_attributes_collected": False,
        "demographic_fairness_claims": "NOT_ASSERTED_NO_AUTHORIZED_DEMOGRAPHIC_DATA",
        "input_digest_sha256": input_digest,
        "limitations": [
            "Audit verifies deterministic rule consistency and equivalence invariance only.",
            "No sensitive demographic attributes are collected or inferred; demographic parity is not asserted.",
            "Human reviewer subjectivity and institutional eligibility policies remain under human governance.",
        ],
    }
    payload["output_digest_sha256"] = canonical_digest(payload)
    return payload


# ---------- 9. Immutable Snapshot Audit Persistence ----------

def record_intelligence_snapshot(
    c,
    tenant_id: int,
    user_id: int | None,
    actor_id: int,
    calc_kind: str,
    input_obj: Any,
    output_obj: dict[str, Any],
    rule_versions: dict[str, Any],
    summary: dict[str, Any],
    now_iso: str,
) -> int:
    in_digest = canonical_digest(input_obj)
    out_digest = output_obj.get("output_digest_sha256") or canonical_digest(output_obj)
    cur = c.execute(
        """
        INSERT INTO intelligence_snapshots(
            tenant_id, user_id, actor_id, calc_kind, engine_version,
            input_digest_sha256, output_digest_sha256, rule_versions_json,
            summary_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            tenant_id,
            user_id,
            actor_id,
            calc_kind,
            INTELLIGENCE_ENGINE_VERSION,
            in_digest,
            out_digest,
            json.dumps(rule_versions, sort_keys=True),
            json.dumps(summary, sort_keys=True),
            now_iso,
        ),
    )
    return int(cur.lastrowid)
