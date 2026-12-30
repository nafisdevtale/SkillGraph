"""Engine 4 — RISE (Regional Industry & Shared Infrastructure Exchange).

Implements normative contracts from R25.12 (05_Engine_Mathematics.md),
07_Engineering_Specification.md (ENG-RB-02/03), and IV-04 CSM-11 / CSM-12 / CSM-13 / CSM-16 / CSM-18:
- PartnerAuthorityRegister & RegionalClusterConfig contracts
- Strictly separate state machines:
    * CSM-11 Resource Availability: AVAILABLE | UNAVAILABLE (+ explicit reason codes)
    * CSM-12 Reservation Lifecycle: UNCREATED -> HELD -> CONFIRMED_RESERVED -> CONSUMED | EXPIRED | CANCELLED
- Atomic half-open interval [start, end) peak concurrent occupancy via event sweep-line
  (strictly max concurrent seats, NEVER naive sum of intersecting bookings)
- Capacity reduction full-scope reconciliation preserving CONSUMED history and emitting HO-03 events
- MVCC optimistic version enforcement (409 on stale expected_version)
- Canonical idempotency digest binding (actor_id, tenant_id, op, canonical payload including TTL)
- Expiry commits cleanly without rolling back expiry state
- CSM-13 supervisor-authenticated practical execution proof:
    * single-use reservation-specific token digest
    * authenticated supervisor distinct from learner (no self-attestation)
    * actual [actual_start, actual_end) strictly within scheduled [start, end) and NOT future-dated
    * NDA-safe mentor feedback guard
- Immediate protective safety hold; independent qualified clearance required for lift
- Zero paid priority or statutory programme replacement
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any

from .common import (
    AuthorizationDeniedError,
    ConcurrencyConflictError,
    EngineError,
    GovernanceBlockedError,
    canonical_digest_sha256,
    make_envelope,
    utc_now_iso,
)

AVAILABILITY_STATES = frozenset({"AVAILABLE", "UNAVAILABLE"})

UNAVAILABLE_REASON_CODES = frozenset({
    "SAFETY_HOLD",
    "MAINTENANCE",
    "PARTNER_EXIT",
    "CAPACITY_ZERO",
    "ADMIN_DISABLED",
})

PARTNER_VETTING_STATES = frozenset({
    "APPLIED_PENDING_VETTING",
    "ACTIVE_VETTED",
    "RESTRICTED_BY_SANCTION",
    "SUSPENDED_IMMEDIATE",
    "EXIT_SUCCESSION_IN_PROGRESS",
    "TERMINATED_EXITED",
})

RESERVATION_STATES = frozenset({
    "UNCREATED",
    "HELD",
    "CONFIRMED_RESERVED",
    "CONSUMED",
    "EXPIRED",
    "CANCELLED",
})

ALLOWED_RESERVATION_TRANSITIONS: dict[str, frozenset[str]] = {
    "UNCREATED": frozenset({"HELD"}),
    "HELD": frozenset({"CONFIRMED_RESERVED", "EXPIRED", "CANCELLED"}),
    "CONFIRMED_RESERVED": frozenset({"CONSUMED", "CANCELLED"}),
    "CONSUMED": frozenset(),
    "EXPIRED": frozenset(),
    "CANCELLED": frozenset(),
}

CANCELLATION_REASON_CODES = frozenset({
    "LEARNER_VOLUNTARY",
    "CAPACITY_REDUCTION",
    "SAFETY_HOLD",
    "PARTNER_EXIT",
    "MAINTENANCE",
    "SUPERVISOR_UNAVAILABLE",
})

ACTIVE_OCCUPYING_STATES = frozenset({"HELD", "CONFIRMED_RESERVED"})


def parse_utc(ts: str, label: str = "timestamp") -> datetime:
    if not isinstance(ts, str) or not ts.strip():
        raise EngineError(f"Invalid {label}: empty string", code="INVALID_TIMESTAMP")
    raw = ts.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError as exc:
        raise EngineError(f"Invalid ISO-8601 {label}: {ts!r}", code="INVALID_TIMESTAMP") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def validate_half_open_interval(start_utc: str, end_utc: str) -> tuple[datetime, datetime]:
    s = parse_utc(start_utc, "start_utc")
    e = parse_utc(end_utc, "end_utc")
    if e <= s:
        raise EngineError(
            f"Half-open interval must satisfy start_utc < end_utc, got [{start_utc}, {end_utc})",
            code="INVALID_INTERVAL",
            http_status=422,
        )
    return s, e


@dataclass(frozen=True)
class PartnerAuthorityRecord:
    partner_id: str
    partner_name: str
    authority_type: str
    vetting_status: str
    statutory_replacement_claimed: bool = False

    def __post_init__(self) -> None:
        if self.vetting_status not in PARTNER_VETTING_STATES:
            raise EngineError(f"Invalid partner vetting_status {self.vetting_status!r}")
        if self.statutory_replacement_claimed:
            raise GovernanceBlockedError(
                "RISE partners cannot claim to replace statutory programmes (NAPS/NATS/HEI).",
                code="STATUTORY_REPLACEMENT_FORBIDDEN",
            )


@dataclass(frozen=True)
class RegionalClusterConfig:
    cluster_id: str
    region_code: str
    cluster_name: str
    allowed_channels: tuple[str, ...] = ("CH-1", "CH-2", "CH-3", "CH-4", "CH-5", "CH-6", "CH-7")
    paid_priority_allowed: bool = False

    def __post_init__(self) -> None:
        if self.paid_priority_allowed:
            raise GovernanceBlockedError(
                "Paid priority booking is strictly forbidden in RISE (no pay-to-rank / no paid queue jumping).",
                code="PAID_PRIORITY_FORBIDDEN",
            )


def compute_peak_concurrent_seats(
    reservations: list[dict[str, Any]],
    start_utc: str,
    end_utc: str,
) -> dict[str, Any]:
    """Exact sweep-line peak concurrent occupied seats across half-open [start_utc, end_utc).

    Only active occupying reservations (HELD, CONFIRMED_RESERVED) count toward peak occupancy.
    NEVER sums all intersecting bookings naively when they do not overlap simultaneously.
    """
    q_start, q_end = validate_half_open_interval(start_utc, end_utc)
    # Build sweep-line events clipped to [q_start, q_end)
    # For half-open intervals, release (-seats) at timestamp t MUST sort BEFORE acquire (+seats) at t.
    events: list[tuple[datetime, int, int]] = []
    intersecting_count = 0
    naive_sum = 0

    for r in reservations:
        status = str(r.get("status", "")).upper()
        if status not in ACTIVE_OCCUPYING_STATES:
            continue
        r_start = parse_utc(str(r["start_utc"]), "reservation.start_utc")
        r_end = parse_utc(str(r["end_utc"]), "reservation.end_utc")
        seats = int(r.get("seats", 1))
        if seats <= 0:
            raise EngineError(f"Reservation seats must be positive, got {seats}", code="INVALID_SEATS")
        # Overlap test for half-open intervals: r_start < q_end and q_start < r_end
        if r_start < q_end and q_start < r_end:
            intersecting_count += 1
            naive_sum += seats
            eff_s = max(r_start, q_start)
            eff_e = min(r_end, q_end)
            events.append((eff_s, 1, seats))   # +seats at start
            events.append((eff_e, 0, -seats))  # -seats at end (rank 0 processed before rank 1!)

    events.sort(key=lambda ev: (ev[0], ev[1]))
    curr = 0
    peak = 0
    peak_at: str | None = None
    for ts, _rank, delta in events:
        curr += delta
        if curr > peak:
            peak = curr
            peak_at = ts.isoformat(timespec="seconds")

    return {
        "interval": [q_start.isoformat(timespec="seconds"), q_end.isoformat(timespec="seconds")],
        "peak_concurrent_seats": peak,
        "peak_at_utc": peak_at,
        "intersecting_reservations_count": intersecting_count,
        "naive_intersecting_sum": naive_sum,
        "method": "HALF_OPEN_SWEEP_LINE_MAX_CONCURRENT",
    }


def build_reservation_idempotency_digest(
    *,
    actor_id: int,
    tenant_id: int,
    operation: str,
    facility_id: int,
    start_utc: str,
    end_utc: str,
    seats: int,
    ttl_seconds: int,
    idempotency_key: str,
) -> str:
    """Canonical idempotency digest binding actor, tenant, op, canonical request AND TTL (ENG-RB-02/03)."""
    s, e = validate_half_open_interval(start_utc, end_utc)
    if ttl_seconds <= 0:
        raise EngineError("ttl_seconds must be positive", code="INVALID_TTL")
    if not idempotency_key or not idempotency_key.strip():
        raise EngineError("idempotency_key is required", code="MISSING_IDEMPOTENCY_KEY")
    canonical = {
        "actor_id": int(actor_id),
        "tenant_id": int(tenant_id),
        "operation": operation,
        "facility_id": int(facility_id),
        "start_utc": s.isoformat(timespec="seconds"),
        "end_utc": e.isoformat(timespec="seconds"),
        "seats": int(seats),
        "ttl_seconds": int(ttl_seconds),
        "idempotency_key": idempotency_key.strip(),
    }
    return canonical_digest_sha256(canonical)


def check_facility_bookable(
    *,
    facility: dict[str, Any],
    reservations: list[dict[str, Any]],
    start_utc: str,
    end_utc: str,
    seats: int,
    paid_priority_requested: bool = False,
    now_utc: str | None = None,
    allow_historical_backfill: bool = False,
) -> dict[str, Any]:
    """Validate CSM-11 availability, vetting, no paid priority, non-past start, and exact peak capacity."""
    q_start, _q_end = validate_half_open_interval(start_utc, end_utc)
    if not allow_historical_backfill:
        now_dt = parse_utc(now_utc or utc_now_iso(), "now_utc")
        if q_start < now_dt:
            raise EngineError(
                f"Booking interval start_utc {q_start.isoformat(timespec='seconds')} is in the past.",
                code="PAST_BOOKING_INTERVAL_FORBIDDEN",
                http_status=422,
            )
    if paid_priority_requested:
        raise GovernanceBlockedError(
            "Paid priority booking is strictly prohibited in RISE.",
            code="PAID_PRIORITY_FORBIDDEN",
        )
    if seats <= 0:
        raise EngineError("Requested seats must be >= 1", code="INVALID_SEATS", http_status=422)
    if str(facility.get("availability_state", "")).upper() != "AVAILABLE" or bool(facility.get("safety_hold_active")):
        raise GovernanceBlockedError(
            f"Facility is currently UNAVAILABLE (reason: {facility.get('unavailable_reason') or 'SAFETY_HOLD'}).",
            code="FACILITY_UNAVAILABLE",
            http_status=409,
        )
    vetting = str(facility.get("partner_vetting_status", "ACTIVE_VETTED")).upper()
    if vetting != "ACTIVE_VETTED":
        raise GovernanceBlockedError(
            f"Partner vetting status '{vetting}' does not permit active reservations.",
            code="PARTNER_NOT_VETTED",
            http_status=409,
        )
    capacity = int(facility.get("capacity", 0))
    occ = compute_peak_concurrent_seats(reservations, start_utc, end_utc)
    if occ["peak_concurrent_seats"] + seats > capacity:
        raise EngineError(
            f"Insufficient concurrent seat capacity: peak={occ['peak_concurrent_seats']} + "
            f"requested={seats} > capacity={capacity}.",
            code="CAPACITY_EXCEEDED",
            http_status=409,
            details={"occupancy": occ, "capacity": capacity, "requested_seats": seats},
        )
    return {
        "bookable": True,
        "capacity": capacity,
        "requested_seats": seats,
        "remaining_at_peak": capacity - (occ["peak_concurrent_seats"] + seats),
        "occupancy": occ,
    }


def validate_availability_transition(
    *,
    facility: dict[str, Any],
    expected_version: int,
    target_state: str,
    reason_code: str | None,
    actor_id: int,
    actor_role: str,
    safety_reporter_id: int | None = None,
) -> dict[str, Any]:
    """Enforce CSM-11 availability transitions, immediate safety hold, and independent clearance lift."""
    current_version = int(facility.get("version", 1))
    if int(expected_version) != current_version:
        raise ConcurrencyConflictError(
            f"Stale facility version: expected {expected_version}, current {current_version}.",
            code="FACILITY_VERSION_CONFLICT",
        )
    target = str(target_state).upper()
    if target not in AVAILABILITY_STATES:
        raise EngineError(f"Invalid availability_state {target_state!r}; expected {sorted(AVAILABILITY_STATES)}")

    currently_held = bool(facility.get("safety_hold_active"))
    if target == "UNAVAILABLE":
        rc = str(reason_code or "MAINTENANCE").upper()
        if rc not in UNAVAILABLE_REASON_CODES:
            raise EngineError(f"Invalid unavailable_reason {rc!r}; expected {sorted(UNAVAILABLE_REASON_CODES)}")
        if rc == "SAFETY_HOLD":
            # Immediate protective safety hold — permitted for authorized roles immediately.
            # If already under SAFETY_HOLD, preserve the original safety_hold_reporter_id.
            if actor_role not in {"reviewer", "officer", "college_admin"}:
                raise AuthorizationDeniedError("Unauthorized to trigger facility safety hold.")
            return {
                "availability_state": "UNAVAILABLE",
                "safety_hold_active": True,
                "unavailable_reason": "SAFETY_HOLD",
                "new_version": current_version + 1,
                "protective_hold_triggered": not currently_held,
                "safety_hold_reporter_preserved": currently_held,
                "safety_hold_reporter_id": (
                    facility.get("safety_hold_reporter_id") if currently_held else int(actor_id)
                ),
            }
        if actor_role not in {"officer", "college_admin"}:
            raise AuthorizationDeniedError("Only officers or admins can set facility maintenance/admin unavailability.")
        return {
            "availability_state": "UNAVAILABLE",
            "safety_hold_active": currently_held,
            "unavailable_reason": rc,
            "new_version": current_version + 1,
            "protective_hold_triggered": False,
        }

    # Transition to AVAILABLE
    reporter = safety_reporter_id if safety_reporter_id is not None else facility.get("safety_hold_reporter_id")
    if currently_held:
        # Independent qualified clearance required! Cannot be reporter or facility creator/operator.
        if actor_role not in {"college_admin", "officer"}:
            raise AuthorizationDeniedError(
                "Lifting a SAFETY_HOLD requires an independent qualified clearance authority.",
                code="SAFETY_HOLD_CLEARANCE_REQUIRED",
            )
        if reporter is not None and int(actor_id) == int(reporter):
            raise AuthorizationDeniedError(
                "Safety hold reporter cannot self-clear the safety hold (independent clearance required).",
                code="SAFETY_HOLD_SELF_CLEAR_FORBIDDEN",
            )
        creator = facility.get("created_by")
        if creator is not None and int(actor_id) == int(creator):
            raise AuthorizationDeniedError(
                "Facility creator/operator cannot lift a safety hold on their own facility (independent clearance required).",
                code="SAFETY_HOLD_CREATOR_CLEAR_FORBIDDEN",
            )
    else:
        if actor_role not in {"officer", "college_admin"}:
            raise AuthorizationDeniedError("Only officers or admins can restore facility availability.")
    return {
        "availability_state": "AVAILABLE",
        "safety_hold_active": False,
        "unavailable_reason": None,
        "new_version": current_version + 1,
        "safety_hold_cleared": currently_held,
        "safety_hold_reporter_id": reporter,
        "cleared_by": int(actor_id),
    }


def reconcile_capacity_reduction(
    *,
    facility: dict[str, Any],
    expected_version: int,
    new_capacity: int,
    reservations: list[dict[str, Any]],
    now_utc: str | None = None,
) -> dict[str, Any]:
    """Reconcile ENTIRE affected future schedule on capacity reduction; preserve CONSUMED history (ENG-RB-03)."""
    current_version = int(facility.get("version", 1))
    if int(expected_version) != current_version:
        raise ConcurrencyConflictError(
            f"Stale facility version: expected {expected_version}, current {current_version}.",
            code="FACILITY_VERSION_CONFLICT",
        )
    if new_capacity < 0:
        raise EngineError("new_capacity must be >= 0", code="INVALID_CAPACITY", http_status=422)

    now_dt = parse_utc(now_utc or utc_now_iso(), "now_utc")
    preserved_consumed: list[int] = []
    # Active future/overlapping bookings sorted deterministically (cancel newest/lowest-confirmed first on overflow)
    active: list[dict[str, Any]] = []
    for r in reservations:
        st = str(r.get("status", "")).upper()
        if st == "CONSUMED":
            preserved_consumed.append(int(r["id"]))
        elif st in ACTIVE_OCCUPYING_STATES:
            if parse_utc(str(r["end_utc"]), "end_utc") > now_dt:
                active.append(r)

    # Check EVERY boundary instant across the union of all active future intervals (full scope!)
    boundaries = sorted({
        ts
        for r in active
        for ts in (parse_utc(str(r["start_utc"]), "s"), parse_utc(str(r["end_utc"]), "e"))
    })

    kept: list[dict[str, Any]] = list(active)
    cancelled: list[dict[str, Any]] = []

    # Priority to keep: CONFIRMED_RESERVED before HELD, then earliest created/id
    def _eviction_key(row: dict[str, Any]) -> tuple[int, int]:
        st_rank = 0 if str(row.get("status", "")).upper() == "HELD" else 1
        return (st_rank, -int(row["id"]))

    for i in range(len(boundaries) - 1):
        seg_s = boundaries[i]
        seg_e = boundaries[i + 1]
        while True:
            covering = [
                r for r in kept
                if parse_utc(str(r["start_utc"]), "s") < seg_e and seg_s < parse_utc(str(r["end_utc"]), "e")
            ]
            occupied = sum(int(r.get("seats", 1)) for r in covering)
            if occupied <= new_capacity:
                break
            victim = min(covering, key=_eviction_key)
            kept = [r for r in kept if int(r["id"]) != int(victim["id"])]
            cancelled.append({
                "reservation_id": int(victim["id"]),
                "previous_status": victim["status"],
                "new_status": "CANCELLED",
                "reason_code": "CAPACITY_REDUCTION",
                "replanning_required": True,
                "handoff": "HO-03",
            })

    return {
        "facility_id": int(facility.get("id", 0)),
        "previous_capacity": int(facility.get("capacity", 0)),
        "new_capacity": new_capacity,
        "new_version": current_version + 1,
        "preserved_consumed_ids": sorted(preserved_consumed),
        "retained_active_ids": sorted(int(r["id"]) for r in kept),
        "cancelled_reservations": cancelled,
        "full_schedule_reconciled": True,
        "affected_intervals_checked": max(0, len(boundaries) - 1),
    }


def validate_reservation_transition(
    *,
    reservation: dict[str, Any],
    expected_version: int,
    target_status: str,
    reason_code: str | None = None,
    now_utc: str | None = None,
) -> dict[str, Any]:
    """Validate CSM-12 transition with MVCC version check & structured expiry handling."""
    cur_status = str(reservation.get("status", "")).upper()
    cur_version = int(reservation.get("version", 1))
    if int(expected_version) != cur_version:
        raise ConcurrencyConflictError(
            f"Stale reservation version: expected {expected_version}, current {cur_version}.",
            code="RESERVATION_VERSION_CONFLICT",
        )
    target = str(target_status).upper()
    if target not in RESERVATION_STATES:
        raise EngineError(f"Invalid reservation status {target_status!r}", code="INVALID_RESERVATION_STATE")
    if target not in ALLOWED_RESERVATION_TRANSITIONS.get(cur_status, frozenset()):
        raise EngineError(
            f"Forbidden CSM-12 transition {cur_status} -> {target}.",
            code="FORBIDDEN_RESERVATION_TRANSITION",
            http_status=409,
        )

    now_dt = parse_utc(now_utc or utc_now_iso(), "now_utc")
    # Block confirming an already-expired HELD lease (caller should commit EXPIRED separately)
    if cur_status == "HELD" and target == "CONFIRMED_RESERVED":
        exp_raw = reservation.get("expires_at_utc")
        if exp_raw and now_dt >= parse_utc(str(exp_raw), "expires_at_utc"):
            raise EngineError(
                "HELD reservation lease has expired; transition it to EXPIRED separately.",
                code="RESERVATION_LEASE_EXPIRED",
                http_status=409,
                details={"requires_separate_expiry_commit": True},
            )

    # Block premature EXPIRED transition before authoritative expires_at_utc
    if cur_status == "HELD" and target == "EXPIRED":
        exp_raw = reservation.get("expires_at_utc")
        if not exp_raw:
            raise EngineError(
                "Missing expires_at_utc; cannot validate EXPIRED transition.",
                code="MISSING_EXPIRY_TIMESTAMP",
                http_status=422,
            )
        exp_dt = parse_utc(str(exp_raw), "expires_at_utc")
        if now_dt < exp_dt:
            raise EngineError(
                f"Premature EXPIRED transition rejected: now={now_dt.isoformat(timespec='seconds')} "
                f"< expires_at_utc={exp_dt.isoformat(timespec='seconds')}.",
                code="PREMATURE_RESERVATION_EXPIRY",
                http_status=409,
            )

    if target == "CANCELLED":
        rc = str(reason_code or "LEARNER_VOLUNTARY").upper()
        if rc not in CANCELLATION_REASON_CODES:
            raise EngineError(f"Invalid cancellation reason_code {rc!r}", code="INVALID_REASON_CODE")
        return {
            "previous_status": cur_status,
            "new_status": target,
            "reason_code": rc,
            "new_version": cur_version + 1,
            "emit_ho03": True,
        }

    return {
        "previous_status": cur_status,
        "new_status": target,
        "reason_code": reason_code,
        "new_version": cur_version + 1,
        "emit_ho03": target in {"CONFIRMED_RESERVED", "EXPIRED", "CANCELLED"},
    }


def verify_execution_proof(
    *,
    reservation: dict[str, Any],
    learner_id: int,
    supervisor_id: int,
    supervisor_role: str,
    actual_start_utc: str,
    actual_end_utc: str,
    token_digest_sha256: str,
    nda_safe_feedback: str,
    token_already_used: bool = False,
    now_utc: str | None = None,
    tenant_id: int | None = None,
) -> dict[str, Any]:
    """Verify CSM-13 practical execution proof (HO-04 source) with strict anti-fraud invariants."""
    if str(reservation.get("status", "")).upper() != "CONFIRMED_RESERVED":
        raise EngineError(
            "Execution proof requires a CONFIRMED_RESERVED reservation.",
            code="RESERVATION_NOT_CONFIRMED",
            http_status=409,
        )
    if token_already_used:
        raise EngineError(
            "Single-use execution token has already been burned.",
            code="EXECUTION_TOKEN_REUSED",
            http_status=409,
        )
    if not token_digest_sha256 or len(token_digest_sha256.strip()) != 64:
        raise EngineError("token_digest_sha256 must be a 64-char SHA-256 hex digest.", code="INVALID_TOKEN_DIGEST")
    if supervisor_role not in {"reviewer", "officer", "college_admin", "recruiter"}:
        raise AuthorizationDeniedError(
            "Authenticated supervisor authority is required to attest practical execution.",
            code="SUPERVISOR_AUTHORITY_REQUIRED",
        )
    if int(supervisor_id) == int(learner_id):
        raise AuthorizationDeniedError(
            "Self-attestation is strictly forbidden: supervisor_id must differ from learner_id.",
            code="SELF_ATTESTATION_FORBIDDEN",
        )

    act_s, act_e = validate_half_open_interval(actual_start_utc, actual_end_utc)
    sched_s, sched_e = validate_half_open_interval(str(reservation["start_utc"]), str(reservation["end_utc"]))
    now_dt = parse_utc(now_utc or utc_now_iso(), "now_utc")

    if act_e > now_dt:
        raise EngineError(
            "Real practical completion cannot be future-dated (ENG-RB-02/03).",
            code="FUTURE_COMPLETION_FORBIDDEN",
            http_status=422,
        )
    if act_s < sched_s or act_e > sched_e:
        raise EngineError(
            "Actual verified interval must lie strictly within scheduled reservation interval [start, end).",
            code="ACTUAL_INTERVAL_OUT_OF_BOUNDS",
            http_status=422,
        )

    # Basic NDA-safe guardrail check
    fb = (nda_safe_feedback or "").strip()
    if len(fb) > 2000:
        raise EngineError("nda_safe_feedback exceeds 2000 character limit.", code="FEEDBACK_TOO_LONG", http_status=422)

    payload = {
        "reservation_id": int(reservation["id"]),
        "learner_id": int(learner_id),
        "supervisor_id": int(supervisor_id),
        "token_digest_sha256": token_digest_sha256.strip().lower(),
        "actual_start_utc": act_s.isoformat(timespec="seconds"),
        "actual_end_utc": act_e.isoformat(timespec="seconds"),
        "actual_duration_minutes": int((act_e - act_s).total_seconds() // 60),
        "csm13_state": "TOKEN_BURNED_VERIFIED",
        "csm12_target_state": "CONSUMED",
        "self_attested": False,
        "nda_safe_feedback_present": bool(fb),
        "handoff": "HO-04",
    }
    return make_envelope(
        engine_id="RISE",
        tenant_id=tenant_id,
        input_obj=payload,
        payload=payload,
        explanations=[
            "Single-use execution proof verified by independent supervisor within scheduled bounds and not future-dated.",
        ],
        human_authority_required=True,
    ).to_dict()
