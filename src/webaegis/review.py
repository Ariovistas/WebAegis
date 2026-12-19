"""Triage states, transitions and exception governance (plan capability C012).

Decisions are append-only: each one has a revision number, and a new decision must name
the revision it builds on (optimistic concurrency). Suppression is worked out at gate
time from unexpired ``false_positive`` / ``accepted_risk`` decisions; observations are
never deleted, and missing coverage can never be suppressed.
"""

from __future__ import annotations

from datetime import datetime, timedelta

STATES = ("open", "confirmed", "false_positive", "accepted_risk", "fix_proposed", "verified_resolved")
SUPPRESSING = {"false_positive", "accepted_risk"}
NEEDS_REVIEWER = {"false_positive", "accepted_risk", "verified_resolved"}
NEEDS_EXPIRY = {"false_positive", "accepted_risk"}
MAX_EXCEPTION_DAYS = 365
ROLES = ("operator", "reviewer", "admin", "system")
HUMAN_ROLES = ("operator", "reviewer", "admin")

TRANSITIONS = {
    "open": {"confirmed", "false_positive", "accepted_risk", "fix_proposed"},
    "confirmed": {"false_positive", "accepted_risk", "fix_proposed", "open"},
    "false_positive": {"open", "confirmed"},
    "accepted_risk": {"open", "confirmed", "fix_proposed"},
    "fix_proposed": {"verified_resolved", "confirmed", "open"},
    "verified_resolved": {"open"},
}


class ReviewError(Exception):
    """Raised for an invalid transition (HTTP 409/422) or a missing permission (HTTP 403)."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def check_transition(current: str, current_revision: int, new_state: str, *, role: str, reason: str,
                     expires_at: datetime | None, expected_revision: int, now: datetime,
                     resolved_by_comparison: bool) -> None:
    if new_state not in STATES:
        raise ReviewError("invalid", f"unknown state '{new_state}'")
    if role not in ROLES:
        raise ReviewError("invalid", f"unknown role '{role}'")
    if expected_revision != current_revision:
        raise ReviewError("stale", f"finding is at revision {current_revision}, not {expected_revision}; reload and retry")
    if new_state not in TRANSITIONS[current]:
        raise ReviewError("invalid", f"cannot move from {current} to {new_state}")
    if role == "system" and not (current == "verified_resolved" and new_state == "open"):
        raise ReviewError("denied", "the system role may only reopen a regressed finding")
    if role == "admin":
        raise ReviewError("denied", "administrators manage the workspace but do not triage findings")
    if new_state in NEEDS_REVIEWER and role != "reviewer":
        raise ReviewError("denied", f"only a reviewer can set {new_state}")
    if not reason.strip():
        raise ReviewError("invalid", "a reason is required")
    if new_state in NEEDS_EXPIRY:
        if expires_at is None:
            raise ReviewError("invalid", f"{new_state} needs an expiry date")
        if expires_at <= now or expires_at > now + timedelta(days=MAX_EXCEPTION_DAYS):
            raise ReviewError("invalid", f"expiry must be in the future and within {MAX_EXCEPTION_DAYS} days")
    if new_state == "verified_resolved" and not resolved_by_comparison:
        raise ReviewError("invalid", "verified_resolved needs a comparison that shows the finding as candidate-resolved")


def is_suppressed(state: str, expires_at: datetime | None, at: datetime) -> bool:
    return state in SUPPRESSING and expires_at is not None and expires_at > at
