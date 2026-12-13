"""Deterministic UMCS retention policy. Task/run lifecycle remains authoritative in TOME/WORE."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

TEMPORARY_RETENTION_DAYS = 30
# Server-owned metadata key: a caller-requested deadline shorter than the 30-day policy.
RETENTION_DEADLINE_KEY = "umcs_retention_deadline"
PROTECTED_TASK_STATES = frozenset({"ACTIVE", "RUNNING", "PAUSED", "RESUMABLE", "PENDING"})
TERMINAL_TASK_STATES = frozenset({"COMPLETED", "FAILED", "CANCELLED", "EXPIRED"})


def temporary_expiry(
    *, completed_at: datetime | None = None, last_relevant_use_at: datetime | None = None
) -> datetime:
    """30 days from completion, otherwise 30 days from the last relevant use."""
    anchor = completed_at or last_relevant_use_at
    if anchor is None or anchor.tzinfo is None or anchor.utcoffset() is None:
        raise ValueError("A timezone-aware completion or last-use timestamp is required.")
    return anchor.astimezone(UTC) + timedelta(days=TEMPORARY_RETENTION_DAYS)


def task_context_is_protected(
    task_state: str | None,
    run_state: str | None,
    *,
    task_ref: str | None = None,
    run_ref: str | None = None,
) -> bool:
    """Fail closed: every referenced TOME/WORE lifecycle must report a known terminal state."""
    if (task_ref is not None and not task_state) or (run_ref is not None and not run_state):
        return True
    states = [state.upper() for state in (task_state, run_state) if state]
    if not states:
        return True
    if any(state in PROTECTED_TASK_STATES for state in states):
        return True
    return not all(state in TERMINAL_TASK_STATES for state in states)


def temporary_record_is_expired(
    *, retention_class: str, retention_until: datetime | None, now: datetime
) -> bool:
    """Only explicit temporary records expire; missing deadlines fail closed."""
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("now must be timezone-aware")
    if retention_class == "LONG_TERM" or retention_until is None:
        return False
    if retention_class != "TEMPORARY":
        raise ValueError("Unknown retention class")
    if retention_until.tzinfo is None or retention_until.utcoffset() is None:
        raise ValueError("retention_until must be timezone-aware")
    return retention_until <= now


def capped_expiry(expiry: datetime, metadata: dict[str, Any] | None) -> datetime:
    """Never move a TEMPORARY memory past the deadline its caller asked for."""
    raw = (metadata or {}).get(RETENTION_DEADLINE_KEY)
    if not isinstance(raw, str):
        return expiry
    try:
        deadline = datetime.fromisoformat(raw)
    except ValueError:
        return expiry
    if deadline.tzinfo is None:
        return expiry
    return min(expiry, deadline.astimezone(UTC))
