"""Deterministic detectors for context-dependent requests (G7, D-149).

Pure functions over data the caller has ALREADY fetched (antecedents, booking candidates, task
history). They flag ambiguity or a task state; they never fetch, guess, execute or approve. The
real lookups (CCTDE bookings, UMCS task history, planner context) are not part of this module.
``Ambiguity.evidence`` carries counts or action names only, never a booking reference or text.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from app.language.analysis import (
    ACTION_GROUPS,
    has_deictic_reference,
    has_reference,
    names_managed_action,
    targets_booking_object,
)
from app.language.contracts import Ambiguity, AmbiguityKind, UtteranceTrace

COMPLETED_STATES = frozenset({"completed", "done", "verified"})


@dataclass(frozen=True, slots=True)
class Antecedent:
    """Something the user could be pointing at ("that one"): a booking, order, flight, ..."""

    kind: str
    reference: str | None = None


@dataclass(frozen=True, slots=True)
class BookingCandidate:
    """One of the user's bookings that could match the request (already looked up)."""

    reference: str
    kind: str = "booking"


@dataclass(frozen=True, slots=True)
class TaskHistoryEntry:
    """One earlier task of this user (already read from task history)."""

    action_group: str  # a key of app.language.analysis.ACTION_GROUPS
    status: str
    reference: str | None = None


def _distinct(values: Sequence[tuple[str, str | None]]) -> int:
    return len({(kind.casefold(), (ref or "").casefold()) for kind, ref in values})


def detect_context_dependent(
    trace: UtteranceTrace, antecedents: Sequence[Antecedent]
) -> Ambiguity | None:
    """ "cancel that one" needs exactly one antecedent: none or several => ask."""
    text = trace.normalized.text
    if not (names_managed_action(text) or trace.intent.action_groups):
        return None
    if not has_deictic_reference(text) or has_reference(text):
        return None
    count = _distinct([(a.kind, a.reference) for a in antecedents])
    if count == 1:
        return None
    if count == 0:
        return Ambiguity(
            AmbiguityKind.CONTEXT_REFERENCE, "unresolved_reference", "0_antecedents", True
        )
    return Ambiguity(
        AmbiguityKind.CONTEXT_REFERENCE, "ambiguous_reference", f"{count}_antecedents", True
    )


def detect_multiple_bookings(
    trace: UtteranceTrace, candidates: Sequence[BookingCandidate]
) -> Ambiguity | None:
    """ "cancel my booking" with several bookings and no reference => disambiguation."""
    text = trace.normalized.text
    if not names_managed_action(text) or not targets_booking_object(text):
        return None
    if has_reference(text) or has_deictic_reference(text):
        return None
    count = _distinct([(c.kind, c.reference) for c in candidates])
    if count < 2:
        return None
    return Ambiguity(
        AmbiguityKind.BOOKING_REFERENCE, "multiple_bookings", f"{count}_candidates", True
    )


def detect_already_completed(
    trace: UtteranceTrace, history: Sequence[TaskHistoryEntry]
) -> Ambiguity | None:
    """The requested action already finished for the same booking => tell, do not repeat."""
    text = trace.normalized.text
    groups = [g for g in trace.intent.action_groups if g in ACTION_GROUPS]
    if not groups:
        return None
    folded = text.casefold()
    for group in groups:
        same = [e for e in history if e.action_group == group]
        by_reference = [e for e in same if e.reference and e.reference.casefold() in folded]
        matched = by_reference or (same if len(same) == 1 and not has_reference(text) else [])
        if matched and all(e.status.casefold() in COMPLETED_STATES for e in matched):
            return Ambiguity(AmbiguityKind.TASK_STATE, "already_completed", group, True)
    return None


def detect_context_ambiguities(
    trace: UtteranceTrace,
    *,
    antecedents: Sequence[Antecedent] = (),
    bookings: Sequence[BookingCandidate] = (),
    history: Sequence[TaskHistoryEntry] = (),
) -> tuple[Ambiguity, ...]:
    """All context detectors in one call; the caller supplies whatever data it has."""
    found = (
        detect_context_dependent(trace, antecedents),
        detect_multiple_bookings(trace, bookings),
        detect_already_completed(trace, history),
    )
    return tuple(a for a in found if a is not None)
