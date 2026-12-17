"""Existing-data validation for cancellation requests (spec 3.6).

A missing local record never proves that no external booking exists, so only a successful,
fresh provider/portal lookup can produce any outcome other than STATUS_UNAVAILABLE.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta

from app.cctde.contracts import Outcome

MAX_AGE = timedelta(minutes=5)
ACTIVE = "active"
CANCELLED = "cancelled"


@dataclass(frozen=True, slots=True)
class BookingRecord:
    booking_ref: str
    booking_type: str  # flight | hotel | train | order | subscription
    status: str  # active | cancelled | unknown
    owner_user_id: str
    observed_at: datetime


@dataclass(frozen=True, slots=True)
class BookingLookup:
    available: bool  # False: provider/portal could not be queried
    records: tuple[BookingRecord, ...] = ()


@dataclass(frozen=True, slots=True)
class Resolution:
    outcome: Outcome
    candidates: tuple[BookingRecord, ...] = ()


def resolve_booking(
    lookup: BookingLookup,
    *,
    owner_user_id: str,
    now: datetime,
    booking_ref: str | None = None,
    booking_type: str | None = None,
) -> Resolution:
    if not lookup.available:
        return Resolution(Outcome.STATUS_UNAVAILABLE)
    matches: Sequence[BookingRecord] = [
        r
        for r in lookup.records
        if r.owner_user_id == owner_user_id
        and (booking_ref is None or r.booking_ref.casefold() == booking_ref.casefold())
        and (booking_type is None or r.booking_type == booking_type.casefold())
    ]
    if not matches:
        return Resolution(Outcome.NO_VERIFIED_BOOKING)
    fresh = [r for r in matches if timedelta(0) <= now - r.observed_at <= MAX_AGE]
    if len(fresh) != len(matches) or any(r.status not in (ACTIVE, CANCELLED) for r in matches):
        return Resolution(Outcome.STATUS_UNAVAILABLE)
    active = tuple(r for r in matches if r.status == ACTIVE)
    if len(active) == 1:
        return Resolution(Outcome.ONE_ACTIVE, active)
    if active:
        return Resolution(Outcome.MULTIPLE_ACTIVE, active)
    return Resolution(Outcome.ALREADY_CANCELLED, tuple(matches))
