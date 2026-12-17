"""Bridges from the verification engine to the CCTDE contracts of Prompt 1."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Protocol

from app.cctde.booking import ACTIVE, CANCELLED, BookingLookup, BookingRecord
from app.verification.authority import RULES, Domain
from app.verification.contracts import Outcome, VerificationRequest
from app.verification.engine import VerificationEngine

MAX_BOOKINGS = 10


@dataclass(frozen=True, slots=True)
class BookingListing:
    complete: bool  # True only if a provider or portal listing succeeded
    items: tuple[tuple[str, str], ...] = ()  # (booking_ref, booking_type)


class BookingDirectory(Protocol):
    async def list_bookings(self, *, owner_user_id: str) -> BookingListing: ...


class VerifiedBookingPort:
    """Implements ``app.cctde.ports.BookingPort``."""

    def __init__(
        self,
        directory: BookingDirectory,
        engine: VerificationEngine,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._directory = directory
        self._engine = engine
        self._clock = clock

    async def lookup(self, *, owner_user_id: str) -> BookingLookup:
        listing = await self._directory.list_bookings(owner_user_id=owner_user_id)
        if not listing.complete or len(listing.items) > MAX_BOOKINGS:
            return BookingLookup(False)
        records: list[BookingRecord] = []
        for ref, booking_type in listing.items:
            result = await self._engine.verify(
                VerificationRequest(Domain.BOOKING_STATUS, owner_user_id, ref)
            )
            status = "unknown"
            observed = self._clock()
            if result.outcome is Outcome.VERIFIED:
                if result.status == "completed":
                    continue  # past trips are not cancellable
                status = {"confirmed": ACTIVE, "cancelled": CANCELLED}.get(
                    result.status or "", "unknown"
                )
                ranks = RULES[Domain.BOOKING_STATUS].sources
                observed = min(
                    o.retrieved_at for o in result.supporting if ranks[o.source_kind].authoritative
                )
            records.append(BookingRecord(ref, booking_type, status, owner_user_id, observed))
        return BookingLookup(True, tuple(records))
