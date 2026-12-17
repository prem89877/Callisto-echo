"""Integration ports. Adapters are supplied by the owning module; none is invented here."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol

from app.cctde.booking import BookingLookup
from app.cctde.contracts import Evidence


@dataclass(frozen=True, slots=True)
class RetrievedContext:
    evidence: tuple[Evidence, ...] = ()
    recent_user_turns: tuple[str, ...] = ()


class ScreenPort(Protocol):
    """AISL-owned input screening. False or an exception blocks the request."""

    async def is_allowed(self, *, owner_user_id: str, text: str) -> bool: ...


class ContextPort(Protocol):
    """UMCS-backed, relevance-filtered and budgeted retrieval. CCTDE stores nothing."""

    async def retrieve(
        self, *, owner_user_id: str, conversation_ref: str, command: str
    ) -> RetrievedContext: ...


class LLMPort(Protocol):
    """CIMS-backed model call that returns raw text to be validated by parsing.py."""

    async def complete_plan(
        self, *, command: str, user_turns: Sequence[str], evidence: Sequence[Evidence]
    ) -> str: ...


class BookingPort(Protocol):
    """Provider API or authenticated portal lookup."""

    async def lookup(self, *, owner_user_id: str) -> BookingLookup: ...
