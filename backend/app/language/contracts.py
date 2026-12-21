"""Separate, immutable representations of one utterance.

The original transcript is never rewritten. Every derived record points back to it
through ``utterance_id`` and ``original_sha256``.
"""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass
from datetime import datetime
from enum import StrEnum
from typing import Protocol

SUPPORTED_LANGUAGES = ("hi", "en", "hi-Latn")


class InputMode(StrEnum):
    TEXT = "text"
    VOICE = "voice"


class ClarificationStatus(StrEnum):
    NOT_REQUIRED = "not_required"
    PENDING = "pending"
    RESOLVED = "resolved"


class AmbiguityKind(StrEnum):
    DATE = "date"
    TIME = "time"
    AMOUNT = "amount"
    BOOKING_REFERENCE = "booking_reference"
    LOCATION = "location"
    NAME = "name"
    NEGATION = "negation"
    CANCELLATION_INTENT = "cancellation_intent"
    VOICE_RECOGNITION = "voice_recognition"
    SIMILAR_SOUNDING = "similar_sounding"
    MISSING_WORDS = "missing_words"
    # G7 (D-149): additive kinds for context-dependent requests.
    CONTEXT_REFERENCE = "context_reference"  # "cancel that one": no or several antecedents
    TASK_STATE = "task_state"  # the requested task is already completed


@dataclass(frozen=True, slots=True)
class OriginalUtterance:
    """``transcript`` is exactly what the STT engine (or keyboard) produced."""

    utterance_id: str
    owner_user_id: str
    transcript: str
    mode: InputMode
    received_at: datetime
    stt_confidence: float | None = None
    stt_engine: str | None = None
    alternatives: tuple[str, ...] = ()

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.transcript.encode("utf-8", errors="replace")).hexdigest()


@dataclass(frozen=True, slots=True)
class NormalizedText:
    utterance_id: str
    original_sha256: str
    text: str
    language: str
    operations: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ExtractedEntity:
    name: str
    value: str
    start: int  # span in NormalizedText.text
    end: int


@dataclass(frozen=True, slots=True)
class InterpretedIntent:
    intent: str  # empty until the planner has interpreted the request
    action_groups: tuple[str, ...]
    negated: bool


@dataclass(frozen=True, slots=True)
class Ambiguity:
    kind: AmbiguityKind
    code: str
    evidence: str  # the words that caused it
    blocking: bool


@dataclass(frozen=True, slots=True)
class UtteranceTrace:
    original: OriginalUtterance
    normalized: NormalizedText
    entities: tuple[ExtractedEntity, ...]
    intent: InterpretedIntent
    ambiguities: tuple[Ambiguity, ...]
    clarification: ClarificationStatus

    def to_record(self) -> dict[str, object]:
        record = asdict(self)
        record["original"]["received_at"] = self.original.received_at.isoformat()
        record["original"]["sha256"] = self.original.sha256
        return record


class TranscriptStore(Protocol):
    """Append-only, owner-scoped, encrypted at rest; deletion only through the privacy
    lifecycle. Implementations must never log transcript text (it can contain an OTP)."""

    async def append(self, trace: UtteranceTrace) -> None: ...
