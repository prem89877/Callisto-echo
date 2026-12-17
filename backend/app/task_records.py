"""Shared IARE/SRE records: fact-versus-suggestion model and the accepted-intent contract.

Neither IARE nor SRE imports the other's internals; they meet only through this module.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum


class RecordKind(StrEnum):
    VERIFIED_FACT = "verified_fact"
    USER_INSTRUCTION = "user_instruction"
    PENDING_TASK = "pending_task"
    PROACTIVE_SUGGESTION = "proactive_suggestion"
    RECOMMENDATION = "recommendation"
    INFERENCE = "inference"


@dataclass(frozen=True, slots=True)
class Statement:
    """One labelled statement. The kind is set by the producing code, never by content."""

    kind: RecordKind
    text: str
    origin: str  # "user_session", "verification", "task_store", "sre", "iare", "model"
    evidence_ids: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.kind is RecordKind.VERIFIED_FACT and (
            self.origin != "verification" or not self.evidence_ids
        ):
            raise ValueError("a verified fact needs verification origin and evidence")
        if self.kind is RecordKind.USER_INSTRUCTION and self.origin != "user_session":
            raise ValueError("only the authenticated user session creates user instructions")


@dataclass(frozen=True, slots=True)
class AcceptedIntent:
    """SRE -> IARE. Deliberately has no approval, permission or authorization field."""

    suggestion_id: str
    owner_user_id: str  # from the authenticated session
    conversation_ref: str
    action: str
    flow: str
    language: str
    parameters: Mapping[str, str] = field(default_factory=dict)  # hints; IARE re-validates
    evidence_ids: tuple[str, ...] = ()
