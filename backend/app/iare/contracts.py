"""IARE-owned task records and ports."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Protocol

from app.cctde.contracts import TaskSpecification
from app.iare.hierarchy import ReferenceData
from app.language.contracts import Ambiguity, UtteranceTrace
from app.task_records import AcceptedIntent, Statement
from app.verification.contracts import VerificationRequest, VerificationResult


class TaskStatus(StrEnum):
    NEEDS_CLARIFICATION = "needs_clarification"
    AWAITING_CONFIRMATION = "awaiting_confirmation"
    READY_FOR_HANDOFF = "ready_for_handoff"  # still needs AASF
    SUBMITTED = "submitted"  # not completed
    COMPLETED_VERIFIED = "completed_verified"
    OUTCOME_UNVERIFIED = "outcome_unverified"
    PAUSED_SECURITY = "paused_security"
    REJECTED = "rejected"
    UNAVAILABLE = "unavailable"
    NOTHING_TO_DO = "nothing_to_do"
    CANCELLED_BY_USER = "cancelled_by_user"


@dataclass(frozen=True, slots=True)
class ExternalContent:
    source_id: str
    source_kind: str  # "email", "document", "api"; webpages must come through NEIA
    content: str
    required: bool = False  # the task cannot safely continue without it


class BrowserResult(Protocol):
    """Subset of ``app.aisl.neia_adapter.AISLNEIAResult``."""

    @property
    def context_segment(self) -> object | None: ...  # ContextSegment
    @property
    def provenance(self) -> tuple[object, ...]: ...  # BrowserProvenance


@dataclass(frozen=True, slots=True)
class ConfirmationRequest:
    fingerprint: str
    expires_at: datetime
    summary: str


@dataclass(frozen=True, slots=True)
class PreparedTask:
    task_id: str
    owner_user_id: str
    conversation_ref: str
    status: TaskStatus
    language: str
    message: str
    command: str = ""
    traces: tuple[UtteranceTrace, ...] = ()
    pending: tuple[Ambiguity, ...] = ()
    specification: TaskSpecification | None = None
    confirmation: ConfirmationRequest | None = None
    confirmed_by: str | None = None
    reference_data: tuple[ReferenceData, ...] = ()
    isolated_sources: tuple[str, ...] = ()
    statements: tuple[Statement, ...] = ()
    suggestion_id: str | None = None
    accepted: AcceptedIntent | None = None
    run_id: str | None = None
    findings: tuple[str, ...] = field(default=())


class PlannerPort(Protocol):
    """``app.cctde.engine.CCTDEngine`` satisfies this."""

    async def plan(
        self, *, owner_user_id: str, conversation_ref: str, command: str
    ) -> TaskSpecification: ...


class TaskStore(Protocol):
    """Owner-scoped; UMCS/TOME backed in production."""

    async def get(self, *, owner_user_id: str, task_id: str) -> PreparedTask | None: ...
    async def latest_open(
        self, *, owner_user_id: str, conversation_ref: str
    ) -> PreparedTask | None: ...
    async def by_suggestion(
        self, *, owner_user_id: str, suggestion_id: str
    ) -> PreparedTask | None: ...
    async def save(self, task: PreparedTask) -> None: ...


@dataclass(frozen=True, slots=True)
class ExecutionRequirements:
    task_id: str
    owner_user_id: str
    original_instruction: str
    actions: tuple[str, ...]
    fields: Mapping[str, str]
    idempotency_keys: tuple[str, ...]


class WorkflowPort(Protocol):
    """WORE-owned. Every side effect MUST pass ``AASFExecutionGateway.execute``."""

    async def submit(self, requirements: ExecutionRequirements) -> str: ...  # run_id


class VerifierPort(Protocol):
    """``app.verification.engine.VerificationEngine`` satisfies this."""

    async def verify(self, request: VerificationRequest) -> VerificationResult: ...
