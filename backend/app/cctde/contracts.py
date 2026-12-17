"""Application-owned CCTDE contracts. The LLM never constructs these objects directly."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum

from app.aasf.contracts import RiskLevel, SideEffect


class Provenance(StrEnum):
    EXPLICIT = "explicit"  # literally present in what the user said
    TRUSTED_RETRIEVED = "trusted_retrieved"  # matches the user's own trusted evidence
    INFERRED = "inferred"  # reasonable guess; never a verified fact
    UNKNOWN = "unknown"


class SourceType(StrEnum):
    PROVIDER_API = "provider_api"
    AUTH_PORTAL = "auth_portal"
    ACTION_LEDGER = "action_ledger"
    STORED_RECORD = "stored_record"
    USER_PROFILE = "user_profile"
    UMCS_MEMORY = "umcs_memory"  # recalled history: a hint, not proof
    OFFICIAL_WEB = "official_web"  # public pages: policy text, never a transaction record


AUTHORITATIVE_SOURCES = frozenset(
    {SourceType.PROVIDER_API, SourceType.AUTH_PORTAL, SourceType.ACTION_LEDGER}
)
TRUSTED_SOURCES = AUTHORITATIVE_SOURCES | {SourceType.STORED_RECORD, SourceType.USER_PROFILE}

# A wrong value here can move money or act on the wrong record.
CRITICAL_FIELDS = frozenset(
    {
        "account_id",
        "amount",
        "booking_ref",
        "claim_id",
        "consumer_number",
        "order_id",
        "pnr",
        "ticket_id",
        "transaction_id",
    }
)


@dataclass(frozen=True, slots=True)
class Evidence:
    evidence_id: str
    source: SourceType
    owner_user_id: str
    observed_at: datetime
    fields: Mapping[str, str]


@dataclass(frozen=True, slots=True)
class FieldValue:
    name: str
    value: str
    provenance: Provenance
    evidence_ids: tuple[str, ...] = ()


class PlanStatus(StrEnum):
    READY_FOR_AUTHORIZATION = "ready_for_authorization"  # hand to AASF; NOT approval
    NEEDS_CLARIFICATION = "needs_clarification"
    VERIFICATION_UNAVAILABLE = "verification_unavailable"
    NOTHING_TO_DO = "nothing_to_do"
    REJECTED = "rejected"


class Outcome(StrEnum):
    """Existing-booking validation outcomes (spec 3.6 A-E)."""

    NO_VERIFIED_BOOKING = "no_verified_booking"
    ALREADY_CANCELLED = "already_cancelled"
    ONE_ACTIVE = "one_active"
    MULTIPLE_ACTIVE = "multiple_active"
    STATUS_UNAVAILABLE = "status_unavailable"


@dataclass(frozen=True, slots=True)
class Condition:
    subtask_id: str
    outcome: str


@dataclass(frozen=True, slots=True)
class Subtask:
    subtask_id: str
    description: str
    flow: str
    action: str  # also the required tool name
    required_inputs: tuple[str, ...]
    depends_on: tuple[str, ...]
    condition: Condition | None
    expected_output: str
    preconditions: tuple[str, ...]
    verification_conditions: tuple[str, ...]
    risk_level: RiskLevel
    risk_signals: tuple[str, ...]
    requires_human_approval: bool
    side_effects: tuple[SideEffect, ...]
    failure_handling: str
    retry_eligible: bool
    idempotency_key: str | None


@dataclass(frozen=True, slots=True)
class TaskSpecification:
    task_id: str  # CCTDE plan id; WORE assigns run_id/step_id later
    status: PlanStatus
    intent: str = ""
    language: str = ""
    fields: tuple[FieldValue, ...] = ()
    subtasks: tuple[Subtask, ...] = ()
    missing: tuple[str, ...] = ()
    questions: tuple[str, ...] = ()
    booking_outcome: Outcome | None = None
    findings: tuple[str, ...] = field(default=())  # safe codes for monitoring, no user data
