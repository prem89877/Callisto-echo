"""The six shared contracts of Prompt 7 section 3.

These are records exchanged between components. Holding one is never permission to act:
only AASF authorizes, and only WORE moves execution state.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any

from app.cctde.contracts import TaskSpecification
from app.cims.ai_gateway import ProviderErrorCode
from app.contracts.enums import (
    APPROVAL_STATES,
    EXECUTION_STATES,
    RECOVERY_STATES,
    SCHEMA_VERSION,
    SUGGESTION_STATES,
    EvidenceClass,
    RiskLevel,
    VerificationStatus,
)


class ContractError(ValueError):
    """A contract invariant was violated. Messages carry codes only, never user data."""


def check_schema_version(payload: Mapping[str, Any]) -> None:
    """Accept any minor version of the current major; reject missing or foreign majors."""
    version = payload.get("schema_version")
    if not isinstance(version, str) or version.split(".")[0] != SCHEMA_VERSION.split(".")[0]:
        raise ContractError("unsupported_schema_version")


def _require(**values: str) -> None:
    for name, value in values.items():
        if not isinstance(value, str) or not value.strip():
            raise ContractError(f"{name}_required")


class _Record:
    __slots__ = ()

    def to_dict(self) -> dict[str, Any]:
        def plain(value: Any) -> Any:
            if isinstance(value, datetime):
                return value.isoformat()
            if isinstance(value, Mapping):
                return {key: plain(item) for key, item in value.items()}
            if isinstance(value, (list, tuple)):
                return [plain(item) for item in value]
            return value

        data: dict[str, Any] = plain(asdict(self))  # type: ignore[call-overload]
        return {"schema_version": SCHEMA_VERSION, **data}


@dataclass(frozen=True, slots=True)
class TaskContract(_Record):
    task_id: str
    user_intent: str
    target_entity: str | None = None  # unknown stays None; never invented
    context_refs: tuple[str, ...] = ()
    constraints: tuple[str, ...] = ()
    subtasks: tuple[str, ...] = ()
    dependencies: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    preconditions: tuple[str, ...] = ()
    expected_outcome: tuple[str, ...] = ()
    verification_requirements: tuple[str, ...] = ()
    risk_signals: tuple[str, ...] = ()
    approval_required: tuple[str, ...] = ()  # subtask ids

    def __post_init__(self) -> None:
        _require(task_id=self.task_id)
        known = set(self.subtasks)
        if len(known) != len(self.subtasks):
            raise ContractError("duplicate_subtask_id")
        if not set(self.approval_required) <= known:
            raise ContractError("unknown_approval_subtask")
        for node, needs in self.dependencies.items():
            if node not in known or not set(needs) <= known:
                raise ContractError("unknown_dependency")
        done: set[str] = set()
        while len(done) < len(known):
            ready = {
                n for n in known - done if set(self.dependencies.get(n, ())) <= done
            }
            if not ready:
                raise ContractError("dependency_cycle")
            done |= ready

    @classmethod
    def from_specification(cls, spec: TaskSpecification) -> TaskContract:
        subs = spec.subtasks
        return cls(
            task_id=spec.task_id,
            user_intent=spec.intent,
            context_refs=tuple(dict.fromkeys(e for f in spec.fields for e in f.evidence_ids)),
            subtasks=tuple(s.subtask_id for s in subs),
            dependencies={s.subtask_id: s.depends_on for s in subs if s.depends_on},
            preconditions=tuple(dict.fromkeys(p for s in subs for p in s.preconditions)),
            expected_outcome=tuple(s.expected_output for s in subs),
            verification_requirements=tuple(
                dict.fromkeys(v for s in subs for v in s.verification_conditions)
            ),
            risk_signals=tuple(dict.fromkeys(r for s in subs for r in s.risk_signals)),
            approval_required=tuple(s.subtask_id for s in subs if s.requires_human_approval),
        )


@dataclass(frozen=True, slots=True)
class EvidenceContract(_Record):
    evidence_id: str
    claim_id: str
    source_id: str
    source_authority: str
    retrieved_at: datetime
    content_ref: str  # pointer, never raw content
    fresh: bool
    entity_key: str
    verification_result: VerificationStatus
    classification: EvidenceClass

    def __post_init__(self) -> None:
        _require(
            evidence_id=self.evidence_id,
            claim_id=self.claim_id,
            source_id=self.source_id,
            content_ref=self.content_ref,
            entity_key=self.entity_key,
        )
        if self.source_authority not in {"AUTHORITATIVE", "TRUSTED", "UNTRUSTED"}:
            raise ContractError("unknown_source_authority")
        if self.retrieved_at.tzinfo is None:
            raise ContractError("timestamp_timezone_missing")
        if self.classification is EvidenceClass.VERIFIED and (
            not self.fresh
            or self.source_authority == "UNTRUSTED"
            or self.verification_result is not VerificationStatus.VERIFIED
        ):
            raise ContractError("verified_without_proof")


@dataclass(frozen=True, slots=True)
class AuthorizationContract(_Record):
    task_id: str
    action_id: str
    action_description: str
    risk_level: RiskLevel
    approval_required: bool
    approval_status: str
    authorization_reference: str | None = None
    parameter_fingerprint: str | None = None  # binds approval to exact action details

    def __post_init__(self) -> None:
        _require(task_id=self.task_id, action_id=self.action_id)
        if self.approval_status not in APPROVAL_STATES:
            raise ContractError("unknown_approval_status")
        if self.approval_required == (self.approval_status == "not_required"):
            raise ContractError("approval_requirement_mismatch")
        if self.approval_status == "approved" and not (
            self.authorization_reference and self.parameter_fingerprint
        ):
            raise ContractError("approval_not_bound")


@dataclass(frozen=True, slots=True)
class ExecutionContract(_Record):
    task_id: str
    run_id: str
    subtask_id: str
    execution_state: str
    recovery_status: str = "not_required"
    checkpoint_id: str | None = None
    retry_count: int = 0
    idempotency_key: str | None = None
    external_reference: str | None = None
    error_code: str | None = None

    def __post_init__(self) -> None:
        _require(task_id=self.task_id, run_id=self.run_id, subtask_id=self.subtask_id)
        if self.execution_state not in EXECUTION_STATES:
            raise ContractError("unknown_execution_state")
        if self.recovery_status not in RECOVERY_STATES:
            raise ContractError("unknown_recovery_status")
        if self.retry_count < 0:
            raise ContractError("negative_retry_count")
        if self.execution_state == "externally_verified" and not self.external_reference:
            raise ContractError("verified_without_external_reference")


@dataclass(frozen=True, slots=True)
class ProviderContract(_Record):
    """No credential field exists on purpose: CIMS keeps credentials."""

    provider_id: str
    model_id: str
    required_capabilities: tuple[str, ...]
    request_id: str
    latency_ms: int
    response_ref: str | None = None
    input_tokens: int | None = None  # unknown stays unknown
    output_tokens: int | None = None
    error: ProviderErrorCode | None = None

    def __post_init__(self) -> None:
        _require(
            provider_id=self.provider_id, model_id=self.model_id, request_id=self.request_id
        )
        if self.latency_ms < 0:
            raise ContractError("negative_latency")
        if (self.error is None) == (self.response_ref is None):
            raise ContractError("exactly_one_of_response_or_error")


@dataclass(frozen=True, slots=True)
class SuggestionContract(_Record):
    """Deliberately has no approval or authorization field."""

    suggestion_id: str
    suggested_intent: str
    context_refs: tuple[str, ...]
    lifecycle: str
    user_accepted: bool
    handed_off: bool = False
    evidence_ids: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _require(suggestion_id=self.suggestion_id, suggested_intent=self.suggested_intent)
        if self.lifecycle not in SUGGESTION_STATES:
            raise ContractError("unknown_suggestion_state")
        accepted_states = {"accepted", "handed_off", "handoff_failed"}
        if self.lifecycle in accepted_states and not self.user_accepted:
            raise ContractError("acceptance_missing")
        if self.handed_off != (self.lifecycle == "handed_off"):
            raise ContractError("handoff_state_mismatch")
