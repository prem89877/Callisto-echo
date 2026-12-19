"""UMCS Prompt 9 — task continuity & context recovery (context only).

UMCS rebuilds the *context* an interrupted task needs. It never owns, decides or
transitions execution:

- TOME owns ``user_task_id`` and the user-facing task information/status.
- WORE owns ``run_id``/``step_id``, checkpoints, execution status, approvals, retry state.
- UMCS owns ``memory_id`` and the memory/history/preferences used to rebuild LLM context.
- SREM owns scheduling and ``occurrence_id``; UMCS may only hand it context.

TOME/WORE/SREM have no concrete APIs in this repository. Everything below that talks to them
goes through the ``Protocol`` ports marked ``UNRESOLVED CONTRACT``; the real platform owner
must implement an adapter. Nothing here invents a TOME/WORE/SREM endpoint.

This module is standard-library only so the recovery logic is testable without a database.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
from collections.abc import Awaitable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, NewType, Protocol, TypeVar

from app.umcs.retention_policy import TERMINAL_TASK_STATES

logger = logging.getLogger("callisto.umcs.task_recovery")

# --- 2. Identifier separation -------------------------------------------------------------
UserTaskId = NewType("UserTaskId", str)  # TOME
RunId = NewType("RunId", str)  # WORE
StepId = NewType("StepId", str)  # WORE
MemoryId = NewType("MemoryId", str)  # UMCS
OccurrenceId = NewType("OccurrenceId", str)  # SREM

_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")  # same shape as task_ref/run_ref

T = TypeVar("T")


class IdentifierConfusionError(ValueError):
    """One identifier was supplied where another kind belongs."""


def clean_identifier(value: object, *, name: str) -> str:
    if not isinstance(value, str) or not _ID_PATTERN.fullmatch(value.strip()):
        raise IdentifierConfusionError(f"{name} is not a valid opaque identifier.")
    return value.strip()


def ensure_distinct_identifiers(**identifiers: str | None) -> None:
    """Reject the same value being used as two different identifier kinds."""
    seen: dict[str, str] = {}
    for name, value in identifiers.items():
        if value is None:
            continue
        if value in seen:
            raise IdentifierConfusionError(f"{name} reuses the value of {seen[value]}.")
        seen[value] = name


# --- Contract DTOs (adapter-facing; UNRESOLVED CONTRACT) ----------------------------------
class StepState(str, Enum):  # noqa: UP042 - keep str() of members unchanged
    COMPLETED = "COMPLETED"
    PENDING = "PENDING"
    IN_FLIGHT = "IN_FLIGHT"
    FAILED = "FAILED"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"


class ExternalVerdict(str, Enum):  # noqa: UP042 - keep str() of members unchanged
    CONFIRMED_DONE = "CONFIRMED_DONE"
    CONFIRMED_NOT_DONE = "CONFIRMED_NOT_DONE"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class StepRecord:
    """WORE step as the WORE adapter must present it. UNRESOLVED CONTRACT."""

    step_id: str
    state: StepState
    has_external_effect: bool = False
    idempotency_key: str | None = None
    external_ref: str | None = None
    externally_verified: bool = False


@dataclass(frozen=True)
class WORERunRef:
    """Run located for a user task. UNRESOLVED CONTRACT."""

    run_id: str
    execution_status: str


@dataclass(frozen=True)
class WORECheckpoint:
    """Latest persisted WORE checkpoint. UNRESOLVED CONTRACT."""

    run_id: str
    checkpoint_id: str
    execution_status: str
    steps: tuple[StepRecord, ...]
    pending_approvals: tuple[str, ...] = ()
    last_verified_at: str | None = None
    memory_refs: tuple[str, ...] = ()  # memory_id values WORE persisted as needed context
    failure_code: str | None = None


@dataclass(frozen=True)
class ExternalVerification:
    verdict: ExternalVerdict
    detail_code: str | None = None


@dataclass(frozen=True)
class UMCSContext:
    """Memory/history/preferences UMCS can supply for the task."""

    memories: tuple[Mapping[str, Any], ...] = ()
    short_term: tuple[Mapping[str, Any], ...] = ()
    preferences: tuple[Mapping[str, Any], ...] = ()
    missing_memory_ids: tuple[str, ...] = ()
    stale_embedding_memory_ids: tuple[str, ...] = ()


class MemoryRetrievalError(Exception):
    """UMCS could not retrieve context (carries a safe code, never DB details)."""

    def __init__(self, code: str = "memory_retrieval_failed") -> None:
        super().__init__(code)
        self.code = code


class TOMEPort(Protocol):
    """UNRESOLVED CONTRACT: TOME task lookup. TOME owns user_task_id and task data."""

    async def get_user_task(
        self, *, owner_user_id: str, user_task_id: str
    ) -> Mapping[str, Any] | None: ...


class WOREPort(Protocol):
    """UNRESOLVED CONTRACT: WORE run/checkpoint/verification. WORE owns execution state."""

    async def get_run_for_task(
        self, *, owner_user_id: str, user_task_id: str
    ) -> WORERunRef | None: ...

    async def get_latest_checkpoint(
        self, *, owner_user_id: str, run_id: str
    ) -> WORECheckpoint | None: ...

    async def verify_external_step(
        self, *, owner_user_id: str, run_id: str, step: StepRecord
    ) -> ExternalVerification: ...


class UMCSContextPort(Protocol):
    """UMCS-owned context loader (DB-backed implementation in recovery_adapters.py)."""

    async def load_context(
        self,
        *,
        owner_user_id: str,
        user_task_id: str,
        run_id: str | None,
        conversation_ref: str,
        memory_refs: Sequence[str],
    ) -> UMCSContext: ...


# --- Result model -------------------------------------------------------------------------
class ContextRecoveryStatus(str, Enum):  # noqa: UP042 - keep str() of members unchanged
    RECONSTRUCTED = "RECONSTRUCTED"  # task + checkpoint + context rebuilt and verified
    CONTEXT_ONLY = "CONTEXT_ONLY"  # task has no execution run; only context rebuilt
    DEGRADED = "DEGRADED"  # execution state is safe, memory part fell back
    BLOCKED = "BLOCKED"  # not safe to continue; nothing was repeated


class StepAdvice(str, Enum):  # noqa: UP042 - keep str() of members unchanged
    DO_NOT_REPEAT = "DO_NOT_REPEAT"
    MAY_PROCEED = "MAY_PROCEED"
    RETRY_WITH_SAME_IDEMPOTENCY_KEY = "RETRY_WITH_SAME_IDEMPOTENCY_KEY"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    BLOCKED_UNVERIFIED = "BLOCKED_UNVERIFIED"


# Blocked reason codes
TASK_REFERENCE_MISSING = "task_reference_missing"
TASK_NOT_FOUND = "task_not_found"
TASK_LOOKUP_FAILED = "task_lookup_failed"
RUN_LOOKUP_FAILED = "run_lookup_failed"
CHECKPOINT_MISSING = "checkpoint_missing"
CHECKPOINT_LOOKUP_FAILED = "checkpoint_lookup_failed"
CHECKPOINT_INVALID = "checkpoint_invalid"
EXTERNAL_STATE_UNVERIFIED = "external_state_unverified"
CHECKPOINT_EXTERNAL_MISMATCH = "checkpoint_external_mismatch"
CONTEXT_RECONSTRUCTION_FAILED = "context_reconstruction_failed"
IDENTIFIER_CONFUSION = "identifier_confusion"
# Degraded notes
MEMORY_MISSING = "memory_missing"
MEMORY_RETRIEVAL_FAILED = "memory_retrieval_failed"
MEMORY_RETRIEVAL_TIMEOUT = "memory_retrieval_timeout"
STALE_EMBEDDING = "stale_embedding"


@dataclass(frozen=True)
class StepAssessment:
    step_id: str
    advice: StepAdvice
    external_ref: str | None = None
    idempotency_key: str | None = None
    completed_by_external_verification: bool = False  # WORE must persist this itself


@dataclass(frozen=True)
class RecoveryResult:
    """Internal recovery outcome. Never rendered as chat; use ``to_ui_view``."""

    status: ContextRecoveryStatus
    user_task_id: str | None
    run_id: str | None = None
    checkpoint_id: str | None = None
    tome_task: Mapping[str, Any] | None = None  # TOME payload, passed through unchanged
    execution_status: str | None = None  # WORE payload, passed through unchanged
    completed_steps: tuple[StepAssessment, ...] = ()
    pending_steps: tuple[StepAssessment, ...] = ()
    blocked_steps: tuple[StepAssessment, ...] = ()
    resume_candidate_step_id: str | None = None  # advisory only; WORE decides
    resume_requires_wore_transition: bool = False  # paused/resumable runs
    working_context: Mapping[str, Any] | None = None
    blocked_reasons: tuple[str, ...] = ()
    degraded_notes: tuple[str, ...] = ()
    memory_status: str = "NOT_LOADED"  # LOADED | EMPTY | PARTIAL | UNAVAILABLE | NOT_LOADED
    # Reconstructing context never marks an execution complete (constant by design).
    execution_marked_complete: bool = field(default=False, init=False)

    @property
    def can_continue(self) -> bool:
        return self.status is not ContextRecoveryStatus.BLOCKED

    def to_ui_view(self) -> dict[str, Any]:
        """Safe summary for the UI: no checkpoints, memories, steps or internal ids."""
        messages = {
            ContextRecoveryStatus.RECONSTRUCTED: "Picked the task back up. Nothing was repeated.",
            ContextRecoveryStatus.CONTEXT_ONLY: "Picked the task back up.",
            ContextRecoveryStatus.DEGRADED: "Picked the task back up with limited memory.",
            ContextRecoveryStatus.BLOCKED: "I couldn't safely continue this task yet. Nothing was repeated.",  # noqa: E501
        }
        return {
            "status": self.status.value,
            "message": messages[self.status],
            "can_continue": self.can_continue,
            "visible_in_chat": False,
        }


UI_VIEW_FORBIDDEN_KEYS = frozenset(
    {"checkpoint_id", "run_id", "steps", "memories", "working_context", "tome_task"}
)

_PAUSED_STATES = frozenset({"PAUSED", "RESUMABLE"})


async def _bounded(coro: Awaitable[T], timeout: float) -> T:
    return await asyncio.wait_for(coro, timeout=timeout)


def _blocked(user_task_id: str | None, reason: str, **extra: Any) -> RecoveryResult:
    logger.warning("UMCS recovery blocked: %s", reason)
    return RecoveryResult(
        status=ContextRecoveryStatus.BLOCKED,
        user_task_id=user_task_id,
        blocked_reasons=(reason,),
        **extra,
    )


def validate_checkpoint(checkpoint: WORECheckpoint, *, run_id: str) -> str | None:
    """Return a reason code when the WORE checkpoint cannot be trusted."""
    if checkpoint.run_id != run_id or not checkpoint.checkpoint_id:
        return CHECKPOINT_INVALID
    seen: set[str] = set()
    for step in checkpoint.steps:
        if not isinstance(step, StepRecord) or not isinstance(step.state, StepState):
            return CHECKPOINT_INVALID
        if not step.step_id or step.step_id in seen or step.step_id == run_id:
            return CHECKPOINT_INVALID
        seen.add(step.step_id)
    return None


def _needs_external_check(step: StepRecord) -> bool:
    if not step.has_external_effect:
        return False
    if step.state is StepState.COMPLETED:
        return not step.externally_verified
    return step.state in (StepState.IN_FLIGHT, StepState.FAILED)


async def _verify_step(
    wore: WOREPort, *, owner: str, run_id: str, step: StepRecord, timeout: float
) -> ExternalVerification:
    try:
        return await _bounded(
            wore.verify_external_step(owner_user_id=owner, run_id=run_id, step=step), timeout
        )
    except Exception as exc:  # timeout or adapter failure: never assume "not done"
        logger.warning("UMCS external verification unavailable (%s)", type(exc).__name__)
        return ExternalVerification(ExternalVerdict.UNKNOWN, type(exc).__name__)


async def classify_steps(
    checkpoint: WORECheckpoint,
    *,
    wore: WOREPort,
    owner: str,
    verify_timeout: float,
    max_verifications: int,
) -> tuple[list[StepAssessment], list[StepAssessment], list[StepAssessment], str | None]:
    """Split steps into completed / pending / blocked. WORE still owns the final decision."""
    completed: list[StepAssessment] = []
    pending: list[StepAssessment] = []
    blocked: list[StepAssessment] = []
    reason: str | None = None
    verifications = 0
    for step in checkpoint.steps:
        ref, key = step.external_ref, step.idempotency_key
        if step.state is StepState.PENDING:
            pending.append(StepAssessment(step.step_id, StepAdvice.MAY_PROCEED, ref, key))
            continue
        if step.state is StepState.AWAITING_APPROVAL:
            pending.append(StepAssessment(step.step_id, StepAdvice.AWAITING_APPROVAL, ref, key))
            continue
        if not _needs_external_check(step):
            if step.state is StepState.COMPLETED:
                completed.append(StepAssessment(step.step_id, StepAdvice.DO_NOT_REPEAT, ref, key))
            else:  # IN_FLIGHT / FAILED without an external effect is safe to redo
                pending.append(StepAssessment(step.step_id, StepAdvice.MAY_PROCEED, ref, key))
            continue
        if verifications >= max_verifications:
            blocked.append(StepAssessment(step.step_id, StepAdvice.BLOCKED_UNVERIFIED, ref, key))
            reason = reason or EXTERNAL_STATE_UNVERIFIED
            continue
        verifications += 1
        verdict = (
            await _verify_step(
                wore, owner=owner, run_id=checkpoint.run_id, step=step, timeout=verify_timeout
            )
        ).verdict
        if verdict is ExternalVerdict.CONFIRMED_DONE:
            completed.append(
                StepAssessment(
                    step.step_id,
                    StepAdvice.DO_NOT_REPEAT,
                    ref,
                    key,
                    completed_by_external_verification=step.state is not StepState.COMPLETED,
                )
            )
        elif verdict is ExternalVerdict.CONFIRMED_NOT_DONE:
            if step.state is StepState.COMPLETED:  # checkpoint claims done, world says no
                blocked.append(
                    StepAssessment(step.step_id, StepAdvice.BLOCKED_UNVERIFIED, ref, key)
                )
                reason = CHECKPOINT_EXTERNAL_MISMATCH
            else:
                pending.append(
                    StepAssessment(
                        step.step_id, StepAdvice.RETRY_WITH_SAME_IDEMPOTENCY_KEY, ref, key
                    )
                )
        else:
            blocked.append(StepAssessment(step.step_id, StepAdvice.BLOCKED_UNVERIFIED, ref, key))
            reason = reason or EXTERNAL_STATE_UNVERIFIED
    return completed, pending, blocked, reason


def build_working_context(
    *,
    tome_task: Mapping[str, Any] | None,
    execution_status: str | None,
    completed: Sequence[StepAssessment],
    pending: Sequence[StepAssessment],
    context: UMCSContext,
    pending_approvals: Sequence[str],
) -> dict[str, Any]:
    """LLM working context (internal only; the 'do_not_repeat' list is explicit)."""
    working: dict[str, Any] = {
        "internal_only": True,
        "task": dict(tome_task) if tome_task else None,
        "execution_status": execution_status,
        "do_not_repeat": [
            {"step_id": s.step_id, "external_ref": s.external_ref} for s in completed
        ],
        "pending_steps": [{"step_id": s.step_id, "advice": s.advice.value} for s in pending],
        "pending_approvals": list(pending_approvals),
        "memories": [dict(m) for m in context.memories],
        "preferences": [dict(m) for m in context.preferences],
        "recent_context": [dict(m) for m in context.short_term],
    }
    json.dumps(working, default=str)  # surfaces unserialisable/corrupt data as an error
    return working


async def recover_task_context(
    *,
    owner_user_id: str,
    user_task_id: str | None,
    conversation_ref: str,
    tome: TOMEPort,
    wore: WOREPort,
    umcs: UMCSContextPort,
    port_timeout: float = 10.0,
    verify_timeout: float = 5.0,
    max_verifications: int = 20,
) -> RecoveryResult:
    """Run the 8-step interruption recovery flow. Read-only; never executes or transitions."""
    # 1. TOME task ------------------------------------------------------------------------
    if not user_task_id or not str(user_task_id).strip():
        return _blocked(None, TASK_REFERENCE_MISSING)
    try:
        task_id = clean_identifier(user_task_id, name="user_task_id")
        owner = clean_identifier(owner_user_id, name="owner_user_id")
    except IdentifierConfusionError:
        return _blocked(None, IDENTIFIER_CONFUSION)
    try:
        tome_task = await _bounded(
            tome.get_user_task(owner_user_id=owner, user_task_id=task_id), port_timeout
        )
    except Exception as exc:
        logger.warning("UMCS recovery TOME lookup failed (%s)", type(exc).__name__)
        return _blocked(task_id, TASK_LOOKUP_FAILED)
    if tome_task is None:
        return _blocked(task_id, TASK_NOT_FOUND)

    # 2. WORE run -------------------------------------------------------------------------
    try:
        run = await _bounded(
            wore.get_run_for_task(owner_user_id=owner, user_task_id=task_id), port_timeout
        )
    except Exception as exc:
        logger.warning("UMCS recovery WORE run lookup failed (%s)", type(exc).__name__)
        return _blocked(task_id, RUN_LOOKUP_FAILED, tome_task=tome_task)

    checkpoint: WORECheckpoint | None = None
    if run is not None:
        try:
            ensure_distinct_identifiers(user_task_id=task_id, run_id=run.run_id)
            clean_identifier(run.run_id, name="run_id")
        except IdentifierConfusionError:
            return _blocked(task_id, IDENTIFIER_CONFUSION, tome_task=tome_task)
        # 3. Latest checkpoint ------------------------------------------------------------
        try:
            checkpoint = await _bounded(
                wore.get_latest_checkpoint(owner_user_id=owner, run_id=run.run_id), port_timeout
            )
        except Exception as exc:
            logger.warning("UMCS recovery checkpoint lookup failed (%s)", type(exc).__name__)
            return _blocked(
                task_id, CHECKPOINT_LOOKUP_FAILED, run_id=run.run_id, tome_task=tome_task
            )
        if checkpoint is None:
            return _blocked(task_id, CHECKPOINT_MISSING, run_id=run.run_id, tome_task=tome_task)
        invalid = validate_checkpoint(checkpoint, run_id=run.run_id)
        if invalid:
            return _blocked(task_id, invalid, run_id=run.run_id, tome_task=tome_task)

    # 4. UMCS context (failure -> safe fallback, never a crash) ------------------------------
    notes: list[str] = []
    context = UMCSContext()
    memory_status = "UNAVAILABLE"
    try:
        context = await _bounded(
            umcs.load_context(
                owner_user_id=owner,
                user_task_id=task_id,
                run_id=run.run_id if run else None,
                conversation_ref=conversation_ref,
                memory_refs=checkpoint.memory_refs if checkpoint else (),
            ),
            port_timeout,
        )
        has_any = bool(context.memories or context.short_term or context.preferences)
        memory_status = "LOADED" if has_any else "EMPTY"
        if context.missing_memory_ids:
            memory_status = "PARTIAL"
            notes.append(MEMORY_MISSING)
        if context.stale_embedding_memory_ids:
            notes.append(STALE_EMBEDDING)
    except TimeoutError:
        notes.append(MEMORY_RETRIEVAL_TIMEOUT)
    except MemoryRetrievalError as exc:
        notes.append(exc.code if exc.code else MEMORY_RETRIEVAL_FAILED)
    except Exception as exc:
        logger.warning("UMCS recovery context load failed (%s)", type(exc).__name__)
        notes.append(MEMORY_RETRIEVAL_FAILED)

    # 5-6. Verify external state, identify completed / pending ------------------------------
    completed: list[StepAssessment] = []
    pending: list[StepAssessment] = []
    blocked_steps: list[StepAssessment] = []
    if checkpoint is not None:
        completed, pending, blocked_steps, reason = await classify_steps(
            checkpoint,
            wore=wore,
            owner=owner,
            verify_timeout=verify_timeout,
            max_verifications=max_verifications,
        )
        if reason:
            return _blocked(
                task_id,
                reason,
                run_id=checkpoint.run_id,
                checkpoint_id=checkpoint.checkpoint_id,
                tome_task=tome_task,
                execution_status=checkpoint.execution_status,
                completed_steps=tuple(completed),
                pending_steps=tuple(pending),
                blocked_steps=tuple(blocked_steps),
                memory_status=memory_status,
            )

    # 7. Reconstruct the LLM working context ------------------------------------------------
    execution_status = checkpoint.execution_status if checkpoint else None
    try:
        working = build_working_context(
            tome_task=tome_task,
            execution_status=execution_status,
            completed=completed,
            pending=pending,
            context=context,
            pending_approvals=checkpoint.pending_approvals if checkpoint else (),
        )
    except Exception as exc:
        logger.warning("UMCS context reconstruction failed (%s)", type(exc).__name__)
        return _blocked(
            task_id,
            CONTEXT_RECONSTRUCTION_FAILED,
            run_id=run.run_id if run else None,
            tome_task=tome_task,
            execution_status=execution_status,
        )

    # 8. Resume point is advisory; WORE decides and performs any transition -----------------
    terminal = (execution_status or "").upper() in TERMINAL_TASK_STATES
    resume_candidate = None if terminal or not pending else pending[0].step_id
    paused = (execution_status or "").upper() in _PAUSED_STATES
    if checkpoint is None:
        status = ContextRecoveryStatus.CONTEXT_ONLY if not notes else ContextRecoveryStatus.DEGRADED
    else:
        status = (
            ContextRecoveryStatus.RECONSTRUCTED if not notes else ContextRecoveryStatus.DEGRADED
        )  # noqa: E501
    return RecoveryResult(
        status=status,
        user_task_id=task_id,
        run_id=run.run_id if run else None,
        checkpoint_id=checkpoint.checkpoint_id if checkpoint else None,
        tome_task=tome_task,
        execution_status=execution_status,
        completed_steps=tuple(completed),
        pending_steps=tuple(pending),
        blocked_steps=tuple(blocked_steps),
        resume_candidate_step_id=resume_candidate,
        resume_requires_wore_transition=paused,
        working_context=working,
        degraded_notes=tuple(notes),
        memory_status=memory_status,
    )


def advise_step(result: RecoveryResult, step_id: str) -> StepAdvice:
    """Duplicate-action guard for callers: an unknown or completed step is never 'go'."""
    if result.status is ContextRecoveryStatus.BLOCKED:
        return StepAdvice.BLOCKED_UNVERIFIED
    for group in (result.completed_steps, result.pending_steps, result.blocked_steps):
        for step in group:
            if step.step_id == step_id:
                return step.advice
    return StepAdvice.BLOCKED_UNVERIFIED


# --- SREM boundary ------------------------------------------------------------------------
class SREMOwnershipViolation(ValueError):
    """UMCS was asked to own reminder scheduling, recurrence, triggers or delivery."""


_SREM_OWNED_KEYS = frozenset(
    {
        "schedule",
        "recurrence",
        "rrule",
        "cron",
        "trigger",
        "trigger_at",
        "next_run_at",
        "fire_at",
        "remind_at",
        "delivery",
        "delivery_status",
        "delivery_channel",
        "snooze",
    }
)


def build_srem_context_payload(
    *,
    user_task_id: str,
    occurrence_id: str | None,
    memories: Sequence[Mapping[str, Any]] = (),
    preferences: Sequence[Mapping[str, Any]] = (),
    extra: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Context UMCS may give SREM. Scheduling fields are refused, never stored or forwarded."""
    ensure_distinct_identifiers(user_task_id=user_task_id, occurrence_id=occurrence_id)
    for source in (extra or {}, *memories, *preferences):
        offending = _SREM_OWNED_KEYS.intersection(k.lower() for k in source)
        if offending:
            raise SREMOwnershipViolation(
                f"SREM owns {sorted(offending)}; UMCS only supplies context."
            )
    return {
        "context_only": True,
        "user_task_id": user_task_id,
        "occurrence_id": occurrence_id,  # SREM identifier, passed through untouched
        "memories": [dict(m) for m in memories],
        "preferences": [dict(m) for m in preferences],
    }


__all__ = [
    "ExternalVerdict",
    "ExternalVerification",
    "IdentifierConfusionError",
    "MemoryRetrievalError",
    "RecoveryResult",
    "ContextRecoveryStatus",
    "SREMOwnershipViolation",
    "StepAdvice",
    "StepAssessment",
    "StepRecord",
    "StepState",
    "TOMEPort",
    "UMCSContext",
    "UMCSContextPort",
    "WORECheckpoint",
    "WOREPort",
    "WORERunRef",
    "advise_step",
    "build_srem_context_payload",
    "recover_task_context",
]
