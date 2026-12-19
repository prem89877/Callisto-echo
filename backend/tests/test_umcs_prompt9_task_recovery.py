"""Prompt 9 — task continuity & context recovery tests (fakes for TOME/WORE; no database).

TOME/WORE/SREM have no real contract in this repository, so these tests exercise the
UMCS-side orchestration against clearly fake adapters. They prove UMCS reads and reports; they
do not prove any real TOME/WORE integration.
"""

from __future__ import annotations

import asyncio
import dataclasses
from collections.abc import Mapping
from typing import Any

import pytest

from app.umcs.task_recovery import (
    UI_VIEW_FORBIDDEN_KEYS,
    ContextRecoveryStatus,
    ExternalVerdict,
    ExternalVerification,
    IdentifierConfusionError,
    MemoryRetrievalError,
    RecoveryResult,
    SREMOwnershipViolation,
    StepAdvice,
    StepRecord,
    StepState,
    UMCSContext,
    WORECheckpoint,
    WORERunRef,
    advise_step,
    build_srem_context_payload,
    ensure_distinct_identifiers,
    recover_task_context,
)

OWNER = "11111111-1111-4111-8111-111111111111"
TASK = "task-100"
RUN = "run-200"
TOME_TASK: dict[str, Any] = {"title": "Book flights", "status": "IN_PROGRESS"}


def step(step_id: str, state: StepState, **kw: Any) -> StepRecord:
    return StepRecord(step_id=step_id, state=state, **kw)


def checkpoint(steps: list[StepRecord], *, status: str = "RUNNING", **kw: Any) -> WORECheckpoint:
    return WORECheckpoint(
        run_id=RUN, checkpoint_id="cp-1", execution_status=status, steps=tuple(steps), **kw
    )


class FakeTome:
    def __init__(self, task: Mapping[str, Any] | None = None, error: Exception | None = None):
        self.task, self.error, self.calls = task, error, 0

    async def get_user_task(self, *, owner_user_id: str, user_task_id: str):
        self.calls += 1
        if self.error:
            raise self.error
        return self.task


class FakeWore:
    def __init__(
        self,
        *,
        run: WORERunRef | None = WORERunRef(RUN, "RUNNING"),  # noqa: B008 - frozen value object
        cp: WORECheckpoint | None = None,
        verdicts: dict[str, ExternalVerdict] | None = None,
        run_error: Exception | None = None,
        cp_error: Exception | None = None,
        verify_error: Exception | None = None,
        verify_delay: float = 0.0,
    ):
        self.run, self.cp, self.verdicts = run, cp, verdicts or {}
        self.run_error, self.cp_error = run_error, cp_error
        self.verify_error, self.verify_delay = verify_error, verify_delay
        self.verified: list[str] = []
        self.executed: list[str] = []  # must stay empty: UMCS never executes

    async def get_run_for_task(self, *, owner_user_id: str, user_task_id: str):
        if self.run_error:
            raise self.run_error
        return self.run

    async def get_latest_checkpoint(self, *, owner_user_id: str, run_id: str):
        if self.cp_error:
            raise self.cp_error
        return self.cp

    async def verify_external_step(self, *, owner_user_id: str, run_id: str, step: StepRecord):
        self.verified.append(step.step_id)
        if self.verify_delay:
            await asyncio.sleep(self.verify_delay)
        if self.verify_error:
            raise self.verify_error
        return ExternalVerification(self.verdicts.get(step.step_id, ExternalVerdict.UNKNOWN))


class FakeUmcs:
    def __init__(
        self, ctx: UMCSContext | None = None, error: Exception | None = None, delay: float = 0.0
    ):
        self.ctx = (
            ctx
            if ctx is not None
            else UMCSContext(
                memories=({"memory_id": "m-1", "content": "Prefers aisle seats"},),
            )
        )
        self.error, self.delay, self.calls = error, delay, []

    async def load_context(self, **kwargs: Any) -> UMCSContext:
        self.calls.append(kwargs)
        if self.delay:
            await asyncio.sleep(self.delay)
        if self.error:
            raise self.error
        return self.ctx


async def recover(tome=None, wore=None, umcs=None, *, task_id: str | None = TASK, **kw: Any):
    return await recover_task_context(
        owner_user_id=OWNER,
        user_task_id=task_id,
        conversation_ref="conv-1",
        tome=tome or FakeTome(TOME_TASK),
        wore=wore
        or FakeWore(
            cp=checkpoint(
                [
                    step("s1", StepState.COMPLETED, externally_verified=True),
                    step("s2", StepState.PENDING),
                ]
            )
        ),
        umcs=umcs or FakeUmcs(),
        **kw,
    )


# --- interrupted conversation / happy path -----------------------------------------------
@pytest.mark.asyncio
async def test_interrupted_conversation_is_reconstructed_without_repeating_work() -> None:
    wore = FakeWore(
        cp=checkpoint(
            [
                step(
                    "s1",
                    StepState.COMPLETED,
                    has_external_effect=True,
                    externally_verified=True,
                    external_ref="booking-9",
                ),
                step("s2", StepState.PENDING),
            ]
        )
    )
    result = await recover(wore=wore)
    assert result.status is ContextRecoveryStatus.RECONSTRUCTED
    assert [s.step_id for s in result.completed_steps] == ["s1"]
    assert result.resume_candidate_step_id == "s2"
    assert result.working_context["do_not_repeat"] == [
        {"step_id": "s1", "external_ref": "booking-9"}
    ]
    assert result.working_context["memories"][0]["memory_id"] == "m-1"
    assert wore.verified == [] and wore.executed == []  # already verified: no re-check, no run
    assert result.tome_task == TOME_TASK  # passed through unchanged


@pytest.mark.asyncio
async def test_task_without_execution_run_returns_context_only() -> None:
    result = await recover(wore=FakeWore(run=None))
    assert result.status is ContextRecoveryStatus.CONTEXT_ONLY
    assert result.run_id is None and result.completed_steps == ()
    assert result.working_context is not None


# --- missing task / checkpoint / context ---------------------------------------------------
@pytest.mark.asyncio
async def test_missing_task_reference_blocks_before_any_lookup() -> None:
    tome = FakeTome(TOME_TASK)
    for missing in (None, "", "   "):
        result = await recover(tome=tome, task_id=missing)
        assert result.status is ContextRecoveryStatus.BLOCKED
        assert result.blocked_reasons == ("task_reference_missing",)
    assert tome.calls == 0


@pytest.mark.asyncio
async def test_unknown_task_blocks_and_never_touches_wore() -> None:
    wore = FakeWore(cp=checkpoint([]))
    result = await recover(tome=FakeTome(None), wore=wore)
    assert result.blocked_reasons == ("task_not_found",)
    assert wore.verified == []


@pytest.mark.asyncio
async def test_missing_checkpoint_blocks_and_does_not_guess_progress() -> None:
    umcs = FakeUmcs()
    result = await recover(wore=FakeWore(cp=None), umcs=umcs)
    assert result.status is ContextRecoveryStatus.BLOCKED
    assert result.blocked_reasons == ("checkpoint_missing",)
    assert result.completed_steps == () and result.pending_steps == ()
    assert result.working_context is None and umcs.calls == []


@pytest.mark.asyncio
async def test_missing_context_with_no_references_is_empty_not_an_error() -> None:
    result = await recover(umcs=FakeUmcs(UMCSContext()))
    assert result.status is ContextRecoveryStatus.RECONSTRUCTED
    assert result.memory_status == "EMPTY"


@pytest.mark.asyncio
async def test_missing_referenced_memory_degrades_but_keeps_execution_state() -> None:
    ctx = UMCSContext(missing_memory_ids=("gone-1",))
    result = await recover(umcs=FakeUmcs(ctx))
    assert result.status is ContextRecoveryStatus.DEGRADED
    assert "memory_missing" in result.degraded_notes and result.memory_status == "PARTIAL"
    assert [s.step_id for s in result.pending_steps] == ["s2"]


@pytest.mark.asyncio
async def test_stale_embedding_is_flagged_but_content_is_still_used() -> None:
    ctx = UMCSContext(
        memories=({"memory_id": "m-1", "content": "x"},), stale_embedding_memory_ids=("m-1",)
    )
    result = await recover(umcs=FakeUmcs(ctx))
    assert result.status is ContextRecoveryStatus.DEGRADED
    assert "stale_embedding" in result.degraded_notes
    assert result.working_context["memories"]


# --- active / paused / terminal ------------------------------------------------------------
@pytest.mark.asyncio
async def test_active_task_recovery_reports_wore_status_unchanged() -> None:
    result = await recover(
        wore=FakeWore(cp=checkpoint([step("s1", StepState.PENDING)], status="RUNNING"))
    )
    assert result.execution_status == "RUNNING"
    assert result.resume_requires_wore_transition is False
    assert result.resume_candidate_step_id == "s1"


@pytest.mark.asyncio
async def test_paused_task_recovery_needs_wore_transition_and_does_not_resume() -> None:
    wore = FakeWore(
        run=WORERunRef(RUN, "PAUSED"),
        cp=checkpoint([step("s1", StepState.PENDING)], status="PAUSED"),
    )
    result = await recover(wore=wore)
    assert result.status is ContextRecoveryStatus.RECONSTRUCTED
    assert result.resume_requires_wore_transition is True  # WORE must transition, not UMCS
    assert wore.executed == []


@pytest.mark.asyncio
async def test_terminal_run_has_no_resume_candidate() -> None:
    wore = FakeWore(
        run=WORERunRef(RUN, "COMPLETED"),
        cp=checkpoint(
            [step("s1", StepState.COMPLETED, externally_verified=True)], status="COMPLETED"
        ),
    )
    result = await recover(wore=wore)
    assert result.resume_candidate_step_id is None


@pytest.mark.asyncio
async def test_awaiting_approval_step_is_pending_with_approval_advice() -> None:
    wore = FakeWore(
        cp=checkpoint([step("s1", StepState.AWAITING_APPROVAL)], pending_approvals=("appr-1",))
    )
    result = await recover(wore=wore)
    assert result.pending_steps[0].advice is StepAdvice.AWAITING_APPROVAL
    assert result.working_context["pending_approvals"] == ["appr-1"]


# --- completed preservation / pending identification ---------------------------------------
@pytest.mark.asyncio
async def test_completed_steps_are_preserved_and_pending_identified() -> None:
    wore = FakeWore(
        cp=checkpoint(
            [
                step("a", StepState.COMPLETED, externally_verified=True),
                step("b", StepState.COMPLETED),
                step("c", StepState.PENDING),
                step("d", StepState.PENDING),
            ]
        )
    )
    result = await recover(wore=wore)
    assert [s.step_id for s in result.completed_steps] == ["a", "b"]
    assert [s.step_id for s in result.pending_steps] == ["c", "d"]
    assert all(s.advice is StepAdvice.DO_NOT_REPEAT for s in result.completed_steps)
    assert not {s.step_id for s in result.completed_steps} & {
        s.step_id for s in result.pending_steps
    }


# --- external-state verification -------------------------------------------------------------
@pytest.mark.asyncio
async def test_in_flight_step_confirmed_done_is_completed_not_repeated() -> None:
    wore = FakeWore(
        cp=checkpoint(
            [
                step(
                    "pay",
                    StepState.IN_FLIGHT,
                    has_external_effect=True,
                    idempotency_key="idem-1",
                    external_ref="pay-77",
                )
            ]
        ),
        verdicts={"pay": ExternalVerdict.CONFIRMED_DONE},
    )
    result = await recover(wore=wore)
    assert [s.step_id for s in result.completed_steps] == ["pay"]
    assert result.completed_steps[0].completed_by_external_verification is True
    assert result.pending_steps == ()
    assert advise_step(result, "pay") is StepAdvice.DO_NOT_REPEAT


@pytest.mark.asyncio
async def test_in_flight_step_confirmed_not_done_retries_with_same_idempotency_key() -> None:
    wore = FakeWore(
        cp=checkpoint(
            [step("pay", StepState.IN_FLIGHT, has_external_effect=True, idempotency_key="idem-1")]
        ),
        verdicts={"pay": ExternalVerdict.CONFIRMED_NOT_DONE},
    )
    result = await recover(wore=wore)
    only = result.pending_steps[0]
    assert only.advice is StepAdvice.RETRY_WITH_SAME_IDEMPOTENCY_KEY
    assert only.idempotency_key == "idem-1"


@pytest.mark.asyncio
async def test_failed_step_with_external_effect_is_verified_before_any_retry() -> None:
    wore = FakeWore(
        cp=checkpoint([step("mail", StepState.FAILED, has_external_effect=True)]),
        verdicts={"mail": ExternalVerdict.CONFIRMED_DONE},
    )
    result = await recover(wore=wore)
    assert wore.verified == ["mail"]
    assert result.completed_steps[0].step_id == "mail" and result.pending_steps == ()


@pytest.mark.asyncio
async def test_unknown_external_state_blocks_instead_of_guessing() -> None:
    wore = FakeWore(cp=checkpoint([step("pay", StepState.IN_FLIGHT, has_external_effect=True)]))
    result = await recover(wore=wore)
    assert result.status is ContextRecoveryStatus.BLOCKED
    assert result.blocked_reasons == ("external_state_unverified",)
    assert advise_step(result, "pay") is StepAdvice.BLOCKED_UNVERIFIED


@pytest.mark.asyncio
async def test_verification_error_or_timeout_is_unknown_never_not_done() -> None:
    cp = checkpoint([step("pay", StepState.IN_FLIGHT, has_external_effect=True)])
    errored = await recover(wore=FakeWore(cp=cp, verify_error=RuntimeError("boom")))
    slow = await recover(wore=FakeWore(cp=cp, verify_delay=0.5), verify_timeout=0.01)
    for result in (errored, slow):
        assert result.blocked_reasons == ("external_state_unverified",)
        assert result.pending_steps == ()  # not retried


@pytest.mark.asyncio
async def test_checkpoint_says_done_but_world_says_not_done_is_a_mismatch_block() -> None:
    wore = FakeWore(
        cp=checkpoint([step("pay", StepState.COMPLETED, has_external_effect=True)]),
        verdicts={"pay": ExternalVerdict.CONFIRMED_NOT_DONE},
    )
    result = await recover(wore=wore)
    assert result.blocked_reasons == ("checkpoint_external_mismatch",)
    assert result.pending_steps == ()  # never auto-redone


@pytest.mark.asyncio
async def test_verification_count_is_bounded() -> None:
    steps = [step(f"s{i}", StepState.IN_FLIGHT, has_external_effect=True) for i in range(5)]
    wore = FakeWore(
        cp=checkpoint(steps), verdicts={f"s{i}": ExternalVerdict.CONFIRMED_DONE for i in range(5)}
    )
    result = await recover(wore=wore, max_verifications=2)
    assert len(wore.verified) == 2
    assert result.status is ContextRecoveryStatus.BLOCKED


# --- duplicate-action prevention / idempotent recovery ---------------------------------------
@pytest.mark.asyncio
async def test_duplicate_action_guard_never_clears_completed_or_unknown_steps() -> None:
    wore = FakeWore(
        cp=checkpoint(
            [step("a", StepState.COMPLETED, externally_verified=True), step("b", StepState.PENDING)]
        )
    )
    result = await recover(wore=wore)
    assert advise_step(result, "a") is StepAdvice.DO_NOT_REPEAT
    assert advise_step(result, "b") is StepAdvice.MAY_PROCEED
    assert advise_step(result, "never-heard-of-it") is StepAdvice.BLOCKED_UNVERIFIED
    blocked = await recover(wore=FakeWore(cp=None))
    assert advise_step(blocked, "b") is StepAdvice.BLOCKED_UNVERIFIED


@pytest.mark.asyncio
async def test_recovery_is_idempotent_and_read_only() -> None:
    wore = FakeWore(
        cp=checkpoint(
            [step("a", StepState.COMPLETED, externally_verified=True), step("b", StepState.PENDING)]
        )
    )
    first, second = await recover(wore=wore), await recover(wore=wore)
    assert first == second
    assert wore.executed == []


# --- failures: database / retrieval / reconstruction ------------------------------------------
@pytest.mark.asyncio
async def test_backing_service_failures_block_safely() -> None:
    cp = checkpoint([step("s1", StepState.PENDING)])
    cases = [
        (dict(tome=FakeTome(error=ConnectionError("db down"))), "task_lookup_failed"),
        (dict(wore=FakeWore(run_error=ConnectionError("x"))), "run_lookup_failed"),
        (dict(wore=FakeWore(cp_error=ConnectionError("x"))), "checkpoint_lookup_failed"),
    ]
    for kwargs, reason in cases:
        kwargs.setdefault("wore", FakeWore(cp=cp))
        result = await recover(**kwargs)
        assert result.status is ContextRecoveryStatus.BLOCKED and result.blocked_reasons == (
            reason,
        )  # noqa: E501


@pytest.mark.asyncio
async def test_retrieval_failure_falls_back_to_execution_state_only() -> None:
    for error, note in (
        (MemoryRetrievalError("memory_retrieval_failed"), "memory_retrieval_failed"),
        (RuntimeError("anything"), "memory_retrieval_failed"),
    ):
        result = await recover(umcs=FakeUmcs(error=error))
        assert result.status is ContextRecoveryStatus.DEGRADED
        assert result.degraded_notes == (note,) and result.memory_status == "UNAVAILABLE"
        assert [s.step_id for s in result.pending_steps] == ["s2"]  # execution part intact
        assert result.working_context["memories"] == []


@pytest.mark.asyncio
async def test_retrieval_timeout_is_detected_and_falls_back() -> None:
    result = await recover(umcs=FakeUmcs(delay=0.5), port_timeout=0.02)
    assert result.status is ContextRecoveryStatus.DEGRADED
    assert result.degraded_notes == ("memory_retrieval_timeout",)


@pytest.mark.asyncio
async def test_context_reconstruction_failure_blocks_and_never_reports_success() -> None:
    circular: dict[str, Any] = {"title": "loop"}
    circular["self"] = circular  # cannot be serialised into a working context
    result = await recover(tome=FakeTome(circular))
    assert result.status is ContextRecoveryStatus.BLOCKED
    assert result.blocked_reasons == ("context_reconstruction_failed",)
    assert result.working_context is None and result.can_continue is False


# --- identifier separation ----------------------------------------------------------------------
@pytest.mark.asyncio
async def test_identifiers_are_never_interchangeable() -> None:
    same = await recover(wore=FakeWore(run=WORERunRef(TASK, "RUNNING"), cp=checkpoint([])))
    assert same.blocked_reasons == ("identifier_confusion",)
    mismatched = await recover(
        wore=FakeWore(
            cp=dataclasses.replace(checkpoint([step("s1", StepState.PENDING)]), run_id="other-run")
        )
    )
    assert mismatched.blocked_reasons == ("checkpoint_invalid",)
    step_is_run = await recover(wore=FakeWore(cp=checkpoint([step(RUN, StepState.PENDING)])))
    assert step_is_run.blocked_reasons == ("checkpoint_invalid",)
    dup = await recover(
        wore=FakeWore(cp=checkpoint([step("x", StepState.PENDING), step("x", StepState.PENDING)]))
    )
    assert dup.blocked_reasons == ("checkpoint_invalid",)
    bad = await recover(task_id="bad id/with spaces")
    assert bad.blocked_reasons == ("identifier_confusion",)


def test_ensure_distinct_identifiers() -> None:
    ensure_distinct_identifiers(user_task_id="t1", run_id="r1", memory_id="m1", occurrence_id=None)
    with pytest.raises(IdentifierConfusionError):
        ensure_distinct_identifiers(user_task_id="x", run_id="x")


# --- UI / internal state separation --------------------------------------------------------------
@pytest.mark.asyncio
async def test_ui_view_exposes_no_internal_state_and_never_claims_completion() -> None:
    wore = FakeWore(cp=checkpoint([step("s1", StepState.COMPLETED, externally_verified=True)]))
    result = await recover(wore=wore)
    view = result.to_ui_view()
    assert view["visible_in_chat"] is False
    assert not UI_VIEW_FORBIDDEN_KEYS & set(view)
    assert "completed" not in view["message"].lower()
    assert result.execution_marked_complete is False  # reconstruction != execution complete
    assert result.execution_status == "RUNNING"  # WORE's status is passed through untouched
    blocked = (await recover(wore=FakeWore(cp=None))).to_ui_view()
    assert blocked["can_continue"] is False and not UI_VIEW_FORBIDDEN_KEYS & set(blocked)


# --- SREM ownership separation
# ----------------------------------------------------------------------
def test_srem_gets_context_only_and_scheduling_is_refused() -> None:
    payload = build_srem_context_payload(
        user_task_id="t1",
        occurrence_id="occ-1",
        memories=[{"memory_id": "m-1", "content": "Likes morning reminders"}],
    )
    assert payload["context_only"] is True and payload["occurrence_id"] == "occ-1"
    for key in ("recurrence", "rrule", "cron", "trigger_at", "delivery_status", "Schedule"):
        with pytest.raises(SREMOwnershipViolation):
            build_srem_context_payload(user_task_id="t1", occurrence_id="occ-1", extra={key: "x"})
    with pytest.raises(SREMOwnershipViolation):
        build_srem_context_payload(
            user_task_id="t1",
            occurrence_id="occ-1",
            memories=[{"memory_id": "m", "next_run_at": "tomorrow"}],
        )
    with pytest.raises(IdentifierConfusionError):
        build_srem_context_payload(user_task_id="same", occurrence_id="same")


def test_recovery_result_has_no_scheduling_or_transition_fields() -> None:
    names = {f.name for f in dataclasses.fields(RecoveryResult)}
    assert not names & {"schedule", "recurrence", "trigger_at", "delivery_status", "occurrence_id"}
    assert not {n for n in names if n.startswith(("set_", "transition", "resume_now"))}
