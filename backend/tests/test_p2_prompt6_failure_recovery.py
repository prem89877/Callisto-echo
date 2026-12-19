"""Prompt 6 5.9 failure recovery (real reliability.failures/retry/recovery)."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from app.cims.retry import RetryState, RetryStatus
from app.reliability.failures import FailureKind, classify_failure
from app.reliability.recovery import StepSnapshot, plan_recovery
from app.reliability.retry import FailureClass, assess_retry
from tests.p2_prompt6_support import case_params

pytestmark = pytest.mark.p2_case(
    suite="failure_recovery",
    requirement_id="P6-5.9",
    fixture_version="1",
    provider_validation="SYNTHETIC",
)


@pytest.mark.parametrize("case", case_params("failure_recovery"))
def test_failure_classification_case(case):
    plan = classify_failure(
        FailureKind(case["kind"]), dispatched=case["dispatched"], side_effect=case["side_effect"]
    )
    assert plan.failure_class is FailureClass[case["failure_class"]]
    if "recovery" in case:
        assert plan.recovery == case["recovery"]


def test_uncertain_outcome_requires_reconciliation_before_retry():
    state = RetryState("task-1", "payment", status=RetryStatus.UNCERTAIN)
    result = assess_retry(
        state, FailureClass.OUTCOME_UNCERTAIN, manual=False, now=datetime(2026, 12, 16, tzinfo=UTC)
    )
    assert result.eligible is False and result.must_reconcile_first is True


def test_completed_step_is_never_retried():
    state = RetryState("task-1", "booking", status=RetryStatus.COMPLETED)
    result = assess_retry(
        state, FailureClass.TRANSIENT, manual=True, now=datetime(2026, 12, 16, tzinfo=UTC)
    )
    assert result.eligible is False and result.reason == "already_completed"


def test_partial_completion_recovery_plan():
    plan = plan_recovery(
        [
            StepSnapshot("done", ledger_state="CONFIRMED"),
            StepSnapshot("sent", ledger_state="SENT"),
            StepSnapshot("lost", ledger_state="UNKNOWN"),
            StepSnapshot("bad", failed=True),
            StepSnapshot("todo"),
        ]
    )
    assert plan.completed == ("done",) and set(plan.reconcile) == {"sent", "lost"}
    assert plan.blocked == ("bad",) and plan.eligible == ("todo",)
