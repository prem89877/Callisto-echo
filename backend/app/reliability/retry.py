"""Bounded retry eligibility over CIMS RetryState; no dispatch or persistence here."""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from enum import StrEnum

from app.cims.retry import Reconciliation, RetryState, RetryStatus, backoff_seconds

# NEEDS TECHNICAL VALIDATION: wait before a NOT_APPLIED lookup is acted on,
# because an in-flight request may still land. Tune per provider.
NOT_APPLIED_SETTLE_SECONDS = 30.0
RECONCILED = "reconciled_not_applied"


class FailureClass(StrEnum):
    TRANSIENT = "transient"
    RATE_LIMIT = "rate_limit"
    TIMEOUT_BEFORE_DISPATCH = "timeout_before_dispatch"
    OUTCOME_UNCERTAIN = "outcome_uncertain"
    INVALID_REQUEST = "invalid_request"
    AUTHORIZATION = "authorization"
    POLICY = "policy"
    INVALID_RESPONSE = "invalid_response"
    DEPENDENCY_UNAVAILABLE = "dependency_unavailable"
    PERMANENT = "permanent"


RETRYABLE = frozenset(
    {
        FailureClass.TRANSIENT,
        FailureClass.RATE_LIMIT,
        FailureClass.TIMEOUT_BEFORE_DISPATCH,
        FailureClass.DEPENDENCY_UNAVAILABLE,
    }
)


@dataclass(frozen=True, slots=True)
class RetryAssessment:
    eligible: bool
    must_reconcile_first: bool
    reason: str
    state: RetryState  # WORE persists this with compare-and-set before begin()

    @property
    def retry_count(self) -> int:
        return self.state.retry_count

    @property
    def idempotency_key(self) -> str:
        return self.state.idempotency_key or ""


def assess_retry(
    state: RetryState,
    failure: FailureClass,
    *,
    manual: bool,
    reconciliation: Reconciliation | None = None,
    now: datetime | None = None,
    retry_after_seconds: float | None = None,
) -> RetryAssessment:
    """Advisory gate. `failure` is the original cause; OUTCOME_UNCERTAIN if unknown.

    AASF authorization must be re-checked by the caller immediately before dispatch.
    """
    now = now or datetime.now(UTC)
    if now.tzinfo is None:
        raise ValueError("now_must_be_timezone_aware")

    def result(
        ok: bool, reason: str, current: RetryState, reconcile: bool = False
    ) -> RetryAssessment:
        return RetryAssessment(ok, reconcile, reason, current)

    if state.status is RetryStatus.COMPLETED:
        return result(False, "already_completed", state)
    if state.status is RetryStatus.IN_PROGRESS:
        # Caller: confirm no live worker owns the attempt, then mark_uncertain().
        return result(False, "in_progress_needs_reconciliation", state, True)
    if state.status is RetryStatus.UNCERTAIN:
        if reconciliation is None:
            return result(False, "external_state_reconciliation_required", state, True)
        state = state.reconcile(reconciliation)
        if state.status is RetryStatus.COMPLETED:
            return result(False, "previous_attempt_already_applied", state)
        if state.status is RetryStatus.UNCERTAIN:
            return result(False, "external_outcome_still_unknown", state, True)
        if state.status is RetryStatus.RETRYABLE_FAILURE:
            delay = max(
                NOT_APPLIED_SETTLE_SECONDS, backoff_seconds(state.retry_count, retry_after_seconds)
            )
            cause = RECONCILED if failure is FailureClass.OUTCOME_UNCERTAIN else failure.value
            state = replace(
                state, last_retry_reason=cause, retry_not_before=now + timedelta(seconds=delay)
            )

    if state.status not in {RetryStatus.NOT_ATTEMPTED, RetryStatus.RETRYABLE_FAILURE}:
        return result(False, "state_blocks_retry", state)
    reconciled = state.last_retry_reason == RECONCILED
    if failure not in RETRYABLE and not (reconciled and failure is FailureClass.OUTCOME_UNCERTAIN):
        return result(False, "non_retryable_failure", state)
    if state.status is RetryStatus.RETRYABLE_FAILURE and not state.can_retry:
        return result(False, "retry_limit_reached", state)
    if state.retry_not_before and now < state.retry_not_before:
        return result(False, "retry_backoff_active", state)
    return result(True, "manual_retry_allowed" if manual else "retry_policy_allows", state)
