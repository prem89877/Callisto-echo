"""Bounded retry state and idempotency contracts for model/external task execution.

The state is immutable: the owning workflow/action ledger must persist each
transition before dispatch and use compare-and-set to stop concurrent workers.
This module is not a distributed idempotency store.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from enum import StrEnum

MAX_TASK_ID_LENGTH = 128
MAX_BACKOFF_SECONDS = 30.0


class RetryStatus(StrEnum):
    NOT_ATTEMPTED = "NOT_ATTEMPTED"
    IN_PROGRESS = "IN_PROGRESS"
    UNCERTAIN = "UNCERTAIN"  # outcome unknown: reconcile before any re-dispatch
    RETRYABLE_FAILURE = "RETRYABLE_FAILURE"
    COMPLETED = "COMPLETED"
    TERMINAL_FAILURE = "TERMINAL_FAILURE"


class Reconciliation(StrEnum):
    APPLIED = "applied"
    NOT_APPLIED = "not_applied"
    STILL_UNKNOWN = "still_unknown"


def stable_idempotency_key(task_id: str, operation: str) -> str:
    """Opaque key bound to one operation of one task; encoding is unambiguous."""
    if not task_id or not operation:
        raise ValueError("task_id and operation are required")
    payload = json.dumps(["callisto-echo", task_id, operation], separators=(",", ":"))
    return hashlib.sha256(payload.encode()).hexdigest()


def backoff_seconds(retry_count: int, retry_after: float | None = None) -> float:
    """Exponential backoff; a provider's retry_after is never shortened."""
    return max(retry_after or 0.0, min(float(2**retry_count), MAX_BACKOFF_SECONDS))


@dataclass(frozen=True, slots=True)
class RetryState:
    task_id: str
    operation: str
    status: RetryStatus = RetryStatus.NOT_ATTEMPTED
    retry_count: int = 0
    max_retries: int = 2
    last_retry_reason: str | None = None
    idempotency_key: str | None = None
    retry_not_before: datetime | None = None

    def __post_init__(self) -> None:
        if not self.task_id or len(self.task_id) > MAX_TASK_ID_LENGTH:
            raise ValueError("task_id is required and must be at most 128 characters")
        if not self.operation or len(self.operation) > 128:
            raise ValueError("operation is required and must be at most 128 characters")
        if self.retry_count < 0 or self.max_retries < 0 or self.retry_count > self.max_retries:
            raise ValueError("retry_count must be between zero and max_retries")
        expected = stable_idempotency_key(self.task_id, self.operation)
        if self.idempotency_key is None:
            object.__setattr__(self, "idempotency_key", expected)
        elif self.idempotency_key != expected:
            raise ValueError("idempotency_key does not match task_id and operation")

    @property
    def can_retry(self) -> bool:
        """True when a manual or automatic retry is allowed (subject to backoff)."""
        return self.status == RetryStatus.RETRYABLE_FAILURE and self.retry_count < self.max_retries

    def begin(self, *, now: datetime | None = None) -> RetryState:
        """Start the first attempt or a (manual/automatic) retry."""
        if self.status not in {RetryStatus.NOT_ATTEMPTED, RetryStatus.RETRYABLE_FAILURE}:
            raise ValueError("task_state_not_retryable")
        is_retry = self.status == RetryStatus.RETRYABLE_FAILURE
        if is_retry and not self.can_retry:
            raise ValueError("retry_limit_reached")
        if self.retry_not_before and (now or datetime.now(UTC)) < self.retry_not_before:
            raise ValueError("retry_backoff_active")
        return replace(
            self,
            status=RetryStatus.IN_PROGRESS,
            retry_count=self.retry_count + int(is_retry),
            retry_not_before=None,
        )

    def fail(
        self,
        reason: str,
        *,
        retryable: bool,
        retry_after_seconds: float | None = None,
        now: datetime | None = None,
    ) -> RetryState:
        self._require(RetryStatus.IN_PROGRESS)
        reason = self._reason(reason)
        if not retryable or self.retry_count >= self.max_retries:
            return replace(self, status=RetryStatus.TERMINAL_FAILURE, last_retry_reason=reason)
        delay = backoff_seconds(self.retry_count, retry_after_seconds)
        return replace(
            self,
            status=RetryStatus.RETRYABLE_FAILURE,
            last_retry_reason=reason,
            retry_not_before=(now or datetime.now(UTC)) + timedelta(seconds=delay),
        )

    def mark_uncertain(self, reason: str) -> RetryState:
        """Use after a side-effect timeout, or to recover IN_PROGRESS after a crash."""
        self._require(RetryStatus.IN_PROGRESS)
        return replace(self, status=RetryStatus.UNCERTAIN, last_retry_reason=self._reason(reason))

    def reconcile(self, result: Reconciliation) -> RetryState:
        self._require(RetryStatus.UNCERTAIN)
        if result is Reconciliation.APPLIED:
            return replace(self, status=RetryStatus.COMPLETED)
        if result is Reconciliation.NOT_APPLIED:
            status = (
                RetryStatus.RETRYABLE_FAILURE
                if self.retry_count < self.max_retries
                else RetryStatus.TERMINAL_FAILURE
            )
            return replace(self, status=status)
        return self

    def complete(self) -> RetryState:
        self._require(RetryStatus.IN_PROGRESS)
        return replace(self, status=RetryStatus.COMPLETED)

    def _require(self, status: RetryStatus) -> None:
        if self.status != status:
            raise ValueError(f"task_not_{status.value.lower()}")

    @staticmethod
    def _reason(reason: str) -> str:
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("retry_reason_required")
        return reason[:128]
