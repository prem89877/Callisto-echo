"""Map real dependency errors to a FailureClass and a recovery behaviour."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from app.reliability.retry import FailureClass as F


class FailureKind(StrEnum):
    LLM_OUTAGE = "llm_outage"
    TIMEOUT = "timeout"
    RATE_LIMIT = "rate_limit"
    MALFORMED_OUTPUT = "malformed_output"
    SEARCH = "search"
    BROWSER = "browser"
    DATABASE = "database"
    PAYMENT_PROVIDER = "payment_provider"
    BOOKING_PROVIDER = "booking_provider"
    NETWORK = "network"
    PARTIAL_COMPLETION = "partial_completion"
    INVALID_REQUEST = "invalid_request"
    AUTHORIZATION = "authorization"
    POLICY = "policy"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class FailurePlan:
    failure_class: F
    recovery: str


_BEFORE = {
    FailureKind.LLM_OUTAGE: (F.DEPENDENCY_UNAVAILABLE, "bounded_retry_or_approved_fallback"),
    FailureKind.TIMEOUT: (F.TIMEOUT_BEFORE_DISPATCH, "bounded_retry"),
    FailureKind.RATE_LIMIT: (F.RATE_LIMIT, "retry_after_backoff"),
    FailureKind.MALFORMED_OUTPUT: (F.INVALID_RESPONSE, "reject_output"),
    FailureKind.SEARCH: (F.DEPENDENCY_UNAVAILABLE, "bounded_retry_report_unknown"),
    FailureKind.BROWSER: (F.TRANSIENT, "new_session_and_revalidate"),
    FailureKind.DATABASE: (F.DEPENDENCY_UNAVAILABLE, "do_not_dispatch_without_durable_state"),
    FailureKind.PAYMENT_PROVIDER: (F.DEPENDENCY_UNAVAILABLE, "bounded_retry"),
    FailureKind.BOOKING_PROVIDER: (F.DEPENDENCY_UNAVAILABLE, "bounded_retry"),
    FailureKind.NETWORK: (F.TRANSIENT, "bounded_retry"),
    FailureKind.PARTIAL_COMPLETION: (F.OUTCOME_UNCERTAIN, "reconcile_each_step"),
    FailureKind.INVALID_REQUEST: (F.INVALID_REQUEST, "fix_input"),
    FailureKind.AUTHORIZATION: (F.AUTHORIZATION, "ask_aasf_or_user"),
    FailureKind.POLICY: (F.POLICY, "stop"),
    FailureKind.UNKNOWN: (F.PERMANENT, "manual_review"),
}
# Provider refused the request, so no side effect happened even after dispatch.
_REFUSED = frozenset(
    {
        FailureKind.RATE_LIMIT,
        FailureKind.INVALID_REQUEST,
        FailureKind.AUTHORIZATION,
        FailureKind.POLICY,
    }
)


def classify_failure(kind: FailureKind, *, dispatched: bool, side_effect: bool) -> FailurePlan:
    if dispatched and side_effect and kind not in _REFUSED:
        return FailurePlan(F.OUTCOME_UNCERTAIN, "reconcile_before_retry")
    return FailurePlan(*_BEFORE[kind])
