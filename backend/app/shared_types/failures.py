"""Canonical platform error taxonomy (CM8). ``app.reliability.retry`` re-exports it."""

from enum import StrEnum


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
