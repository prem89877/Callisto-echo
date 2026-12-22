"""Provider error mapping onto the shared CM8 ``FailureClass``. No new taxonomy."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from app.cims.foundation.domain import GatewayResult, TransportOutcome
from app.shared_types.failures import FailureClass as F


class Severity(StrEnum):
    WARNING = "warning"
    ERROR = "error"
    CRITICAL = "critical"


@dataclass(frozen=True, slots=True)
class CanonicalError:
    failure: F
    severity: Severity
    retryable: bool
    user_action_required: bool
    user_message: str
    mapping_resolved: bool = True


_W, _E, _C = Severity.WARNING, Severity.ERROR, Severity.CRITICAL
_PROFILES: dict[F, tuple[Severity, bool, bool, str]] = {
    F.TRANSIENT: (_W, True, False, "The service had a temporary problem."),
    F.RATE_LIMIT: (_W, True, False, "The service is busy. Please try again later."),
    F.TIMEOUT_BEFORE_DISPATCH: (_W, True, False, "The request was not sent in time."),
    F.OUTCOME_UNCERTAIN: (_C, False, True, "We could not confirm the result. Please check it."),
    F.INVALID_REQUEST: (_E, False, True, "Please check the details you entered."),
    F.AUTHORIZATION: (_E, False, True, "Please reconnect or approve access."),
    F.POLICY: (_E, False, True, "This cannot be done automatically."),
    F.INVALID_RESPONSE: (_E, False, False, "The service returned an unexpected answer."),
    F.DEPENDENCY_UNAVAILABLE: (_E, True, False, "The service is unavailable right now."),
    F.PERMANENT: (_E, False, True, "This request could not be completed."),
}
_HTTP = {
    400: F.INVALID_REQUEST,
    401: F.AUTHORIZATION,
    403: F.AUTHORIZATION,
    404: F.INVALID_REQUEST,
    422: F.INVALID_REQUEST,
    429: F.RATE_LIMIT,
    500: F.TRANSIENT,
    502: F.TRANSIENT,
    503: F.DEPENDENCY_UNAVAILABLE,
    504: F.TRANSIENT,
}
# A failed side effect of any other class may still have been applied by the provider.
_NOT_APPLIED = frozenset(
    {F.RATE_LIMIT, F.TIMEOUT_BEFORE_DISPATCH, F.INVALID_REQUEST, F.AUTHORIZATION, F.POLICY}
)


def canonical(failure: F, *, resolved: bool = True) -> CanonicalError:
    return CanonicalError(failure, *_PROFILES[failure], mapping_resolved=resolved)


class ErrorMapper:
    def __init__(self) -> None:
        self._rules: dict[tuple[str, str], F] = {}

    def register(self, provider_id: str, provider_code: str, failure: F) -> None:
        """Register only codes taken from verified provider documentation."""
        if self._rules.setdefault((provider_id, provider_code), failure) != failure:
            raise ValueError("conflicting mapping for provider error code")

    def map(self, result: GatewayResult, *, side_effecting: bool) -> CanonicalError | None:
        if result.status == TransportOutcome.ACCEPTED:
            return None
        if result.status == TransportOutcome.UNCERTAIN:
            return canonical(F.OUTCOME_UNCERTAIN)
        status = result.data.get("http_status")
        failure = self._rules.get((result.provider_id, str(result.data.get("provider_error_code"))))
        if failure is None and result.data.get("error_type") == "RateLimited":
            failure = F.RATE_LIMIT
        if failure is None and isinstance(status, int):
            failure = _HTTP.get(status)
        resolved = failure is not None
        failure = failure or F.PERMANENT
        if side_effecting and result.status == TransportOutcome.FAILED:
            if failure not in _NOT_APPLIED:
                failure = F.OUTCOME_UNCERTAIN
        return canonical(failure, resolved=resolved)
