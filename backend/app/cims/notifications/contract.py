"""Provider-facing notification contract. SREM owns lifecycle, tokens, retry and fallback."""

from __future__ import annotations

from dataclasses import dataclass, field

from app.cims.auth.types import Secret
from app.cims.compat.errors import CanonicalError
from app.cims.foundation.domain import TransportOutcome


@dataclass(frozen=True, slots=True)
class NotificationDispatch:
    """Content and recipient exactly as SREM supplies them. CIMS stores neither."""

    dispatch_id: str
    notification_ref: str
    device_token: Secret
    correlation_id: str
    subject_id: str
    title: str | None = None
    body: str | None = None
    data: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        for name in ("dispatch_id", "notification_ref", "correlation_id", "subject_id"):
            value = getattr(self, name)
            if not value or len(value) > 128 or not value.isprintable():
                raise ValueError(f"invalid {name}")


@dataclass(frozen=True, slots=True)
class NotificationDispatchResult:
    """``accepted`` means the provider took the message, never that a device received it."""

    dispatch_id: str
    notification_ref: str
    outcome: TransportOutcome
    provider_id: str
    provider_message_ref: str | None = None
    provider_correlation_ref: str | None = None
    retry_after_seconds: float | None = None
    error: CanonicalError | None = None
    provider_error_code: str | None = None
    reason: str | None = None
    provider_attempts: int = 0

    @property
    def delivery_confirmed(self) -> bool:
        return False
