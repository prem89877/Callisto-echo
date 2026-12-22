"""Credential categories (CM2), safe secret wrapper and canonical errors (CM8)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import NoReturn

from app.security.redaction import REDACTED
from app.shared_types.failures import FailureClass


class CredentialCategory(StrEnum):
    PLATFORM = "platform_credentials"
    OAUTH = "user_oauth_grants"
    BROWSER = "user_browser_sessions"


class CredentialStatus(StrEnum):
    ACTIVE = "active"
    REVOKED = "revoked"
    REAUTH_REQUIRED = "reauth_required"


class Environment(StrEnum):
    SANDBOX = "sandbox"
    PRODUCTION = "production"


class Secret:
    """Holds a secret; only ``reveal()`` returns it. Printing and pickling never do."""

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        if not isinstance(value, str) or not value:
            raise ValueError("secret value is required")
        self._value = value

    def reveal(self) -> str:
        return self._value

    def __repr__(self) -> str:
        return f"Secret({REDACTED})"

    __str__ = __repr__

    def __format__(self, _: str) -> str:
        return repr(self)

    def __reduce__(self) -> NoReturn:
        raise TypeError("Secret cannot be serialized")


class CredentialError(Exception):
    """Carries only a reason code and a canonical failure class, never provider text."""

    def __init__(
        self,
        reason: str,
        failure_class: FailureClass = FailureClass.AUTHORIZATION,
        retry_after_seconds: float | None = None,
    ) -> None:
        super().__init__(reason)
        self.reason = reason
        self.failure_class = failure_class
        self.retry_after_seconds = retry_after_seconds


@dataclass(frozen=True, slots=True)
class CredentialMetadata:
    """The only credential view that is safe to serialize in API responses."""

    category: CredentialCategory
    provider_id: str
    status: CredentialStatus
    expires_at: datetime | None
    version: int
    scopes: tuple[str, ...] = ()
