"""Narrow ports for owners outside CIMS. None is wired here; callers must fail closed."""

from __future__ import annotations

from typing import Any, Protocol

from app.cims.foundation.rate_limit import Reservation


class AuthorizationPort(Protocol):
    """AASF: final authorization."""

    async def authorize(
        self, *, provider_id: str, operation_id: str, subject_id: str | None, correlation_id: str
    ) -> bool: ...


class ReconciliationPort(Protocol):
    """WORE: orchestrates reconciliation of external state after a side effect."""

    async def reconcile(
        self, *, provider_id: str, operation_id: str, idempotency_key: str, correlation_id: str
    ) -> str: ...


class BrowserEvidencePort(Protocol):
    """NEIA: structured inspection evidence for a Browser route."""

    async def inspect(
        self, *, provider_id: str, operation_id: str, correlation_id: str
    ) -> dict[str, Any]: ...


class BrowserRuntimePort(Protocol):
    """BREM: Browser runtime availability. CIMS does not run a Browser runtime."""

    async def is_available(self, *, correlation_id: str) -> bool: ...


class BrowserPolicyPort(Protocol):
    """CM12: True only for a reviewed, evidence-backed permission."""

    async def permitted(self, provider_id: str, operation_id: str) -> bool: ...


class RateLimitPort(Protocol):
    async def available(self, provider_id: str, operation_id: str) -> bool: ...

    async def reserve(self, provider_id: str, operation_id: str) -> Reservation: ...

    async def release(self, lease_id: str, *, succeeded: bool = False) -> None: ...

    async def penalize(
        self, provider_id: str, operation_id: str, retry_after_seconds: float | None = None
    ) -> float: ...
