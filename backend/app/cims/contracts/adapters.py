"""Fail-closed wrappers around ports owned by other modules.

Only a literal ``True`` allows. A missing port, timeout or error denies. Nothing here decides
authorization, retries a workflow or runs a browser.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable
from dataclasses import dataclass
from typing import Any

from app.cims.compat.errors import CanonicalError, ErrorMapper
from app.cims.foundation.domain import GatewayResult, TransportOutcome

logger = logging.getLogger("callisto.cims.contracts")


async def _guard(call: Awaitable[Any], timeout: float, name: str) -> Any:
    try:
        return await asyncio.wait_for(call, timeout)
    except Exception as exc:  # CancelledError is not caught
        logger.warning("contract %s failed: %s", name, type(exc).__name__)
        return None


def _text(*values: object) -> bool:
    return all(isinstance(v, str) and v.strip() for v in values)


class GuardedAuthorization:
    """``AuthorizationPort`` over the AASF adapter."""

    def __init__(self, inner: Any | None, *, timeout: float = 5.0) -> None:
        self._inner, self._timeout = inner, timeout

    async def authorize(
        self, *, provider_id: str, operation_id: str, subject_id: str | None, correlation_id: str
    ) -> bool:
        if self._inner is None or not _text(provider_id, operation_id, subject_id, correlation_id):
            return False
        call = self._inner.authorize(
            provider_id=provider_id,
            operation_id=operation_id,
            subject_id=subject_id,
            correlation_id=correlation_id,
        )
        return await _guard(call, self._timeout, "aasf.authorize") is True


class GuardedAdminAccess:
    def __init__(self, inner: Any | None, *, timeout: float = 5.0) -> None:
        self._inner, self._timeout = inner, timeout

    async def allowed(self, *, actor_id: str, action: str) -> bool:
        if self._inner is None or not _text(actor_id, action):
            return False
        call = self._inner.allowed(actor_id=actor_id, action=action)
        return await _guard(call, self._timeout, "aasf.admin_access") is True


class GuardedModelSecurity:
    def __init__(self, inner: Any | None, *, timeout: float = 5.0) -> None:
        self._inner, self._timeout = inner, timeout

    async def model_approved(self, *, provider_id: str, model_id: str, version: str) -> bool:
        if self._inner is None or not _text(provider_id, model_id, version):
            return False
        call = self._inner.model_approved(
            provider_id=provider_id, model_id=model_id, version=version
        )
        return await _guard(call, self._timeout, "aisl.model_approved") is True


class GuardedBrowserRuntime:
    def __init__(self, inner: Any | None, *, timeout: float = 3.0) -> None:
        self._inner, self._timeout = inner, timeout

    async def is_available(self, *, correlation_id: str) -> bool:
        if self._inner is None:
            return False
        call = self._inner.is_available(correlation_id=correlation_id)
        return await _guard(call, self._timeout, "brem.available") is True


class GuardedBrowserEvidence:
    """Accepts NEIA evidence only if it names this exact provider, operation and request."""

    def __init__(self, inner: Any | None, *, timeout: float = 15.0) -> None:
        self._inner, self._timeout = inner, timeout

    async def inspect(
        self, *, provider_id: str, operation_id: str, correlation_id: str
    ) -> dict[str, Any]:
        """An empty dict means no usable evidence; the route must be treated as unsafe."""
        if self._inner is None:
            return {}
        expected = {
            "provider_id": provider_id,
            "operation_id": operation_id,
            "correlation_id": correlation_id,
        }
        call = self._inner.inspect(**expected)
        evidence = await _guard(call, self._timeout, "neia.inspect")
        if not isinstance(evidence, dict):
            return {}
        if any(evidence.get(k) != v for k, v in expected.items()):
            return {}
        return dict(evidence)


@dataclass(frozen=True, slots=True)
class WoreOutcome:
    """What CIMS reports to WORE. It has no workflow state and no retry decision."""

    provider_id: str
    operation_id: str
    correlation_id: str
    idempotency_key: str | None
    transport: TransportOutcome
    needs_reconciliation: bool
    error: CanonicalError | None
    provider_reference: str | None
    retry_after_seconds: float | None


def wore_outcome(
    result: GatewayResult,
    mapper: ErrorMapper,
    *,
    side_effecting: bool,
    idempotency_key: str | None = None,
) -> WoreOutcome:
    if side_effecting and not idempotency_key:
        raise ValueError("side-effecting outcomes require an idempotency key")
    error = mapper.map(result, side_effecting=side_effecting)
    uncertain = result.status == TransportOutcome.UNCERTAIN or (
        error is not None and error.failure.value == "outcome_uncertain"
    )
    # Provider acceptance of a side effect is not proof that it happened.
    needs = side_effecting and (uncertain or result.status == TransportOutcome.ACCEPTED)
    return WoreOutcome(
        result.provider_id,
        result.operation_id,
        result.correlation_id,
        idempotency_key,
        result.status,
        needs,
        error,
        result.provider_reference,
        result.retry_after_seconds,
    )
