"""Thin integration gateway. Workflow lifecycle and final authorization remain external owners."""

from __future__ import annotations

from typing import Any, Protocol

from app.cims.foundation.domain import GatewayResult, RouteType, TransportOutcome
from app.cims.foundation.ports import AuthorizationPort, RateLimitPort


class ProviderAdapter(Protocol):
    """Contract for both provider API and Native Browser invocation adapters."""

    route_type: RouteType

    async def invoke(
        self,
        *,
        operation_id: str,
        payload: dict[str, Any],
        idempotency_key: str | None,
        correlation_id: str,
    ) -> GatewayResult: ...


class IntegrationGateway:
    def __init__(
        self,
        adapters: dict[tuple[str, RouteType], ProviderAdapter],
        authorization: AuthorizationPort | None = None,
        rate_limits: RateLimitPort | None = None,
    ) -> None:
        self._rate_limits = rate_limits
        self._adapters = adapters
        self._authorization = authorization

    async def invoke(
        self,
        *,
        provider_id: str,
        operation_id: str,
        route_type: RouteType,
        payload: dict[str, Any],
        correlation_id: str,
        subject_id: str | None = None,
        idempotency_key: str | None = None,
        side_effecting: bool = False,
    ) -> GatewayResult:
        if self._authorization is None:
            raise PermissionError("AASF authorization port is not wired; execution denied")
        allowed = await self._authorization.authorize(
            provider_id=provider_id,
            operation_id=operation_id,
            subject_id=subject_id,
            correlation_id=correlation_id,
        )
        if allowed is not True:
            raise PermissionError("AASF denied integration operation")
        if side_effecting and not idempotency_key:
            raise ValueError("side-effecting operations require an idempotency key")
        adapter = self._adapters.get((provider_id, route_type))
        if adapter is None or adapter.route_type != route_type:
            raise LookupError("No adapter registered for provider+route")
        if self._rate_limits is None:
            raise PermissionError("rate-limit port is not wired; execution denied")
        if not await self._rate_limits.acquire(provider_id, operation_id):
            return GatewayResult(
                TransportOutcome.REJECTED,
                provider_id,
                operation_id,
                route_type,
                correlation_id,
                data={"error_type": "RateLimited"},
            )
        try:
            result = await adapter.invoke(
                operation_id=operation_id,
                payload=payload,
                idempotency_key=idempotency_key,
                correlation_id=correlation_id,
            )
        except Exception as exc:
            # A side effect may have happened before the error: WORE must reconcile first.
            # Only the exception type is kept; messages may carry secrets.
            return GatewayResult(
                TransportOutcome.UNCERTAIN if side_effecting else TransportOutcome.FAILED,
                provider_id,
                operation_id,
                route_type,
                correlation_id,
                data={"error_type": type(exc).__name__},
            )
        if not isinstance(result, GatewayResult) or not isinstance(result.status, TransportOutcome):
            raise TypeError("provider adapter returned an invalid normalized result")
        if (
            result.provider_id != provider_id
            or result.operation_id != operation_id
            or result.route_type != route_type
            or result.correlation_id != correlation_id
        ):
            raise ValueError("provider adapter response identity does not match invocation")
        if result.retry_after_seconds is not None and result.retry_after_seconds < 0:
            raise ValueError("provider adapter returned invalid retry-after metadata")
        return result
