"""Thin integration gateway. Workflow lifecycle and final authorization remain external owners."""

from __future__ import annotations

import logging
import math
from typing import Any, Protocol

from app.cims.foundation.domain import GatewayResult, RouteType, TransportOutcome
from app.cims.foundation.ports import AuthorizationPort, BrowserPolicyPort, RateLimitPort

logger = logging.getLogger("callisto.cims.gateway")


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
        browser_policy: BrowserPolicyPort | None = None,
    ) -> None:
        self._browser_policy = browser_policy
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
        if route_type == RouteType.BROWSER and (
            self._browser_policy is None
            or await self._browser_policy.permitted(provider_id, operation_id) is not True
        ):
            raise PermissionError("Browser automation is not permitted for this operation")
        if side_effecting and not idempotency_key:
            raise ValueError("side-effecting operations require an idempotency key")
        adapter = self._adapters.get((provider_id, route_type))
        if adapter is None or adapter.route_type != route_type:
            raise LookupError("No adapter registered for provider+route")
        if self._rate_limits is None:
            raise PermissionError("rate-limit port is not wired; execution denied")
        reservation = await self._rate_limits.reserve(provider_id, operation_id)
        if not reservation.allowed:
            return GatewayResult(
                TransportOutcome.REJECTED,
                provider_id,
                operation_id,
                route_type,
                correlation_id,
                data={"error_type": "RateLimited", "reason": reservation.reason},
                retry_after_seconds=reservation.retry_after_seconds,
            )
        succeeded = False
        try:
            result = await adapter.invoke(
                operation_id=operation_id,
                payload=payload,
                idempotency_key=idempotency_key,
                correlation_id=correlation_id,
            )
            succeeded = (
                isinstance(result, GatewayResult) and result.status == TransportOutcome.ACCEPTED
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
        finally:
            if reservation.lease_id:
                await self._release(reservation.lease_id, succeeded)
        problem = self._result_problem(
            result, provider_id, operation_id, route_type, correlation_id
        )
        if problem is not None:
            if not side_effecting:
                raise problem
            # The provider was called: a bad reply must not look like "nothing happened".
            return GatewayResult(
                TransportOutcome.UNCERTAIN,
                provider_id,
                operation_id,
                route_type,
                correlation_id,
                data={"error_type": "InvalidResponse"},
            )
        if result.status != TransportOutcome.ACCEPTED and (
            result.retry_after_seconds is not None or result.data.get("error_type") == "RateLimited"
        ):
            try:
                await self._rate_limits.penalize(
                    provider_id, operation_id, result.retry_after_seconds
                )
            except Exception as exc:
                logger.warning("rate limit penalty failed: %s", type(exc).__name__)
        return result

    @staticmethod
    def _result_problem(
        result: object,
        provider_id: str,
        operation_id: str,
        route_type: RouteType,
        correlation_id: str,
    ) -> Exception | None:
        if not isinstance(result, GatewayResult) or not isinstance(result.status, TransportOutcome):
            return TypeError("provider adapter returned an invalid normalized result")
        if (
            result.provider_id != provider_id
            or result.operation_id != operation_id
            or result.route_type != route_type
            or result.correlation_id != correlation_id
        ):
            return ValueError("provider adapter response identity does not match invocation")
        # Checked here so a malformed reply cannot fail later, after the provider was called.
        retry_after = result.retry_after_seconds
        if retry_after is not None and (
            not isinstance(retry_after, int | float)
            or not math.isfinite(retry_after)
            or retry_after < 0
        ):
            return ValueError("provider adapter returned invalid retry-after metadata")
        if not isinstance(result.data, dict):
            return TypeError("provider adapter returned invalid result data")
        return None

    async def _release(self, lease_id: str, succeeded: bool) -> None:
        """A release failure must not hide the provider outcome; the lease expires anyway."""
        assert self._rate_limits is not None
        try:
            await self._rate_limits.release(lease_id, succeeded=succeeded)
        except Exception as exc:
            logger.warning("rate limit lease release failed: %s", type(exc).__name__)
