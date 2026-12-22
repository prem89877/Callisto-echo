"""SREM-facing FCM dispatch built only from shared CIMS components.

Routing/health/legal (registry), AASF, CM2 credentials, PostgreSQL rate limits, Integration
Gateway, CM8 errors and CM10 usage. Only bounded provider-call retries happen here.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import random
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.cims.auth.manager import AccessContext, CentralAuthManager
from app.cims.auth.types import CredentialError
from app.cims.compat.contracts import CompatibilityReport, CompatibilityState
from app.cims.compat.errors import CanonicalError, ErrorMapper, canonical
from app.cims.compat.store import CompatibilityStore
from app.cims.foundation.domain import (
    DecisionOutcome,
    GatewayResult,
    RouteType,
    TransportOutcome,
)
from app.cims.foundation.gateway import IntegrationGateway
from app.cims.foundation.ports import AuthorizationPort, RateLimitPort
from app.cims.foundation.registry import ProviderRegistryRepository, ProviderRow, RouteRow
from app.cims.foundation.routing import OperationRouter
from app.cims.foundation.service import RoutingService
from app.cims.notifications import fcm
from app.cims.notifications.contract import NotificationDispatch, NotificationDispatchResult
from app.cims.usage.ledger import record_gateway_result
from app.shared_types.failures import FailureClass as F

logger = logging.getLogger("callisto.cims.notifications")


@dataclass(frozen=True, slots=True)
class CallRetryPolicy:
    """Retries only calls FCM certainly did not accept."""

    max_attempts: int = 2
    backoff_seconds: float = 1.0
    max_inline_wait_seconds: float = 5.0

    def __post_init__(self) -> None:
        if not 1 <= self.max_attempts <= 3:
            raise ValueError("max_attempts must be between 1 and 3")

    def delay(self, result: GatewayResult, attempt: int) -> float | None:
        code = result.data.get("provider_error_code")
        not_accepted = (result.status == TransportOutcome.FAILED and code == "NOT_SENT") or (
            result.status == TransportOutcome.REJECTED and code == "UNAVAILABLE"
        )
        if not not_accepted or attempt >= self.max_attempts:
            return None
        wait = result.retry_after_seconds
        if wait is None:
            wait = self.backoff_seconds * 2 ** (attempt - 1) * random.uniform(0.5, 1.0)
        return wait if wait <= self.max_inline_wait_seconds else None


class FcmNotificationGateway:
    def __init__(
        self,
        *,
        config: fcm.FcmConfig,
        sessions: async_sessionmaker[AsyncSession],
        auth: CentralAuthManager,
        tokens: fcm.ServiceAccountTokenSource,
        authorization: AuthorizationPort | None = None,
        rate_limits: RateLimitPort | None = None,
        retry: CallRetryPolicy | None = None,
        adapter_factory: Callable[..., fcm.FcmAdapter] = fcm.FcmAdapter,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self._config, self._sessions, self._auth, self._tokens = config, sessions, auth, tokens
        self._authorization, self._rate_limits = authorization, rate_limits
        self._retry, self._factory, self._sleep = retry or CallRetryPolicy(), adapter_factory, sleep
        self._errors = ErrorMapper()
        fcm.register_errors(self._errors)

    async def dispatch(self, request: NotificationDispatch) -> NotificationDispatchResult:
        def stop(
            reason: str,
            failure: F,
            outcome: TransportOutcome = TransportOutcome.REJECTED,
            retry_after: float | None = None,
        ) -> NotificationDispatchResult:
            """No provider call was made."""
            return NotificationDispatchResult(
                request.dispatch_id,
                request.notification_ref,
                outcome,
                fcm.PROVIDER_ID,
                retry_after_seconds=retry_after,
                error=canonical(failure),
                reason=reason,
            )

        config = self._config
        if not config.ready:
            return stop("provider_not_configured", F.DEPENDENCY_UNAVAILABLE)
        if self._authorization is None or self._rate_limits is None:
            return stop("ports_not_wired", F.POLICY)
        try:
            message = fcm.build_message(
                request.device_token, request.title, request.body, request.data
            )
        except fcm.PayloadRejected as exc:
            return stop(str(exc), F.INVALID_REQUEST)

        async with self._sessions() as session:
            decision = await RoutingService(
                ProviderRegistryRepository(session),
                OperationRouter(),
                self._authorization,
                self._rate_limits,
            ).decide_and_record(
                fcm.OPERATION_ID,
                subject_id=request.subject_id,
                correlation_id=request.correlation_id,
            )
            await session.commit()
        if (
            decision.outcome != DecisionOutcome.SELECTED
            or decision.provider_id != fcm.PROVIDER_ID
            or decision.route_type != RouteType.API
        ):
            reasons = {
                r for c in decision.rejected_candidates for r in c["reason_codes"].split(",")
            }
            if reasons == {"RATE_LIMIT_UNAVAILABLE"}:
                return stop("rate_limit_unavailable", F.RATE_LIMIT)
            return stop("route_not_permitted", F.POLICY)

        assert config.project_id is not None
        try:
            credential = await self._auth.platform_secret(
                AccessContext(
                    fcm.PROVIDER_ID,
                    fcm.OPERATION_ID,
                    request.subject_id,
                    request.correlation_id,
                    config.environment,
                ),
                auth_type=fcm.AUTH_TYPE,
            )
            token = await self._tokens.token(credential, config.project_id)
        except CredentialError as exc:
            outcome = (
                TransportOutcome.FAILED
                if exc.failure_class == F.DEPENDENCY_UNAVAILABLE
                else TransportOutcome.REJECTED
            )
            return stop(exc.reason, exc.failure_class, outcome, exc.retry_after_seconds)

        gateway = IntegrationGateway(
            {(fcm.PROVIDER_ID, RouteType.API): self._factory(config, token)},
            authorization=self._authorization,
            rate_limits=self._rate_limits,
        )
        attempt = 0
        while True:
            try:
                result = await gateway.invoke(
                    provider_id=fcm.PROVIDER_ID,
                    operation_id=fcm.OPERATION_ID,
                    route_type=RouteType.API,
                    payload={"message": message},
                    correlation_id=request.correlation_id,
                    subject_id=request.subject_id,
                    idempotency_key=request.dispatch_id,
                    side_effecting=True,
                )
            except PermissionError:
                if attempt:
                    break  # keep the real outcome of the earlier provider call
                return stop("not_permitted", F.AUTHORIZATION)
            if result.data.get("reason") is not None:  # limiter denial: no provider call
                if attempt:
                    break
                return stop("rate_limited", F.RATE_LIMIT, retry_after=result.retry_after_seconds)
            attempt += 1
            last = result
            await self._record(request, result)
            delay = self._retry.delay(result, attempt)
            if delay is None:
                break
            await self._sleep(delay)

        error: CanonicalError | None = self._errors.map(last, side_effecting=True)
        return NotificationDispatchResult(
            request.dispatch_id,
            request.notification_ref,
            last.status,
            fcm.PROVIDER_ID,
            provider_message_ref=last.provider_reference,
            retry_after_seconds=last.retry_after_seconds,
            error=error,
            provider_error_code=last.data.get("provider_error_code"),
            reason=last.data.get("error_type"),
            provider_attempts=attempt,
        )

    async def _record(self, request: NotificationDispatch, result: GatewayResult) -> None:
        """Usage and health bookkeeping must never change the reported provider outcome."""
        try:
            async with self._sessions() as session:
                reference = result.provider_reference
                if reference and len(reference) > 128:  # ledger column limit
                    reference = "sha256:" + hashlib.sha256(reference.encode()).hexdigest()
                await record_gateway_result(
                    session,
                    replace(result, provider_reference=reference),
                    event_id=str(uuid.uuid4()),
                    service_category="notification",
                    occurred_at=datetime.now(UTC),
                    unit="message",
                    dispatch_id=request.dispatch_id,
                )
                if result.data.get("error_type") == "InvalidResponse":
                    await CompatibilityStore(session).observe(
                        (fcm.PROVIDER_ID, fcm.OPERATION_ID, RouteType.API),
                        CompatibilityReport(CompatibilityState.UNSAFE),
                        correlation_id=request.correlation_id,
                    )
                await session.commit()
        except Exception as exc:
            logger.warning("notification bookkeeping failed: %s", type(exc).__name__)

    async def health(self) -> dict[str, object]:
        """Operational view from the shared Integration Health records; no secrets."""
        async with self._sessions() as session:
            provider = await session.get(ProviderRow, fcm.PROVIDER_ID)
            route = await session.scalar(
                select(RouteRow).where(
                    RouteRow.provider_id == fcm.PROVIDER_ID,
                    RouteRow.operation_id == fcm.OPERATION_ID,
                    RouteRow.route_type == RouteType.API.value,
                )
            )
            state = await CompatibilityStore(session).state(
                (fcm.PROVIDER_ID, fcm.OPERATION_ID, RouteType.API)
            )
        return {
            "configured": self._config.ready,
            "environment": self._config.environment.value,
            "provider_status": provider.status if provider else None,
            "route_healthy": bool(route and route.healthy),
            "compatibility": state.value,
        }
