"""One gateway for every Google service: grant, scopes, refresh, quota, usage.

The repository has no Google configuration, so no service is configured by default and no
endpoint or scope string exists here. A deployment supplies them from official Google
documentation (``source_ref``) together with an adapter. Token refresh is done by
``CentralAuthManager`` using the refresher registered for ``provider_id``; quotas are the
CM6 limits configured for that provider and operation.
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Protocol

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.cims.auth.manager import AccessContext, CentralAuthManager
from app.cims.auth.types import CredentialError, Environment, Secret
from app.cims.compat.errors import CanonicalError, ErrorMapper, canonical
from app.cims.foundation.domain import GatewayResult, RouteType, TransportOutcome
from app.cims.foundation.gateway import IntegrationGateway
from app.cims.foundation.ports import AuthorizationPort, RateLimitPort
from app.cims.usage.ledger import record_gateway_result
from app.shared_types.failures import FailureClass as F

logger = logging.getLogger("callisto.cims.google")


@dataclass(frozen=True, slots=True)
class GoogleOperation:
    required_scopes: tuple[str, ...]
    side_effecting: bool


@dataclass(frozen=True, slots=True)
class GoogleServiceConfig:
    service: str
    provider_id: str
    operations: Mapping[str, GoogleOperation]
    source_ref: str  # where the scopes and endpoints were verified
    enabled: bool = False
    timeout_seconds: float = 30.0


@dataclass(frozen=True, slots=True)
class GoogleReply:
    status: TransportOutcome
    data: dict[str, Any] = field(default_factory=dict, repr=False)
    provider_reference: str | None = None
    http_status: int | None = None
    provider_error_code: str | None = None
    retry_after_seconds: float | None = None


class GoogleAdapter(Protocol):
    async def call(
        self,
        *,
        operation_id: str,
        payload: dict[str, Any],
        access_token: Secret,
        idempotency_key: str | None,
    ) -> GoogleReply: ...


@dataclass(frozen=True, slots=True)
class GoogleResult:
    status: TransportOutcome
    correlation_id: str
    data: dict[str, Any] = field(default_factory=dict, repr=False)
    provider_reference: str | None = None
    retry_after_seconds: float | None = None
    error: CanonicalError | None = None
    reason: str | None = None


class _BoundAdapter:
    route_type = RouteType.API

    def __init__(
        self, adapter: GoogleAdapter, provider_id: str, token: Secret, timeout: float
    ) -> None:
        self._adapter, self._provider_id, self._token = adapter, provider_id, token
        self._timeout = timeout

    async def invoke(
        self,
        *,
        operation_id: str,
        payload: dict[str, Any],
        idempotency_key: str | None,
        correlation_id: str,
    ) -> GatewayResult:
        # A timeout is raised to IntegrationGateway: UNCERTAIN for a side effect.
        reply = await asyncio.wait_for(
            self._adapter.call(
                operation_id=operation_id,
                payload=payload,
                access_token=self._token,
                idempotency_key=idempotency_key,
            ),
            self._timeout,
        )
        data: dict[str, Any] = {"body": reply.data}
        if reply.http_status is not None:
            data["http_status"] = reply.http_status
        if reply.provider_error_code is not None:
            data["provider_error_code"] = reply.provider_error_code
        return GatewayResult(
            reply.status,
            self._provider_id,
            operation_id,
            self.route_type,
            correlation_id,
            data=data,
            provider_reference=reply.provider_reference,
            retry_after_seconds=reply.retry_after_seconds,
        )


class GoogleGateway:
    def __init__(
        self,
        *,
        sessions: async_sessionmaker[AsyncSession],
        auth: CentralAuthManager,
        configs: tuple[GoogleServiceConfig, ...] = (),
        adapters: Mapping[str, GoogleAdapter] | None = None,
        authorization: AuthorizationPort | None = None,
        rate_limits: RateLimitPort | None = None,
        errors: ErrorMapper | None = None,
    ) -> None:
        self._sessions, self._auth = sessions, auth
        self._configs = {c.service: c for c in configs}
        self._adapters = dict(adapters or {})
        self._authorization, self._rate_limits = authorization, rate_limits
        self._errors = errors or ErrorMapper()

    async def call(
        self,
        *,
        service: str,
        operation_id: str,
        subject_id: str,
        payload: dict[str, Any],
        correlation_id: str,
        idempotency_key: str | None = None,
        environment: Environment = Environment.SANDBOX,
    ) -> GoogleResult:
        config, adapter = self._configs.get(service), self._adapters.get(service)
        if config is None or adapter is None or not config.enabled or not config.source_ref:
            return self._reject(correlation_id, "service_not_configured", F.DEPENDENCY_UNAVAILABLE)
        operation = config.operations.get(operation_id)
        if operation is None or not operation.required_scopes:
            return self._reject(correlation_id, "operation_not_verified", F.POLICY)
        if operation.side_effecting and not idempotency_key:
            return self._reject(correlation_id, "idempotency_key_required", F.INVALID_REQUEST)
        try:
            token = await self._auth.oauth_access_token(
                AccessContext(
                    config.provider_id, operation_id, subject_id, correlation_id, environment
                ),
                operation.required_scopes,
            )
        except CredentialError as exc:
            return self._reject(correlation_id, exc.reason, exc.failure_class)
        bound = _BoundAdapter(adapter, config.provider_id, token, config.timeout_seconds)
        gateway = IntegrationGateway(
            {(config.provider_id, RouteType.API): bound},
            authorization=self._authorization,
            rate_limits=self._rate_limits,
        )
        try:
            result = await gateway.invoke(
                provider_id=config.provider_id,
                operation_id=operation_id,
                route_type=RouteType.API,
                payload=payload,
                correlation_id=correlation_id,
                subject_id=subject_id,
                idempotency_key=idempotency_key,
                side_effecting=operation.side_effecting,
            )
        except PermissionError:
            return self._reject(correlation_id, "not_permitted", F.AUTHORIZATION)
        if result.data.get("reason") is None:  # a rate-limit denial made no provider call
            await self._record(result)
        return GoogleResult(
            result.status,
            correlation_id,
            data=result.data.get("body", {}),
            provider_reference=result.provider_reference,
            retry_after_seconds=result.retry_after_seconds,
            error=self._errors.map(result, side_effecting=operation.side_effecting),
            reason=result.data.get("error_type") or result.data.get("reason"),
        )

    async def _record(self, result: GatewayResult) -> None:
        try:
            async with self._sessions.begin() as session:
                await record_gateway_result(
                    session,
                    result,
                    event_id=f"google:{uuid.uuid4()}",
                    service_category="google",
                    occurred_at=datetime.now(UTC),
                )
        except Exception as exc:
            logger.error("google usage not recorded: %s", type(exc).__name__)

    @staticmethod
    def _reject(correlation_id: str, reason: str, failure: F) -> GoogleResult:
        return GoogleResult(
            TransportOutcome.REJECTED,
            correlation_id,
            error=canonical(failure),
            reason=reason,
        )
