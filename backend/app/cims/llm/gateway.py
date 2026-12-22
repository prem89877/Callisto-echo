"""CM3 gateway: checks, credential, rate limit, call, normalize, record usage.

It reuses ``CentralAuthManager`` (CM2), ``IntegrationGateway`` (authorization and CM6),
``ErrorMapper`` (CM8) and the CM10 ledger. It makes one attempt, never chooses or swaps
a model, and never logs message text or keys.
"""

from __future__ import annotations

import asyncio
import logging
import re
from collections.abc import Mapping
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.cims.auth.manager import AccessContext, CentralAuthManager
from app.cims.auth.types import CredentialError, Secret
from app.cims.compat.errors import CanonicalError, ErrorMapper, canonical
from app.cims.foundation.domain import GatewayResult, RouteType, TransportOutcome
from app.cims.foundation.gateway import IntegrationGateway
from app.cims.foundation.ports import AuthorizationPort, RateLimitPort
from app.cims.foundation.registry import ProviderRegistryRepository
from app.cims.llm.registry import LlmModelRegistry, ModelLifecycle
from app.cims.llm.types import LlmProviderAdapter, LlmProviderReply, LlmRequest, LlmResponse
from app.cims.module_ports import ModelSecurityPort
from app.cims.usage.ledger import UsageInput, record_usage
from app.shared_types.failures import FailureClass as F

logger = logging.getLogger("callisto.cims.llm")

OPERATION_ID = "llm.generate"
_KEY_SHAPES = re.compile(r"(?i)(bearer\s+[\w.-]{8,}|eyJ[\w-]+\.[\w-]+\.[\w-]+|\bsk-[\w-]{8,})")


class _BoundAdapter:
    """Adapts one LLM call to the ``ProviderAdapter`` contract."""

    route_type = RouteType.API

    def __init__(self, adapter: LlmProviderAdapter, request: LlmRequest, api_key: Secret) -> None:
        self._adapter, self._request, self._key = adapter, request, api_key
        self.reply: LlmProviderReply | None = None
        self.called = False

    async def invoke(
        self,
        *,
        operation_id: str,
        payload: dict[str, Any],
        idempotency_key: str | None,
        correlation_id: str,
    ) -> GatewayResult:
        self.called = True
        request = self._request
        data: dict[str, Any] = {}
        try:
            reply = await asyncio.wait_for(
                self._adapter.generate(request, self._key), request.timeout_seconds
            )
        except TimeoutError:
            # The provider may still have processed (and billed) the request.
            reply = LlmProviderReply(TransportOutcome.UNCERTAIN)
            data["error_type"] = "Timeout"
        if reply.status == TransportOutcome.ACCEPTED and reply.text is None:
            reply = LlmProviderReply(TransportOutcome.FAILED)
            data["error_type"] = "InvalidResponse"
        self.reply = reply
        if reply.http_status is not None:
            data["http_status"] = reply.http_status
        if reply.provider_error_code is not None:
            data["provider_error_code"] = reply.provider_error_code
        return GatewayResult(
            reply.status,
            request.provider_id,
            operation_id,
            self.route_type,
            correlation_id,
            data=data,
            provider_reference=reply.provider_reference,
            retry_after_seconds=reply.retry_after_seconds,
        )


class LlmGateway:
    def __init__(
        self,
        *,
        sessions: async_sessionmaker[AsyncSession],
        auth: CentralAuthManager,
        adapters: Mapping[str, LlmProviderAdapter] | None = None,
        authorization: AuthorizationPort | None = None,
        rate_limits: RateLimitPort | None = None,
        security: ModelSecurityPort | None = None,
        errors: ErrorMapper | None = None,
    ) -> None:
        self._sessions, self._auth = sessions, auth
        self._adapters = dict(adapters or {})  # empty: no provider is verified in this repo
        self._authorization, self._rate_limits = authorization, rate_limits
        self._security = security
        self._errors = errors or ErrorMapper()

    async def generate(self, request: LlmRequest) -> LlmResponse:
        if not request.request_id or len(request.request_id) > 100:
            raise ValueError("request_id is required and at most 100 characters")
        if request.timeout_seconds <= 0 or not request.messages:
            raise ValueError("messages and a positive timeout are required")
        adapter = self._adapters.get(request.provider_id)
        if adapter is None:
            return self._reject(request, "provider_not_configured", F.DEPENDENCY_UNAVAILABLE)
        problem = await self._check_model(request)
        if problem is not None:
            return self._reject(request, *problem)
        try:
            key = await self._auth.platform_secret(
                AccessContext(
                    request.provider_id,
                    OPERATION_ID,
                    request.subject_id,
                    request.correlation_id,
                    request.environment,
                )
            )
        except CredentialError as exc:
            return self._reject(request, exc.reason, exc.failure_class)
        secret = key.reveal()
        if any(secret in m.content or _KEY_SHAPES.search(m.content) for m in request.messages):
            return self._reject(request, "credential_in_prompt", F.POLICY)

        bound = _BoundAdapter(adapter, request, key)
        gateway = IntegrationGateway(
            {(request.provider_id, RouteType.API): bound},
            authorization=self._authorization,
            rate_limits=self._rate_limits,
        )
        try:
            result = await gateway.invoke(
                provider_id=request.provider_id,
                operation_id=OPERATION_ID,
                route_type=RouteType.API,
                payload={},
                correlation_id=request.correlation_id,
                subject_id=request.subject_id,
            )
        except PermissionError:
            return self._reject(request, "not_permitted", F.AUTHORIZATION)

        error = self._error(result)
        reply = bound.reply if result.status == TransportOutcome.ACCEPTED else None
        if reply is not None and reply.text is not None and secret in reply.text:
            reply, error = None, canonical(F.INVALID_RESPONSE)
        recorded = await self._record(request, result, bound.reply) if bound.called else False
        return LlmResponse(
            result.status if error is None or reply is not None else self._failed(result.status),
            request.request_id,
            request.correlation_id,
            text=None if reply is None else reply.text,
            input_tokens=None if reply is None else reply.input_tokens,
            output_tokens=None if reply is None else reply.output_tokens,
            finish_reason=None if reply is None else reply.finish_reason,
            provider_reference=result.provider_reference,
            retry_after_seconds=result.retry_after_seconds,
            error=error,
            reason=result.data.get("error_type") or result.data.get("reason"),
            usage_recorded=recorded,
        )

    @staticmethod
    def _failed(status: TransportOutcome) -> TransportOutcome:
        return TransportOutcome.FAILED if status == TransportOutcome.ACCEPTED else status

    def _error(self, result: GatewayResult) -> CanonicalError | None:
        kind = result.data.get("error_type")
        if kind == "Timeout":
            return canonical(F.TRANSIENT)  # generation changes no state
        if kind == "InvalidResponse":
            return canonical(F.INVALID_RESPONSE)
        return self._errors.map(result, side_effecting=False)

    async def _check_model(self, request: LlmRequest) -> tuple[str, F] | None:
        key = (request.provider_id, request.model_id, request.model_version)
        async with self._sessions() as session:
            provider = await ProviderRegistryRepository(session).get_provider(request.provider_id)
            model = await LlmModelRegistry(session).get(key)
        if provider is None or provider.status != "active":
            return "provider_unavailable", F.DEPENDENCY_UNAVAILABLE
        if model is None or model.lifecycle != ModelLifecycle.AVAILABLE:
            return "model_unavailable", F.DEPENDENCY_UNAVAILABLE
        if not set(request.modalities) <= set(model.modalities):
            return "unsupported_modality", F.INVALID_REQUEST
        wanted = request.max_output_tokens
        if wanted is not None and (
            wanted <= 0 or (model.output_limit is not None and wanted > model.output_limit)
        ):
            return "output_limit", F.INVALID_REQUEST
        if self._security is None:
            return "security_approval_not_wired", F.POLICY
        approved = await self._security.model_approved(
            provider_id=key[0], model_id=key[1], version=key[2]
        )
        return None if approved is True else ("model_not_approved", F.POLICY)

    async def _record(
        self, request: LlmRequest, result: GatewayResult, reply: LlmProviderReply | None
    ) -> bool:
        """A ledger failure is reported in the response; it never hides the outcome."""
        lines: list[tuple[str, int | None]] = [("request", 1)]
        if reply is not None:
            lines += [("input_token", reply.input_tokens), ("output_token", reply.output_tokens)]
        try:
            async with self._sessions.begin() as session:
                for unit, quantity in lines:
                    if quantity is None:
                        continue
                    await record_usage(
                        session,
                        UsageInput(
                            event_id=f"llm:{request.request_id}:{unit}",
                            provider_id=request.provider_id,
                            operation_id=OPERATION_ID,
                            route_type=RouteType.API.value,
                            service_category="llm",
                            quantity=Decimal(quantity),
                            unit=unit,
                            occurred_at=datetime.now(UTC),
                            status=result.status.value,
                            correlation_id=request.correlation_id,
                            provider_reference=result.provider_reference,
                            metadata={
                                "model_id": request.model_id,
                                "model_version": request.model_version,
                            },
                        ),
                    )
            return True
        except Exception as exc:
            logger.error("llm usage not recorded: %s", type(exc).__name__)
            return False

    @staticmethod
    def _reject(request: LlmRequest, reason: str, failure: F) -> LlmResponse:
        return LlmResponse(
            TransportOutcome.REJECTED,
            request.request_id,
            request.correlation_id,
            error=canonical(failure),
            reason=reason,
        )
