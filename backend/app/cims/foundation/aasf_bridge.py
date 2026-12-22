"""Connects CIMS to the existing AASF gateway. AASF stays the only authorization owner.

Read-only operations: ``AASFAuthorizationAdapter``. Anything with a side effect must go through
``AASFExecutionGateway.execute(request, AASFProviderExecutor(...))`` for claim and approval.
"""

from __future__ import annotations

from typing import Any, Protocol

from app.aasf.contracts import AuthorizationRequest, SideEffect
from app.aasf.integrations import AASFExecutionGateway, IntegrationUnavailable
from app.cims.foundation.domain import GatewayResult, RouteType
from app.cims.foundation.gateway import IntegrationGateway, ProviderAdapter
from app.cims.foundation.ports import BrowserPolicyPort, RateLimitPort


class AuthorizationRequestSource(Protocol):
    """Trusted WORE context (run, step, target). CIMS never invents these values."""

    async def build(
        self, *, provider_id: str, operation_id: str, subject_id: str, correlation_id: str
    ) -> AuthorizationRequest | None: ...


class AASFAuthorizationAdapter:
    def __init__(self, gateway: AASFExecutionGateway, source: AuthorizationRequestSource) -> None:
        self._gateway = gateway
        self._source = source

    async def authorize(
        self, *, provider_id: str, operation_id: str, subject_id: str | None, correlation_id: str
    ) -> bool:
        if not subject_id:
            return False
        request = await self._source.build(
            provider_id=provider_id,
            operation_id=operation_id,
            subject_id=subject_id,
            correlation_id=correlation_id,
        )
        if (
            request is None
            or request.authenticated_user_id != subject_id
            or request.action != operation_id
        ):
            return False
        try:
            decision = await self._gateway.authorize_for_execution(request)
        except (PermissionError, IntegrationUnavailable):
            return False
        # Side effects need AASF execute(); this check-only path cannot claim or consume.
        read_only = all(e == SideEffect.READ_ONLY for e in decision.risk.side_effects)
        return decision.allowed is True and read_only


class _GrantedByExecute:
    def __init__(self, user_id: str, operation_id: str) -> None:
        self._expected = (user_id, operation_id)

    async def authorize(self, *, operation_id: str, subject_id: str | None, **_: Any) -> bool:
        return (subject_id, operation_id) == self._expected


class AASFProviderExecutor:
    """A ``WOREExecutor``: pass it only to ``AASFExecutionGateway.execute``."""

    def __init__(
        self,
        adapters: dict[tuple[str, RouteType], ProviderAdapter],
        rate_limits: RateLimitPort,
        *,
        provider_id: str,
        route_type: RouteType,
        correlation_id: str,
        browser_policy: BrowserPolicyPort | None = None,
        approved_target: str | None = None,
    ) -> None:
        """``approved_target`` is the AASF target (for example a site URL) that trusted wiring
        has bound to this provider. It defaults to the provider id. Never copy it from the
        request being executed.
        """
        self._approved_target = provider_id if approved_target is None else approved_target
        self._browser_policy = browser_policy
        self._adapters = adapters
        self._rate_limits = rate_limits
        self._provider_id = provider_id
        self._route_type = route_type
        self._correlation_id = correlation_id

    async def execute(self, request: AuthorizationRequest) -> GatewayResult:
        user = request.authenticated_user_id
        run, step = request.wore_run_id, request.execution_step_id
        if not (user and run and step):
            raise PermissionError("AASF-trusted user, run and step are required")
        # An approval is for one target: it must not run against another provider.
        if not request.target or request.target != self._approved_target:
            raise PermissionError("AASF-approved target does not match the provider")
        gateway = IntegrationGateway(
            self._adapters,
            _GrantedByExecute(user, request.action),
            self._rate_limits,
            browser_policy=self._browser_policy,
        )
        return await gateway.invoke(
            provider_id=self._provider_id,
            operation_id=request.action,
            route_type=self._route_type,
            payload=dict(request.parameters),
            correlation_id=self._correlation_id,
            subject_id=user,
            idempotency_key=f"{run}:{step}",
            side_effecting=True,
        )
