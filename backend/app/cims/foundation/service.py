"""Decide a route from the persisted registry and record the decision."""

from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.cims.compat.store import CompatibilityStore
from app.cims.foundation.domain import (
    IntegrationStatus,
    LegalStatus,
    OperationRoute,
    RouteDecision,
    RouteType,
)
from app.cims.foundation.ports import AuthorizationPort, BrowserRuntimePort, RateLimitPort
from app.cims.foundation.registry import (
    OperationRow,
    ProviderRegistryRepository,
    ProviderRow,
    RouteRow,
)
from app.cims.foundation.routing import OperationRouter
from app.cims.metadata.store import browser_permitted


class RoutingService:
    def __init__(
        self,
        repository: ProviderRegistryRepository,
        router: OperationRouter,
        authorization: AuthorizationPort | None = None,
        rate_limits: RateLimitPort | None = None,
        browser_runtime: BrowserRuntimePort | None = None,
    ) -> None:
        self._rate_limits = rate_limits
        self._browser_runtime = browser_runtime
        self._repository = repository
        self._router = router
        self._authorization = authorization

    @property
    def session(self) -> AsyncSession:
        return self._repository.session

    async def decide_and_record(
        self,
        operation_id: str,
        *,
        subject_id: str,
        correlation_id: str | None = None,
        reconciliation_confirmed: bool = False,
        exclude: frozenset[tuple[str, RouteType]] = frozenset(),
    ) -> RouteDecision:
        correlation_id = correlation_id or str(uuid.uuid4())
        rows = await self._repository.session.execute(
            select(RouteRow, ProviderRow.status, OperationRow.side_effecting)
            .join(ProviderRow, ProviderRow.id == RouteRow.provider_id)
            .join(
                OperationRow,
                (OperationRow.provider_id == RouteRow.provider_id)
                & (OperationRow.operation_id == RouteRow.operation_id),
            )
            .where(RouteRow.operation_id == operation_id)
        )
        candidates: list[OperationRoute] = []
        side_effecting = False
        within: dict[str, bool] = {}
        browser_ready = (
            self._browser_runtime is not None
            and await self._browser_runtime.is_available(correlation_id=correlation_id) is True
        )
        found = rows.all()
        blocked = await CompatibilityStore(self.session).blocked_routes(
            operation_id, side_effecting=any(row[2] for row in found)
        )
        for route, status, has_side_effect in found:
            side_effecting = side_effecting or has_side_effect
            if (route.provider_id, RouteType(route.route_type)) in exclude:
                continue
            authorized = route.authorized and await self._authorized(
                route.provider_id, operation_id, subject_id, correlation_id
            )
            if self._rate_limits is not None:
                within[route.provider_id] = await self._rate_limits.available(
                    route.provider_id, operation_id
                )
            browser_permission = LegalStatus(route.browser_permission)
            # The route column alone is not proof: a reviewed CM12 record must agree.
            if (
                route.route_type == RouteType.BROWSER.value
                and browser_permission == LegalStatus.ALLOWED
                and not await browser_permitted(self.session, route.provider_id, operation_id)
            ):
                browser_permission = LegalStatus.UNKNOWN
            candidates.append(
                OperationRoute(
                    provider_id=route.provider_id,
                    operation_id=route.operation_id,
                    route_type=RouteType(route.route_type),
                    available=route.available
                    and (route.route_type != RouteType.BROWSER.value or browser_ready),
                    authorized=authorized,
                    compatible=route.compatible
                    and (route.provider_id, route.route_type) not in blocked,
                    healthy=route.healthy,
                    credentials_ready=route.credentials_ready,
                    approval_satisfied=route.approval_satisfied,
                    provider_status=IntegrationStatus(status),
                    legal_status=LegalStatus(route.legal_status),
                    browser_permission=browser_permission,
                    suitability=route.suitability,
                    reliability=route.reliability,
                    cost_score=route.cost_score,
                )
            )
        previous = await self._repository.previous_route(
            subject_id=subject_id, correlation_id=correlation_id, operation_id=operation_id
        )
        decision = self._router.decide(
            operation_id,
            candidates,
            correlation_id=correlation_id,
            side_effecting=side_effecting,
            previous_route=previous,
            reconciliation_confirmed=reconciliation_confirmed,
            rate_limit_available=(
                None if self._rate_limits is None else lambda p, _o: within.get(p, False)
            ),
        )
        await self._repository.save_decision(decision, subject_id=subject_id)
        return decision

    async def _authorized(
        self, provider_id: str, operation_id: str, subject_id: str, correlation_id: str
    ) -> bool:
        if self._authorization is None:
            return False
        return (
            await self._authorization.authorize(
                provider_id=provider_id,
                operation_id=operation_id,
                subject_id=subject_id,
                correlation_id=correlation_id,
            )
            is True
        )
