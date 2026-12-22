"""CIMS foundation acceptance tests. Synthetic providers only."""

import asyncio
import math
from typing import Any

import pytest
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

from app.cims.foundation import (
    GatewayResult,
    IntegrationGateway,
    IntegrationStatus,
    LegalStatus,
    OperationRoute,
    OperationRouter,
    RouteType,
    TransportOutcome,
)
from app.cims.foundation.rate_limit import Reservation
from app.cims.foundation.registry import (
    ACTIVATION_GATES,
    ProviderRegistryRepository,
    validate_activation,
    validate_status_transition,
)
from app.cims.foundation.service import RoutingService
from app.db.base import Base


def route(kind: RouteType, **overrides: Any) -> OperationRoute:
    values: dict[str, Any] = dict(
        provider_id="synthetic",
        operation_id="create_claim",
        route_type=kind,
        provider_status=IntegrationStatus.ACTIVE,
        available=True,
        authorized=True,
        compatible=True,
        healthy=True,
        credentials_ready=True,
        approval_satisfied=True,
        legal_status=LegalStatus.ALLOWED,
        browser_permission=LegalStatus.ALLOWED,
        suitability=0.8,
        reliability=0.8,
        cost_score=0.8,
    )
    values.update(overrides)
    return OperationRoute(**values)


def router(**kwargs: Any) -> OperationRouter:
    return OperationRouter(rate_limit_available=lambda _p, _o: True, **kwargs)


@pytest.mark.parametrize("winner", [RouteType.API, RouteType.BROWSER])
def test_either_route_type_can_win(winner: RouteType) -> None:
    routes = [route(k, suitability=0.99 if k == winner else 0.1) for k in RouteType]
    assert router().decide("create_claim", routes).route_type == winner


@pytest.mark.parametrize(
    "override,code",
    [
        ({"authorized": False}, "AASF_AUTHORIZATION_MISSING"),
        ({"credentials_ready": False}, "CREDENTIALS_NOT_READY"),
        ({"approval_satisfied": False}, "APPROVAL_REQUIRED"),
        ({"compatible": False}, "COMPATIBILITY_UNVERIFIED"),
        ({"legal_status": LegalStatus.RESTRICTED}, "LEGAL_PERMISSION_NOT_ALLOWED"),
        ({"browser_permission": LegalStatus.UNKNOWN}, "BROWSER_AUTOMATION_NOT_PERMITTED"),
        ({"provider_status": IntegrationStatus.DEGRADED}, "PROVIDER_NOT_ACTIVE"),
        ({"operation_id": "book_flight"}, "OPERATION_MISMATCH"),
    ],
)
def test_route_fails_closed(override: dict[str, Any], code: str) -> None:
    decision = router().decide("create_claim", [route(RouteType.BROWSER, **override)])
    assert decision.outcome.value == "manual_required"
    assert code in decision.rejected_candidates[0]["reason_codes"]


def test_unwired_rate_limiter_fails_closed() -> None:
    decision = OperationRouter().decide("create_claim", [route(RouteType.API)])
    assert "RATE_LIMIT_UNAVAILABLE" in decision.rejected_candidates[0]["reason_codes"]


def test_side_effect_never_switches_without_reconciliation() -> None:
    routes = [route(RouteType.BROWSER)]
    used = ("synthetic", RouteType.API)
    blocked = router().decide("create_claim", routes, side_effecting=True, previous_route=used)
    assert blocked.reason_codes == ("SIDE_EFFECT_RECONCILIATION_REQUIRED_FOR_ROUTE_SWITCH",)
    switched = router().decide(
        "create_claim",
        routes,
        side_effecting=True,
        previous_route=used,
        reconciliation_confirmed=True,
    )
    assert switched.route_type == RouteType.BROWSER


def test_invalid_inputs_are_rejected() -> None:
    with pytest.raises(ValueError):
        router(suitability_weight=0.5, reliability_weight=0.5, cost_weight=0.5)
    with pytest.raises(ValueError):
        route(RouteType.API, suitability=math.nan)
    with pytest.raises(ValueError):
        router().decide(" ", [])


def test_onboarding_gates_and_transitions() -> None:
    with pytest.raises(ValueError, match="compatibility_tests_passed"):
        validate_activation({"access_verified": True})
    with pytest.raises(ValueError):
        validate_status_transition(IntegrationStatus.DISCOVERED, IntegrationStatus.ACTIVE)


class Aasf:
    def __init__(self, allowed: bool = True) -> None:
        self.allowed = allowed

    async def authorize(self, **_: Any) -> bool:
        return self.allowed


class Adapter:
    route_type = RouteType.API

    def __init__(self, error: Exception | None = None) -> None:
        self.error = error

    async def invoke(self, *, operation_id: str, correlation_id: str, **_: Any) -> GatewayResult:
        if self.error:
            raise self.error
        return GatewayResult(
            TransportOutcome.ACCEPTED, "synthetic", operation_id, self.route_type, correlation_id
        )


class Limits:
    def __init__(self, ok: bool = True) -> None:
        self.ok = ok

    async def available(self, *_: str) -> bool:
        return self.ok

    async def reserve(self, *_: str) -> Reservation:
        return Reservation(self.ok, "ok" if self.ok else "window_exhausted")

    async def release(self, *_: str, **__: bool) -> None:
        return None

    async def penalize(self, *_: Any) -> float:
        return 0.0


def call(gateway: IntegrationGateway, **kwargs: Any) -> GatewayResult:
    return asyncio.run(
        gateway.invoke(
            provider_id="synthetic",
            operation_id="create_claim",
            route_type=RouteType.API,
            payload={},
            correlation_id="c1",
            **kwargs,
        )
    )


def test_gateway_authorization_idempotency_and_uncertain_outcome() -> None:
    adapters = {("synthetic", RouteType.API): Adapter()}
    for port in (None, Aasf(False)):
        with pytest.raises(PermissionError):
            call(IntegrationGateway(adapters, port))
    with pytest.raises(ValueError):
        call(IntegrationGateway(adapters, Aasf(), Limits()), side_effecting=True)
    assert call(IntegrationGateway(adapters, Aasf(), Limits())).status == TransportOutcome.ACCEPTED
    failing = IntegrationGateway(
        {("synthetic", RouteType.API): Adapter(TimeoutError())}, Aasf(), Limits()
    )
    assert call(failing).status == TransportOutcome.FAILED
    uncertain = call(failing, side_effecting=True, idempotency_key="k")
    assert uncertain.status == TransportOutcome.UNCERTAIN


async def _scenario() -> None:
    engine = create_async_engine("sqlite+aiosqlite://")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    async with AsyncSession(engine) as session:
        repo = ProviderRegistryRepository(session)
        who = {"actor_id": "admin", "correlation_id": "c1"}
        with pytest.raises(ValueError):
            await repo.create_provider(
                provider_id="bad",
                name="x",
                category="x",
                supported_route_types=[],
                authentication_metadata={"nested": {"api_key": "nope"}},
            )
        await repo.create_provider(
            provider_id="synthetic",
            name="Synthetic",
            category="test",
            supported_route_types=[RouteType.API],
        )
        with pytest.raises(ValueError):
            await repo.add_route("synthetic", "create_claim", RouteType.API)
        await repo.add_operation("synthetic", "create_claim", side_effecting=True)
        with pytest.raises(ValueError):
            await repo.add_route("synthetic", "create_claim", RouteType.BROWSER)
        await repo.add_route(
            "synthetic",
            "create_claim",
            RouteType.API,
            available=True,
            authorized=True,
            compatible=True,
            healthy=True,
            credentials_ready=True,
            approval_satisfied=True,
            legal_status="allowed",
        )
        for target in (IntegrationStatus.CONFIGURED, IntegrationStatus.VERIFYING):
            await repo.transition_status("synthetic", target, **who)
        with pytest.raises(ValueError):
            await repo.transition_status("synthetic", IntegrationStatus.ACTIVE, **who)
        await repo.activate_provider("synthetic", dict.fromkeys(ACTIVATION_GATES, True), **who)

        limiter = OperationRouter(rate_limit_available=lambda _p, _o: True)
        unwired = await RoutingService(repo, limiter).decide_and_record(
            "create_claim", subject_id="u1"
        )
        assert unwired.outcome.value == "manual_required"
        chosen = await RoutingService(repo, limiter, Aasf()).decide_and_record(
            "create_claim", subject_id="u1", correlation_id="c9"
        )
        assert chosen.provider_id == "synthetic"
        assert len(await repo.list_decisions(subject_id="u1", correlation_id="c9")) == 1
        assert await repo.list_decisions(subject_id="u2", correlation_id="c9") == []
        with pytest.raises(IntegrityError):
            await repo.add_operation("synthetic", "create_claim", side_effecting=True)
    await engine.dispose()


def test_registry_onboarding_audit_and_subject_isolation() -> None:
    asyncio.run(_scenario())
