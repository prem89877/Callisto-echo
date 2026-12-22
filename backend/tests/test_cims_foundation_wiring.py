"""Rate limiter, AASF bridge and Browser-runtime gate. Synthetic providers only."""

import asyncio
import uuid
from datetime import date
from types import SimpleNamespace
from typing import Any

from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.aasf.contracts import AuthorizationRequest, SideEffect
from app.aasf.integrations import AASFExecutionGateway
from app.cims.foundation import (
    GatewayResult,
    IntegrationStatus,
    OperationRouter,
    RouteType,
    TransportOutcome,
)
from app.cims.foundation.aasf_bridge import AASFAuthorizationAdapter, AASFProviderExecutor
from app.cims.foundation.rate_limit import DatabaseRateLimiter
from app.cims.foundation.registry import (
    ACTIVATION_GATES,
    ProviderRegistryRepository,
)
from app.cims.foundation.service import RoutingService
from app.cims.metadata.models import BrowserPermissionRecord
from app.db.base import Base
from app.db.models.cims_registry import LegalEvidenceRefRow


def request(**overrides: Any) -> AuthorizationRequest:
    values: dict[str, Any] = dict(
        authenticated_user_id="u1",
        resource_owner_id="u1",
        original_user_instruction="x",
        authorization_scope=("search",),
        wore_run_id="r1",
        execution_step_id="s1",
        action="search",
        target="synthetic",
    )
    values.update(overrides)
    return AuthorizationRequest(**values)


class Source:
    def __init__(self, value: AuthorizationRequest | None) -> None:
        self.value = value

    async def build(self, **_: Any) -> AuthorizationRequest | None:
        return self.value


class Gateway:
    def __init__(self, effect: SideEffect) -> None:
        self.effect = effect

    async def authorize_for_execution(self, _: AuthorizationRequest) -> Any:
        return SimpleNamespace(allowed=True, risk=SimpleNamespace(side_effects=(self.effect,)))


def ask(gateway: Any, value: AuthorizationRequest | None) -> bool:
    adapter = AASFAuthorizationAdapter(gateway, Source(value))
    return asyncio.run(
        adapter.authorize(
            provider_id="synthetic", operation_id="search", subject_id="u1", correlation_id="c"
        )
    )


def test_aasf_adapter_fails_closed() -> None:
    assert ask(Gateway(SideEffect.READ_ONLY), request()) is True
    assert ask(Gateway(SideEffect.FINANCIAL), request()) is False
    assert ask(Gateway(SideEffect.READ_ONLY), None) is False
    assert ask(Gateway(SideEffect.READ_ONLY), request(authenticated_user_id="u2")) is False
    assert ask(Gateway(SideEffect.READ_ONLY), request(action="delete")) is False
    # The real gateway with no trusted integrations configured must deny.
    assert ask(AASFExecutionGateway(None, None, None), request()) is False


class Adapter:
    route_type = RouteType.API
    key: str | None = None

    async def invoke(
        self, *, operation_id: str, correlation_id: str, idempotency_key: str, **_: Any
    ) -> GatewayResult:
        self.key = idempotency_key
        return GatewayResult(
            TransportOutcome.ACCEPTED, "synthetic", operation_id, self.route_type, correlation_id
        )


class Runtime:
    async def is_available(self, **_: Any) -> bool:
        return True


class Allow:
    async def authorize(self, **_: Any) -> bool:
        return True


async def _scenario(url: str) -> None:
    engine = create_async_engine(url)
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    sessions = async_sessionmaker(engine, expire_on_commit=False)
    now = [1000.0]
    limiter = DatabaseRateLimiter(sessions, clock=lambda: now[0])
    async with sessions() as session:
        repo = ProviderRegistryRepository(session)
        await repo.create_provider(
            provider_id="synthetic",
            name="S",
            category="test",
            supported_route_types=[RouteType.BROWSER],
        )
        await repo.add_operation("synthetic", "search", side_effecting=False)
        await repo.add_route(
            "synthetic",
            "search",
            RouteType.BROWSER,
            available=True,
            authorized=True,
            compatible=True,
            healthy=True,
            credentials_ready=True,
            approval_satisfied=True,
            legal_status="allowed",
            browser_permission="allowed",
        )
        who = {"actor_id": "admin", "correlation_id": "c"}
        for target in (IntegrationStatus.CONFIGURED, IntegrationStatus.VERIFYING):
            await repo.transition_status("synthetic", target, **who)
        await repo.activate_provider("synthetic", dict.fromkeys(ACTIVATION_GATES, True), **who)
        evidence = LegalEvidenceRefRow(
            id=uuid.uuid4(),
            provider_id="synthetic",
            drive_file_id="synthetic-evidence-file",
            evidence_type="test_fixture",
            actor_id="admin",
        )
        session.add(evidence)
        record = BrowserPermissionRecord(
            status="allowed",
            evidence_ref_ids=(evidence.id,),
            review_status="reviewed",
            review_date=date(2026, 1, 1),
        )
        (await repo.get_provider("synthetic")).legal_metadata = {
            "browser_permission": {"search": record.model_dump(mode="json")}
        }
        await session.commit()

        assert await limiter.available("synthetic", "search") is False
        await limiter.set_limit("synthetic", "search", max_calls=2, window_seconds=60)
        router = OperationRouter()

        async def decide(runtime: Any) -> str:
            service = RoutingService(repo, router, Allow(), limiter, runtime)
            decision = await service.decide_and_record("search", subject_id="u1")
            await session.commit()
            return decision.outcome.value

        assert await decide(None) == "manual_required"  # no BREM runtime
        assert await decide(Runtime()) == "selected"
        results = [await limiter.acquire("synthetic", "search") for _ in range(3)]
        assert results == [True, True, False]
        assert await decide(Runtime()) == "manual_required"
        now[0] += 60
        assert await limiter.acquire("synthetic", "search") is True

    adapter = Adapter()
    now[0] += 60
    executor = AASFProviderExecutor(
        {("synthetic", RouteType.API): adapter},
        limiter,
        provider_id="synthetic",
        route_type=RouteType.API,
        correlation_id="c",
    )
    result = await executor.execute(request())
    assert result.status == TransportOutcome.ACCEPTED and adapter.key == "r1:s1"
    await engine.dispose()


def test_rate_limit_browser_gate_and_executor(tmp_path) -> None:  # type: ignore[no-untyped-def]
    asyncio.run(_scenario(f"sqlite+aiosqlite:///{tmp_path / 'w.db'}"))
