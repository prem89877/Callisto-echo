"""CM7/CM8 acceptance tests. Synthetic providers only."""

import asyncio
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.cims.compat.contracts import (
    CompatibilityState as S,
)
from app.cims.compat.contracts import (
    ContractModel,
    ContractRegistry,
    OperationContract,
    PageContract,
)
from app.cims.compat.diagnostics import Diagnostics, safe_details
from app.cims.compat.errors import ErrorMapper
from app.cims.compat.executor import CompatibleExecutor
from app.cims.compat.fallback import FallbackController, FallbackOutcome
from app.cims.compat.store import CompatibilityStore
from app.cims.foundation.domain import GatewayResult, RouteType, TransportOutcome
from app.cims.foundation.registry import ProviderRegistryRepository, ProviderRow
from app.cims.foundation.routing import OperationRouter
from app.cims.foundation.service import RoutingService
from app.db.base import Base
from app.shared_types.failures import FailureClass

API, WEB = RouteType.API, RouteType.BROWSER


class In(ContractModel):
    q: str


class Out(ContractModel):
    id: str
    amount: int


GOOD = {"id": "a", "amount": 1}


class Allow:
    async def authorize(self, **_: Any) -> bool:
        return True


class Gateway:
    """Stands in for IntegrationGateway."""

    def __init__(self) -> None:
        self.data: dict[str, Any] = dict(GOOD)
        self.status = TransportOutcome.ACCEPTED
        self.calls = 0

    async def invoke(self, **kw: Any) -> GatewayResult:
        self.calls += 1
        return GatewayResult(
            self.status,
            kw["provider_id"],
            kw["operation_id"],
            kw["route_type"],
            kw["correlation_id"],
            data=dict(self.data),
        )


class Page:
    def __init__(self) -> None:
        self.count = 1

    async def inspect(self, **_: Any) -> dict[str, Any]:
        return {
            "origin": "https://p.example",
            "selectors": {"#pay": self.count},
            "fields": {},
            "anomalies": [],
        }


class Reconcile:
    def __init__(self, answer: str) -> None:
        self.answer = answer

    async def reconcile(self, **_: Any) -> str:
        return self.answer


class Limits:
    async def available(self, *_: str) -> bool:
        return True


def registry() -> ContractRegistry:
    contracts = ContractRegistry()
    for provider in ("p1", "p2"):
        for operation in ("search", "pay"):
            contracts.register(OperationContract(provider, operation, "1", In, Out))
            contracts.register_page(
                PageContract(provider, operation, "1", "https://p.example", ("#pay",))
            )
    return contracts


def run(body: Any) -> None:
    async def main() -> None:
        engine = create_async_engine("sqlite+aiosqlite://")
        tables = [t for t in Base.metadata.sorted_tables if t.name.startswith("cims_")]
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all, tables=tables)
        async with async_sessionmaker(engine, expire_on_commit=False)() as session:
            repo = ProviderRegistryRepository(session)
            for provider in ("p1", "p2"):
                await repo.create_provider(
                    provider_id=provider,
                    name=provider,
                    category="x",
                    supported_route_types=[API, WEB],
                )
                (await session.get(ProviderRow, provider)).status = "active"
                for operation in ("search", "pay"):
                    await repo.add_operation(
                        provider,
                        operation,
                        side_effecting=operation == "pay",
                        metadata={"idempotency_supported": True},
                    )
                    for kind in (API, WEB):
                        await repo.add_route(
                            provider,
                            operation,
                            kind,
                            available=True,
                            authorized=True,
                            healthy=True,
                            credentials_ready=True,
                            approval_satisfied=True,
                            legal_status="allowed",
                            browser_permission="allowed",
                        )
            gateway, page = Gateway(), Page()
            executor = CompatibleExecutor(
                gateway,  # type: ignore[arg-type]
                CompatibilityStore(session),
                registry(),
                authorization=Allow(),
                browser_evidence=page,
                diagnostics=Diagnostics(),
            )
            await body(session, executor, gateway, page)
        await engine.dispose()

    asyncio.run(main())


async def restore(ex: CompatibleExecutor, operation: str, provider: str, kind: RouteType) -> S:
    return await ex.revalidate(
        provider_id=provider,
        operation_id=operation,
        route_type=kind,
        actor_id="admin",
        correlation_id="c",
        sample_response=GOOD,
    )


async def call(ex: CompatibleExecutor, operation: str, kind: RouteType = API) -> Any:
    return await ex.execute(
        provider_id="p1",
        operation_id=operation,
        route_type=kind,
        payload={"q": "x"},
        correlation_id="c",
        subject_id="u",
        idempotency_key="k",
    )


@pytest.mark.parametrize(
    "data,state",
    [
        ({"id": "a"}, S.UNSAFE),
        ({"id": "a", "total": 1}, S.UNSAFE),
        ({"id": "a", "amount": "1"}, S.UNSAFE),
        ({"id": "a", "amount": 1, "extra": 2}, S.DEGRADED),
    ],
)
def test_response_drift(data: dict[str, Any], state: S) -> None:
    assert registry().validate_response("p1", "search", data, None).state == state


def test_plain_nested_model_is_rejected() -> None:
    from pydantic import BaseModel

    class Loose(BaseModel):
        a: str

    class Outer(ContractModel):
        items: list[Loose]

    with pytest.raises(TypeError):
        ContractRegistry().register(OperationContract("p", "o", "1", In, Outer))


def test_unknown_route_is_blocked() -> None:
    async def body(_s: Any, ex: CompatibleExecutor, gateway: Gateway, _p: Page) -> None:
        assert (await call(ex, "search")).status == TransportOutcome.REJECTED
        assert gateway.calls == 0

    run(body)


def test_drift_is_isolated_and_needs_revalidation() -> None:
    async def body(session: Any, ex: CompatibleExecutor, gateway: Gateway, _p: Page) -> None:
        store = CompatibilityStore(session)
        await restore(ex, "search", "p1", API)
        await restore(ex, "search", "p2", API)
        gateway.data = {"id": "a"}
        bad = await call(ex, "search")
        assert (bad.status, bad.data, bad.state) == (TransportOutcome.FAILED, {}, S.UNSAFE)
        assert await store.state(("p2", "search", API)) == S.HEALTHY
        gateway.data = dict(GOOD)
        assert (await call(ex, "search")).status == TransportOutcome.REJECTED
        assert await restore(ex, "search", "p1", API) == S.HEALTHY
        assert (await call(ex, "search")).status == TransportOutcome.ACCEPTED

    run(body)


def test_side_effect_with_bad_response_is_uncertain() -> None:
    async def body(_s: Any, ex: CompatibleExecutor, gateway: Gateway, _p: Page) -> None:
        await restore(ex, "pay", "p1", API)
        gateway.data = {"nope": 1}
        result = await call(ex, "pay")
        assert result.status == TransportOutcome.UNCERTAIN
        assert result.error and result.error.failure == FailureClass.OUTCOME_UNCERTAIN

    run(body)


def test_missing_selector_blocks_before_dispatch() -> None:
    async def body(_s: Any, ex: CompatibleExecutor, gateway: Gateway, page: Page) -> None:
        assert await restore(ex, "pay", "p1", WEB) == S.HEALTHY
        page.count = 0
        result = await call(ex, "pay", WEB)
        assert (result.status, result.state) == (TransportOutcome.REJECTED, S.UNSAFE)
        assert gateway.calls == 0

    run(body)


def test_revalidation_needs_authorization() -> None:
    async def body(session: Any, _e: Any, gateway: Gateway, _p: Page) -> None:
        ex = CompatibleExecutor(gateway, CompatibilityStore(session), registry())
        with pytest.raises(PermissionError):
            await restore(ex, "search", "p1", API)

    run(body)


def test_error_mapping() -> None:
    mapper = ErrorMapper()
    mapper.register("p1", "E_AUTH", FailureClass.AUTHORIZATION)

    def failed(**data: Any) -> GatewayResult:
        return GatewayResult(TransportOutcome.FAILED, "p1", "pay", API, "c", data=data)

    known = mapper.map(failed(provider_error_code="E_AUTH"), side_effecting=True)
    assert known and known.failure == FailureClass.AUTHORIZATION
    server = mapper.map(failed(http_status=500), side_effecting=True)
    assert server and server.failure == FailureClass.OUTCOME_UNCERTAIN and not server.retryable
    unknown = mapper.map(failed(), side_effecting=False)
    assert unknown and not unknown.mapping_resolved


def test_diagnostics_are_redacted() -> None:
    out = safe_details(
        {"message": "a@b.com +91 98765 43210 token=abc123", "http_status": 500, "body": "secret"}
    )
    text = str(out)
    assert out["http_status"] == 500 and "body" not in out
    for leaked in ("a@b.com", "98765", "abc123"):
        assert leaked not in text


@pytest.mark.parametrize(
    "operation,answer,key,outcome",
    [
        ("search", None, None, FallbackOutcome.ROUTE_SELECTED),
        ("pay", None, "k", FallbackOutcome.MANUAL_RECONCILIATION_REQUIRED),
        ("pay", "not_applied", None, FallbackOutcome.MANUAL_RECONCILIATION_REQUIRED),
        ("pay", "unknown", "k", FallbackOutcome.MANUAL_RECONCILIATION_REQUIRED),
        ("pay", "applied", "k", FallbackOutcome.ALREADY_APPLIED),
        ("pay", "not_applied", "k", FallbackOutcome.ROUTE_SELECTED),
    ],
)
def test_fallback(operation: str, answer: str | None, key: str | None, outcome: Any) -> None:
    async def body(session: Any, ex: CompatibleExecutor, _g: Any, _p: Any) -> None:
        for provider in ("p1", "p2"):
            await restore(ex, operation, provider, API)
        routing = RoutingService(
            ProviderRegistryRepository(session),
            OperationRouter(),
            authorization=Allow(),
            rate_limits=Limits(),  # type: ignore[arg-type]
        )
        decision = await FallbackController(
            routing, Reconcile(answer) if answer else None
        ).evaluate(
            operation,
            failed_route=("p1", API),
            subject_id="u",
            correlation_id="c",
            idempotency_key=key,
        )
        assert decision.outcome == outcome
        if decision.route:
            assert (decision.route.provider_id, decision.route.route_type) == ("p2", API)

    run(body)
