"""Regression tests for the CIMS Prompt 8 audit fixes. All data is synthetic."""

from __future__ import annotations

import asyncio
import json
from dataclasses import replace
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any

import httpx
import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.aasf.contracts import AuthorizationRequest
from app.cims.auth.oauth import Rfc6749Refresher
from app.cims.auth.types import CredentialError, Secret
from app.cims.capabilities.registry import CapabilityRegistry, CapabilitySpec, CapabilityStatus
from app.cims.foundation.aasf_bridge import AASFProviderExecutor
from app.cims.foundation.domain import GatewayResult, RouteType, TransportOutcome
from app.cims.foundation.gateway import IntegrationGateway
from app.cims.foundation.rate_limit import Reservation
from app.cims.foundation.registry import ProviderRegistryRepository, ProviderRow
from app.cims.usage import UsageConflict, UsageInput, reconcile, record_usage
from app.db import models  # noqa: F401
from app.db.base import Base


class Allow:
    async def authorize(self, **_: Any) -> bool:
        return True

    async def allowed(self, **_: Any) -> bool:
        return True


class Limits:
    async def reserve(self, provider_id: str, operation_id: str) -> Reservation:
        return Reservation(True)


class WrongIdentity:
    route_type = RouteType.API
    calls = 0

    async def invoke(
        self, *, operation_id: str, correlation_id: str, **_: Any
    ) -> GatewayResult:
        self.calls += 1
        return GatewayResult(
            TransportOutcome.ACCEPTED, "other", operation_id, self.route_type, correlation_id
        )


def _invoke(side_effecting: bool) -> GatewayResult:
    gateway = IntegrationGateway({("p", RouteType.API): WrongIdentity()}, Allow(), Limits())
    return asyncio.run(
        gateway.invoke(
            provider_id="p",
            operation_id="op",
            route_type=RouteType.API,
            payload={},
            correlation_id="c",
            idempotency_key="k",
            side_effecting=side_effecting,
        )
    )


def test_bad_reply_after_a_side_effect_is_uncertain() -> None:
    assert _invoke(True).status == TransportOutcome.UNCERTAIN
    with pytest.raises(ValueError):
        _invoke(False)


class BadMetadata:
    route_type = RouteType.API

    def __init__(self, **bad: Any) -> None:
        self.bad = bad

    async def invoke(
        self, *, operation_id: str, correlation_id: str, **_: Any
    ) -> GatewayResult:
        return GatewayResult(
            TransportOutcome.REJECTED,
            "p",
            operation_id,
            self.route_type,
            correlation_id,
            **self.bad,
        )


@pytest.mark.parametrize(
    "bad",
    [{"retry_after_seconds": "5"}, {"retry_after_seconds": float("nan")}, {"data": None}],
)
def test_malformed_metadata_after_a_side_effect_is_uncertain(bad: dict[str, Any]) -> None:
    gateway = IntegrationGateway({("p", RouteType.API): BadMetadata(**bad)}, Allow(), Limits())
    result = asyncio.run(
        gateway.invoke(
            provider_id="p",
            operation_id="op",
            route_type=RouteType.API,
            payload={},
            correlation_id="c",
            idempotency_key="k",
            side_effecting=True,
        )
    )
    assert result.status == TransportOutcome.UNCERTAIN


def test_url_target_runs_only_when_bound_to_the_provider() -> None:
    adapter = WrongIdentity()
    executor = AASFProviderExecutor(
        {("p", RouteType.API): adapter},
        Limits(),
        provider_id="p",
        route_type=RouteType.API,
        correlation_id="c",
        approved_target="https://shop.example",
    )
    approved = AuthorizationRequest(
        authenticated_user_id="u1",
        resource_owner_id="u1",
        original_user_instruction="x",
        authorization_scope=("op",),
        wore_run_id="r1",
        execution_step_id="s1",
        action="op",
        target="https://shop.example",
    )
    # WrongIdentity answers as another provider, so the call happens and is UNCERTAIN.
    assert asyncio.run(executor.execute(approved)).status == TransportOutcome.UNCERTAIN
    with pytest.raises(PermissionError):
        asyncio.run(executor.execute(replace(approved, target="p")))
    assert adapter.calls == 1


def test_approval_cannot_run_against_another_provider() -> None:
    adapter = WrongIdentity()
    executor = AASFProviderExecutor(
        {("p", RouteType.API): adapter},
        Limits(),
        provider_id="p",
        route_type=RouteType.API,
        correlation_id="c",
    )
    approved = AuthorizationRequest(
        authenticated_user_id="u1",
        resource_owner_id="u1",
        original_user_instruction="x",
        authorization_scope=("op",),
        wore_run_id="r1",
        execution_step_id="s1",
        action="op",
        target="another-provider",
    )
    with pytest.raises(PermissionError):
        asyncio.run(executor.execute(approved))
    assert adapter.calls == 0


def _database(tmp_path: Path, body: Any) -> None:
    async def main() -> None:
        engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'f.db'}")
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
        try:
            await body(async_sessionmaker(engine, expire_on_commit=False))
        finally:
            await engine.dispose()

    asyncio.run(main())


def test_capability_hides_browser_route_without_reviewed_permission(tmp_path: Path) -> None:
    async def body(sessions: async_sessionmaker) -> None:
        async with sessions.begin() as session:
            repo = ProviderRegistryRepository(session)
            await repo.create_provider(
                provider_id="p",
                name="P",
                category="test",
                supported_route_types=[RouteType.BROWSER],
            )
            await repo.add_operation("p", "op", side_effecting=False)
            # The route column says allowed, but no reviewed CM12 record exists.
            await repo.add_route(
                "p",
                "op",
                RouteType.BROWSER,
                available=True,
                compatible=True,
                healthy=True,
                legal_status="allowed",
                browser_permission="allowed",
            )
            (await session.get(ProviderRow, "p")).status = "active"
            registry = CapabilityRegistry(session, Allow())
            spec = CapabilitySpec(
                "cap", "1", "Cap", "p", "op", "in#1", "out#1", (RouteType.BROWSER,)
            )
            await registry.register(spec, actor_id="admin")
            await registry.set_status("cap", "1", CapabilityStatus.AVAILABLE, actor_id="admin")
            assert (await registry.resolve("cap", "1")).usable_routes == ()

    _database(tmp_path, body)


def test_invoice_lines_of_one_event_keep_one_currency(tmp_path: Path) -> None:
    usage = UsageInput(
        event_id="u1",
        provider_id="p",
        operation_id="op",
        route_type="api",
        service_category="llm",
        quantity=Decimal(1),
        unit="request",
        occurred_at=datetime(2026, 12, 10, tzinfo=UTC),
        status="accepted",
        correlation_id="c",
    )
    admin = {"actor_id": "admin", "access": Allow()}

    async def body(sessions: async_sessionmaker) -> None:
        async with sessions.begin() as session:
            await record_usage(session, replace(usage))
            line = {"event_id": "u1", "amount": Decimal(1), **admin}
            assert await reconcile(session, invoice_ref="a", currency="INR", **line) is True
            with pytest.raises(UsageConflict):
                await reconcile(session, invoice_ref="b", currency="USD", **line)

    _database(tmp_path, body)


def test_token_endpoint_resolving_to_a_private_address_is_refused() -> None:
    sent: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return httpx.Response(200, json={"access_token": "t"})

    async def private(host: str, port: int) -> list[str]:
        return ["10.0.0.1"]

    refresher = Rfc6749Refresher(
        "https://synthetic.invalid/token",
        "client_secret_post",
        transport=httpx.MockTransport(handler),
        resolver=private,
    )
    client = Secret(json.dumps({"client_id": "a", "client_secret": "b"}))
    with pytest.raises(CredentialError) as caught:
        asyncio.run(refresher.refresh(Secret("synthetic-refresh"), client))
    assert caught.value.reason == "token_endpoint_unsafe" and sent == []
