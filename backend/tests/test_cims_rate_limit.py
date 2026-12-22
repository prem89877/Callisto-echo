"""Rate limit manager. Runs on SQLite, and also on PostgreSQL when TEST_POSTGRES_URL is set."""

import asyncio
import os
from typing import Any

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.cims.foundation import GatewayResult, IntegrationGateway, RouteType, TransportOutcome
from app.cims.foundation.rate_limit import DatabaseRateLimiter
from app.cims.foundation.registry import ProviderRegistryRepository
from app.cims.foundation.throttle import (
    backoff_delay,
    call_with_retry,
    parse_retry_after,
    wait_for_slot,
)
from app.db.base import Base
from app.reliability.retry import FailureClass

PG = os.environ.get("TEST_POSTGRES_URL")
BACKENDS = ["sqlite", pytest.param("pg", marks=pytest.mark.skipif(not PG, reason="no PostgreSQL"))]
SCHEMA = "cims_rl_test"


def run(tmp_path: Any, backend: str, body: Any) -> None:
    async def main() -> None:
        kwargs: dict[str, Any] = {}
        if backend == "pg":
            url = PG or ""
            kwargs = {"connect_args": {"server_settings": {"search_path": SCHEMA}}, "pool_size": 25}
            admin = create_async_engine(url)
            async with admin.begin() as c:
                await c.execute(text(f"DROP SCHEMA IF EXISTS {SCHEMA} CASCADE"))
                await c.execute(text(f"CREATE SCHEMA {SCHEMA}"))
            await admin.dispose()
        else:
            url = f"sqlite+aiosqlite:///{tmp_path / 'r.db'}"
        engine = create_async_engine(url, **kwargs)
        tables = [
            t
            for t in Base.metadata.sorted_tables
            if t.name == "cims_providers" or t.name.startswith("cims_rate_limit")
        ]
        async with engine.begin() as c:
            await c.run_sync(Base.metadata.create_all, tables=tables)
        sessions = async_sessionmaker(engine, expire_on_commit=False)
        async with sessions.begin() as session:
            repo = ProviderRegistryRepository(session)
            for provider in ("p1", "p2"):
                await repo.create_provider(
                    provider_id=provider, name=provider, category="test", supported_route_types=[]
                )
        try:
            await body(sessions)
        finally:
            await engine.dispose()

    asyncio.run(main())


@pytest.mark.parametrize("backend", BACKENDS)
def test_counters_are_atomic_and_providers_isolated(tmp_path: Any, backend: str) -> None:
    async def body(sessions: Any) -> None:
        limiter = DatabaseRateLimiter(sessions)
        assert (await limiter.reserve("p1", "op")).reason == "unconfigured"
        await limiter.configure("p1", windows={60: 5, 86400: 100}, source="test fixture")
        await limiter.configure("p2", "op", windows={60: 1}, source="test fixture")
        results = await asyncio.gather(*(limiter.acquire("p1", "op") for _ in range(20)))
        assert sum(results) == 5
        denied = await limiter.reserve("p1", "other-op")  # provider-wide window
        assert denied.reason == "window_exhausted" and 0 < denied.retry_after_seconds <= 60
        assert await limiter.acquire("p2", "op") is True

    run(tmp_path, backend, body)


@pytest.mark.parametrize("backend", BACKENDS)
def test_concurrency_penalty_and_cleanup(tmp_path: Any, backend: str) -> None:
    async def body(sessions: Any) -> None:
        now = [1000.0]
        limiter = DatabaseRateLimiter(sessions, clock=lambda: now[0], lease_seconds=30)
        await limiter.configure("p1", max_concurrency=2, source="test fixture")
        results = await asyncio.gather(*(limiter.reserve("p1", "op") for _ in range(10)))
        held = [r for r in results if r.allowed]
        assert len(held) == 2
        assert (await limiter.reserve("p1", "op")).reason == "concurrency"
        await limiter.release(held[0].lease_id or "")
        assert (await limiter.reserve("p1", "op")).allowed
        now[0] += 31
        assert await limiter.cleanup() == 2
        assert await limiter.penalize("p1", "op", 120) == 120
        blocked = await limiter.reserve("p1", "op")
        assert blocked.reason == "blocked" and blocked.retry_after_seconds == 120
        assert (await limiter.reserve("p1", "other")).allowed  # operation scope only
        assert await limiter.penalize("p1", "x") == 1
        assert await limiter.penalize("p1", "x") == 2

    run(tmp_path, backend, body)


def test_configuration_requires_source_and_positive_limits(tmp_path: Any) -> None:
    async def body(sessions: Any) -> None:
        limiter = DatabaseRateLimiter(sessions)
        for bad in (
            {"windows": {60: 1}, "source": " "},
            {"windows": {60: 0}, "source": "s"},
            {"source": "s"},
        ):
            with pytest.raises(ValueError):
                await limiter.configure("p1", **bad)
        await limiter.penalize("p1", "op", 0)
        assert (await limiter.reserve("p1", "op")).reason == "unconfigured"

    run(tmp_path, "sqlite", body)


class Throttled:
    route_type = RouteType.API

    async def invoke(self, *, operation_id: str, correlation_id: str, **_: Any) -> GatewayResult:
        return GatewayResult(
            TransportOutcome.REJECTED,
            "p1",
            operation_id,
            self.route_type,
            correlation_id,
            retry_after_seconds=90,
        )


class Allow:
    async def authorize(self, **_: Any) -> bool:
        return True


def test_gateway_records_429_releases_slot_and_waits_are_bounded(tmp_path: Any) -> None:
    async def body(sessions: Any) -> None:
        limiter = DatabaseRateLimiter(sessions, clock=lambda: 1000.0)
        await limiter.configure("p1", "op", windows={60: 10}, max_concurrency=1, source="test")
        gateway = IntegrationGateway({("p1", RouteType.API): Throttled()}, Allow(), limiter)
        call = dict(provider_id="p1", operation_id="op", route_type=RouteType.API, payload={})
        await gateway.invoke(**call, correlation_id="c")
        second = await gateway.invoke(**call, correlation_id="c")
        assert second.data["reason"] == "blocked" and second.retry_after_seconds == 90
        slept: list[float] = []

        async def sleep(seconds: float) -> None:
            slept.append(seconds)

        result = await wait_for_slot(limiter, "p1", "op", max_wait_seconds=10, sleep=sleep)
        assert not result.allowed and slept == []

    run(tmp_path, "sqlite", body)


class Failure(Exception):
    def __init__(self, kind: FailureClass, retry_after: float | None = None) -> None:
        self.failure_class, self.retry_after_seconds = kind, retry_after


@pytest.mark.parametrize(
    ("kind", "side_effect", "calls"),
    [
        (FailureClass.RATE_LIMIT, True, 3),
        (FailureClass.TRANSIENT, False, 3),
        (FailureClass.TRANSIENT, True, 1),
        (FailureClass.AUTHORIZATION, False, 1),
        (FailureClass.PERMANENT, False, 1),
        (FailureClass.INVALID_REQUEST, False, 1),
        (FailureClass.OUTCOME_UNCERTAIN, False, 1),
    ],
)
def test_retry_is_bounded_and_selective(kind: FailureClass, side_effect: bool, calls: int) -> None:
    seen: list[float] = []

    async def fail() -> None:
        seen.append(1)
        raise Failure(kind)

    async def sleep(_: float) -> None:
        return None

    with pytest.raises(Failure):
        asyncio.run(call_with_retry(fail, side_effect=side_effect, sleep=sleep))
    assert len(seen) == calls


def test_retry_after_is_honored_and_parsed() -> None:
    slept: list[float] = []

    async def sleep(seconds: float) -> None:
        slept.append(seconds)

    async def fail() -> None:
        raise Failure(FailureClass.RATE_LIMIT, 20)

    with pytest.raises(Failure):
        asyncio.run(call_with_retry(fail, side_effect=False, sleep=sleep, max_wait_seconds=30))
    assert len(slept) == 1 and slept[0] >= 20
    assert backoff_delay(50, rand=lambda: 1.0) == 30
    assert parse_retry_after("7") == 7
    assert parse_retry_after("Thu, 01 Jan 1970 00:01:00 GMT", now=0) == 60
    assert parse_retry_after("soon") is None and parse_retry_after("-1") is None
