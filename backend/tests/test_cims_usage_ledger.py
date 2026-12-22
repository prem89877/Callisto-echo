"""CM10 usage ledger tests. All prices are synthetic test values."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import replace
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.cims.redaction import AdminAccessDenied
from app.cims.usage import (
    UsageConflict,
    UsageInput,
    add_price,
    export_csv,
    monthly_summary,
    reconcile,
    record_usage,
    set_budget,
)
from app.db import models  # noqa: F401
from app.db.base import Base
from app.db.models.cims_webhooks_usage import UsageEventRow

AT = datetime(2026, 12, 10, tzinfo=UTC)


class Allow:
    async def allowed(self, *, actor_id: str, action: str) -> bool:
        return True


ADMIN = {"actor_id": "admin", "access": Allow()}
USAGE = UsageInput(
    event_id="u1",
    provider_id="p",
    operation_id="op",
    route_type="api",
    service_category="llm",
    quantity=Decimal(1500),
    unit="token",
    occurred_at=AT,
    status="accepted",
    correlation_id="c1",
    subject_ref="user-1",
)


def run(tmp_path: Path, body: Callable[[async_sessionmaker], Awaitable[None]]) -> None:
    async def main() -> None:
        engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'u.db'}")
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
        try:
            await body(async_sessionmaker(engine, expire_on_commit=False))
        finally:
            await engine.dispose()

    asyncio.run(main())


async def price(session, version: str = "v1", amount: str = "0.002") -> None:
    await add_price(
        session,
        provider_id="p",
        operation_id="*",
        unit="token",
        version=version,
        model="per_unit",
        price=Decimal(amount),
        per_quantity=Decimal(1000),
        currency="INR",
        source_ref="synthetic-test-price",
        effective_from=datetime(2026, 1, 1, tzinfo=UTC),
        **ADMIN,
    )


def test_unknown_price_stays_unknown(tmp_path: Path) -> None:
    async def body(factory) -> None:
        async with factory() as session:
            result = await record_usage(session, USAGE)
            assert (result.cost_state, result.amount, result.currency) == ("unknown", None, None)
            (line,) = await monthly_summary(session, "2026-12", **ADMIN)
            assert line.unknown_events == 1
            assert ",unknown,unknown," in await export_csv(session, "2026-12", **ADMIN)

    run(tmp_path, body)


def test_estimate_and_actual_are_separate_and_append_safe(tmp_path: Path) -> None:
    async def body(factory) -> None:
        async with factory() as session:
            await price(session)
            first = await record_usage(session, USAGE)
            assert (first.amount, first.currency) == (Decimal("0.003"), "INR")
            assert (await record_usage(session, USAGE)).created is False
            with pytest.raises(UsageConflict):
                await record_usage(session, replace(USAGE, quantity=Decimal(1)))
            line = {"event_id": "u1", "invoice_ref": "inv-1", "currency": "INR", **ADMIN}
            assert await reconcile(session, amount=Decimal("0.004"), **line) is True
            assert await reconcile(session, amount=Decimal("0.004"), **line) is False
            with pytest.raises(UsageConflict):
                await reconcile(session, amount=Decimal("9"), **line)
            (total,) = await monthly_summary(session, "2026-12", **ADMIN)
            assert (total.estimated, total.actual) == (Decimal("0.003"), Decimal("0.004"))
            row = (await session.execute(select(UsageEventRow))).scalar_one()
            assert row.estimated_nanos == 3_000_000  # never overwritten by the invoice

    run(tmp_path, body)


def test_failed_calls_and_conflicting_prices_are_not_guessed(tmp_path: Path) -> None:
    async def body(factory) -> None:
        async with factory() as session:
            await price(session)
            failed = await record_usage(session, replace(USAGE, status="uncertain"))
            assert failed.cost_state == "unknown"
            await price(session, "v2", "0.5")
            clash = await record_usage(session, replace(USAGE, event_id="u2"))
            assert clash.cost_state == "unknown"

    run(tmp_path, body)


def test_metadata_is_redacted_and_subject_needs_permission(tmp_path: Path) -> None:
    async def body(factory) -> None:
        async with factory() as session:
            await record_usage(
                session,
                replace(
                    USAGE,
                    metadata={
                        "api_key": "sk_abcdefghijk",
                        "prompt": "private words",
                        "note": "mail a@b.co Bearer abc.def",
                        "region": "in",
                    },
                ),
            )
            row = (await session.execute(select(UsageEventRow))).scalar_one()
            stored = str(row.details)
            for secret in ("sk_abc", "private words", "a@b.co", "abc.def"):
                assert secret not in stored
            assert row.details["region"] == "in"
            assert row.subject_ref is None
            assert "user-1" not in await export_csv(session, "2026-12", **ADMIN)

    run(tmp_path, body)


def test_budget_alerts_once(tmp_path: Path) -> None:
    async def body(factory) -> None:
        async with factory() as session:
            await price(session)
            await set_budget(
                session,
                budget_id="b",
                provider_id="p",
                currency="INR",
                limit=Decimal("0.006"),
                thresholds=(50, 100),
                **ADMIN,
            )
            assert (await record_usage(session, USAGE)).alerts == (50,)
            assert (await record_usage(session, replace(USAGE, event_id="u2"))).alerts == (100,)
            assert (await record_usage(session, replace(USAGE, event_id="u3"))).alerts == ()

    run(tmp_path, body)


def test_admin_access_fails_closed(tmp_path: Path) -> None:
    async def body(factory) -> None:
        async with factory() as session:
            with pytest.raises(AdminAccessDenied):
                await monthly_summary(session, "2026-12", actor_id="a", access=None)
            with pytest.raises(AdminAccessDenied):
                await export_csv(session, "2026-12", actor_id="", access=Allow())

    run(tmp_path, body)
