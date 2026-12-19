"""Fixes for open findings 4-6 on real PostgreSQL (throw-away database only).

4: TRUNCATE refused on the nine append-only tables. 5: webhook event IDs are unique in the
database. 6: administrative access attempts (allowed and denied) are written as evidence.
"""

import asyncio
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.cims.webhook_events import record_webhook_event
from app.security.admin_access import (
    AdminAccessDenied,
    AdminGrant,
    authorize_admin_operation,
)
from tests.test_rls_user_isolation_sweep import URL, migrated  # noqa: F401  (fixture)

pytestmark = pytest.mark.skipif(not URL, reason="TEST_POSTGRES_URL not set (needs real PostgreSQL)")

ACTOR = uuid.uuid4()
SUBJECT = uuid.uuid4()


class _Provider:
    def __init__(self, grant: AdminGrant | None) -> None:
        self.grant = grant

    async def grant_for(self, **_: object) -> AdminGrant | None:
        return self.grant


def _grant(**changes: object) -> AdminGrant:
    base: dict[str, object] = {
        "actor_user_id": ACTOR,
        "role": "support",
        "permitted_operations": frozenset({"read_profile"}),
        "subject_user_id": SUBJECT,
        "expires_at": datetime.now(UTC) + timedelta(hours=1),
        "mfa_verified": True,
    }
    return AdminGrant(**{**base, **changes})  # type: ignore[arg-type]


def test_truncate_is_refused_on_every_append_only_table_and_webhook_events(
    migrated: str,  # noqa: F811
) -> None:
    async def body() -> None:
        engine = create_async_engine(migrated)
        async with engine.connect() as conn:
            tables = (
                (
                    await conn.execute(
                        text(
                            "SELECT DISTINCT c.relname FROM pg_trigger t JOIN pg_class c ON "
                            "c.oid=t.tgrelid WHERE NOT t.tgisinternal AND (t.tgname ILIKE "
                            "'%append%' OR t.tgname ILIKE '%immutab%' OR t.tgname ILIKE "
                            "'%no_update%' OR t.tgname ILIKE '%deny%')"
                        )
                    )
                )
                .scalars()
                .all()
            )
            assert len(tables) >= 10, tables  # nine audit tables + webhook_events
            await conn.rollback()
            for table in tables:
                trans = await conn.begin()
                with pytest.raises(DBAPIError, match="TRUNCATE is not allowed"):
                    await conn.execute(text(f'TRUNCATE TABLE public."{table}"'))
                await trans.rollback()
        await engine.dispose()

    asyncio.run(body())


def test_webhook_event_ids_are_unique_in_the_database_under_concurrency(
    migrated: str,  # noqa: F811
) -> None:
    async def body() -> None:
        engine = create_async_engine(migrated)
        factory = async_sessionmaker(engine, expire_on_commit=False)

        async def deliver(event_id: str) -> bool:
            async with factory() as session:
                first = await record_webhook_event(
                    session, provider="razorpay", event_id=event_id, event_type="payment.captured"
                )
                await session.commit()
                return first

        results = await asyncio.gather(*(deliver("evt_dup_1") for _ in range(10)))
        assert results.count(True) == 1 and results.count(False) == 9
        assert await deliver("evt_other") is True
        async with factory() as session:  # same id, other provider is a different event
            assert await record_webhook_event(
                session, provider="other", event_id="evt_dup_1", event_type="x"
            )
            await session.commit()
            for bad in ("", "x" * 129, "bad\nid"):
                with pytest.raises(ValueError):
                    await record_webhook_event(
                        session, provider="razorpay", event_id=bad, event_type="x"
                    )
        async with engine.connect() as conn:
            for verb in ("UPDATE webhook_events SET event_type='y'", "DELETE FROM webhook_events"):
                trans = await conn.begin()
                with pytest.raises(DBAPIError, match="append-only"):
                    await conn.execute(text(verb))
                await trans.rollback()
            for role in ("anon", "authenticated"):
                trans = await conn.begin()
                has = await conn.execute(
                    text("SELECT has_table_privilege(:r, 'public.webhook_events', 'SELECT')"),
                    {"r": role},
                )
                assert has.scalar() is False, role
                await trans.rollback()
        await engine.dispose()

    asyncio.run(body())


def test_admin_access_attempts_are_logged_allowed_and_denied(migrated: str) -> None:  # noqa: F811
    async def body() -> None:
        engine = create_async_engine(migrated)
        async with AsyncSession(engine) as session:
            provider = _Provider(_grant())
            await authorize_admin_operation(
                session,
                provider,
                actor_user_id=ACTOR,
                operation="read_profile",
                subject_user_id=SUBJECT,
                authentication_level="aal2",
                reason="support ticket 42",
            )
            for level, op in (("aal1", "read_profile"), ("aal2", "delete_account")):
                with pytest.raises(AdminAccessDenied):
                    await authorize_admin_operation(
                        session,
                        provider,
                        actor_user_id=ACTOR,
                        operation=op,
                        subject_user_id=SUBJECT,
                        authentication_level=level,
                        reason="should be denied",
                    )
            with pytest.raises(AdminAccessDenied):  # no grant at all is logged too
                await authorize_admin_operation(
                    session,
                    _Provider(None),
                    actor_user_id=ACTOR,
                    operation="read_profile",
                    subject_user_id=SUBJECT,
                    authentication_level="aal2",
                    reason="no grant",
                )
            await session.commit()
            rows = (
                await session.execute(
                    text(
                        "SELECT result, operation, mfa_verified FROM administrative_access_events "
                        "WHERE actor_user_id = :a ORDER BY occurred_at, result"
                    ),
                    {"a": ACTOR},
                )
            ).all()
        await engine.dispose()
        assert sorted(r[0] for r in rows) == ["ALLOWED", "DENIED", "DENIED", "DENIED"]
        assert [r for r in rows if r[0] == "ALLOWED"][0][1] == "read_profile"

    asyncio.run(body())
