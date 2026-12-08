"""Real PostgreSQL Row Level Security tests.

Skipped unless TEST_POSTGRES_URL points at a THROW-AWAY PostgreSQL database
(e.g. ``postgresql+asyncpg://postgres:pw@localhost:5432/rls_test``). The database is given
minimal Supabase stand-ins (``auth.users``, ``auth.uid()``, ``authenticated`` role) and the
real migrations are applied. The connecting role must be allowed to ``SET ROLE authenticated``.
"""

import asyncio
import os
import uuid
from pathlib import Path

import pytest
from alembic import command
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core import config as config_module
from app.db.models.user_data import BrowserProfile, PaymentRecord
from app.db.rls import attach_user_context
from app.security.ownership import owned_select
from tests.test_migrations import make_config

URL = os.environ.get("TEST_POSTGRES_URL")
pytestmark = pytest.mark.skipif(not URL, reason="TEST_POSTGRES_URL not set (needs real PostgreSQL)")

USER_A = uuid.UUID("11111111-1111-4111-8111-111111111111")
USER_B = uuid.UUID("22222222-2222-4222-8222-222222222222")

STUBS = [
    "DROP SCHEMA IF EXISTS public CASCADE",
    "CREATE SCHEMA public",
    "DROP SCHEMA IF EXISTS auth CASCADE",
    "CREATE SCHEMA auth",
    "CREATE TABLE auth.users (id uuid PRIMARY KEY)",
    "CREATE OR REPLACE FUNCTION auth.uid() RETURNS uuid LANGUAGE sql STABLE AS "
    "$$ SELECT nullif(current_setting('request.jwt.claim.sub', true), '')::uuid $$",
    "DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='authenticated') "
    "THEN CREATE ROLE authenticated NOLOGIN; END IF; END $$",
    "GRANT USAGE ON SCHEMA public, auth TO authenticated",
    "GRANT EXECUTE ON FUNCTION auth.uid() TO authenticated",
    f"INSERT INTO auth.users VALUES ('{USER_A}'), ('{USER_B}')",
]


@pytest.fixture
def factory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> async_sessionmaker[AsyncSession]:
    assert URL is not None
    monkeypatch.setattr(config_module, "BASE_DIR", tmp_path)
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("DATABASE_URL", URL)

    async def prepare() -> None:
        engine = create_async_engine(URL)
        async with engine.begin() as connection:
            for statement in STUBS:
                await connection.execute(text(statement))
        await engine.dispose()

    asyncio.run(prepare())
    command.upgrade(make_config(), "head")
    engine = create_async_engine(URL)
    return async_sessionmaker(engine, expire_on_commit=False)


def as_user(factory: async_sessionmaker[AsyncSession], user: uuid.UUID) -> AsyncSession:
    session = factory()
    assert attach_user_context(session, user)
    return session


PROFILE = {
    "device_id": "device-0001",
    "label": "L",
    "site_domain": "example.com",
    "status": "active",
}


def test_user_sees_only_own_rows_even_without_application_filter(
    factory: async_sessionmaker[AsyncSession],
) -> None:
    async def body() -> None:
        async with as_user(factory, USER_A) as s:
            s.add(BrowserProfile(user_id=USER_A, **PROFILE))
            await s.commit()
        async with as_user(factory, USER_B) as s:
            s.add(BrowserProfile(user_id=USER_B, **PROFILE))
            await s.commit()
        async with as_user(factory, USER_A) as s:
            # Deliberately no WHERE clause: RLS alone must restrict the rows.
            rows = (await s.execute(text("SELECT user_id FROM browser_profiles"))).all()
            assert [r[0] for r in rows] == [USER_A]

    asyncio.run(body())


def test_user_cannot_insert_row_for_another_user(factory: async_sessionmaker[AsyncSession]) -> None:
    async def body() -> None:
        async with as_user(factory, USER_A) as s:
            s.add(BrowserProfile(user_id=USER_B, **PROFILE))
            with pytest.raises(DBAPIError):
                await s.commit()

    asyncio.run(body())


def test_user_cannot_update_or_delete_other_users_row(
    factory: async_sessionmaker[AsyncSession],
) -> None:
    async def body() -> None:
        async with as_user(factory, USER_B) as s:
            s.add(BrowserProfile(user_id=USER_B, **PROFILE))
            await s.commit()
        async with as_user(factory, USER_A) as s:
            updated = await s.execute(text("UPDATE browser_profiles SET label='x'"))
            deleted = await s.execute(text("DELETE FROM browser_profiles"))
            assert updated.rowcount == 0 and deleted.rowcount == 0
            await s.commit()
        async with as_user(factory, USER_B) as s:
            rows = (await s.execute(owned_select(BrowserProfile, USER_B))).scalars().all()
            assert len(rows) == 1 and rows[0].label == "L"

    asyncio.run(body())


def test_audit_log_is_append_only(factory: async_sessionmaker[AsyncSession]) -> None:
    async def body() -> None:
        async with as_user(factory, USER_A) as s:
            await s.execute(
                text(
                    "INSERT INTO audit_logs (id, user_id, action, resource_type, outcome, details) "
                    "VALUES (gen_random_uuid(), :u, 'a', 'r', 'success', '{}')"
                ),
                {"u": USER_A},
            )
            await s.commit()
        async with as_user(factory, USER_A) as s:
            with pytest.raises(DBAPIError):
                await s.execute(text("DELETE FROM audit_logs"))
        async with as_user(factory, USER_A) as s:
            with pytest.raises(DBAPIError):
                await s.execute(text("UPDATE audit_logs SET action='x'"))

    asyncio.run(body())


def test_payment_history_cannot_be_deleted_by_user(
    factory: async_sessionmaker[AsyncSession],
) -> None:
    async def body() -> None:
        async with as_user(factory, USER_A) as s:
            s.add(PaymentRecord(user_id=USER_A, amount_minor=100, currency="USD", status="paid"))
            await s.commit()
        async with as_user(factory, USER_A) as s:
            with pytest.raises(DBAPIError):
                await s.execute(text("DELETE FROM payment_records"))

    asyncio.run(body())


def test_role_and_claims_reapplied_after_commit(factory: async_sessionmaker[AsyncSession]) -> None:
    async def body() -> None:
        async with as_user(factory, USER_A) as s:
            await s.execute(text("SELECT 1"))
            await s.commit()
            role = (await s.execute(text("SELECT current_user"))).scalar_one()
            sub = (await s.execute(text("SELECT auth.uid()"))).scalar_one()
            assert role == "authenticated" and sub == USER_A

    asyncio.run(body())
