"""Policy-gated purge of ``security_audit_events`` on real PostgreSQL (D-141 / G1).

Skipped unless TEST_POSTGRES_URL points at a THROW-AWAY database. Reuses the module fixtures of
``test_aisl_postgres_integration`` (public schema dropped, migrations to head). The round-trip test
also needs MIGRATION_ROUNDTRIP_URL (a fresh throw-away DB, e.g. ce24) and uses the local auth stub.
"""

import asyncio
import os
import uuid
from pathlib import Path

import pytest
from alembic import command
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import create_async_engine

from app.core import config as config_module
from app.security.audit import purge_expired_security_audit_events
from tests.test_aisl_postgres_integration import (  # noqa: F401  (fixtures and helpers)
    URL,
    _as_role,
    engine,
    factory,
    migrated,
)
from tests.test_migrations import make_config
from tests.test_rls_postgres import STUBS

pytestmark = pytest.mark.skipif(not URL, reason="TEST_POSTGRES_URL not set (needs real PostgreSQL)")
ROUNDTRIP_URL = os.environ.get("MIGRATION_ROUNDTRIP_URL")
PURGE = "SELECT public.security_audit_events_purge_expired()"
MARKER = "SELECT set_config('app.security_audit_purge','on',true)"
EXPIRED = "now() - interval '1 day'"
FUTURE = "now() + interval '30 days'"
TBL = "security_audit_events"


async def _seed(factory, user: uuid.UUID, seq: int, retention: str | None) -> None:  # noqa: F811
    async with factory() as s:
        await s.execute(
            text("INSERT INTO auth.users (id) VALUES (:u) ON CONFLICT DO NOTHING"), {"u": user}
        )
        await s.execute(
            text(
                f"INSERT INTO {TBL} (id, user_id, event_sequence, architecture, "
                "event_type, outcome, retention_until, details, occurred_at) VALUES "
                f"(:id, :u, :n, 'AISL', 'test', 'success', {retention or 'NULL'}, '{{}}', now())"
            ),
            {"id": uuid.uuid4(), "u": user, "n": seq},
        )
        await s.commit()


async def _count(factory, user: uuid.UUID) -> int:  # noqa: F811
    async with factory() as s:
        row = await s.execute(text(f"SELECT count(*) FROM {TBL} WHERE user_id=:u"), {"u": user})
        return int(row.scalar_one())


async def _purge_all(factory) -> int:  # noqa: F811
    async with factory() as s:
        return await purge_expired_security_audit_events(s)


async def _owner_exec(factory, sql: str, marker: bool, **params) -> None:  # noqa: F811
    async with factory() as s:
        try:
            if marker:
                await s.execute(text(MARKER))
            await s.execute(text(sql), params)
            await s.commit()
        except DBAPIError:
            await s.rollback()
            raise


@pytest.mark.asyncio
async def test_purge_deletes_only_expired_and_returns_count(factory) -> None:  # noqa: F811
    await _purge_all(factory)  # clear leftovers of other tests
    u = uuid.uuid4()
    for seq, ret in enumerate([EXPIRED, EXPIRED, FUTURE, None], start=1):
        await _seed(factory, u, seq, ret)
    assert await _purge_all(factory) == 2
    assert await _count(factory, u) == 2
    async with factory() as s:
        sql = f"SELECT retention_until IS NULL FROM {TBL} WHERE user_id=:u"
        rows = (await s.execute(text(sql), {"u": u})).scalars().all()
    assert sorted(rows) == [False, True]  # the unexpired and the NULL-retention row remain
    assert await _purge_all(factory) == 0


@pytest.mark.asyncio
async def test_marker_alone_never_deletes_unexpired_or_null_rows_even_for_owner(
    factory,  # noqa: F811
) -> None:
    await _purge_all(factory)
    fut, nul, exp = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    await _seed(factory, fut, 1, FUTURE)
    await _seed(factory, nul, 1, None)
    await _seed(factory, exp, 1, EXPIRED)
    delete = f"DELETE FROM {TBL} WHERE user_id=:u"
    for user in (fut, nul):
        with pytest.raises(DBAPIError):
            await _owner_exec(factory, delete, True, u=user)
        assert await _count(factory, user) == 1
    with pytest.raises(DBAPIError):  # expired row, but no marker: still refused
        await _owner_exec(factory, delete, False, u=exp)
    assert await _count(factory, exp) == 1
    await _owner_exec(factory, delete, True, u=exp)  # marker AND expired: the only open path
    assert await _count(factory, exp) == 0


@pytest.mark.asyncio
async def test_marker_is_reset_after_purge(factory) -> None:  # noqa: F811
    async with factory() as s:
        await s.execute(text(PURGE))
        sql = "SELECT current_setting('app.security_audit_purge', true)"
        marker = (await s.execute(text(sql))).scalar()
        await s.rollback()
    assert marker in (None, "", "off")


@pytest.mark.asyncio
async def test_update_and_truncate_stay_blocked_and_roles_are_limited(
    factory,  # noqa: F811
    engine,  # noqa: F811
) -> None:
    await _purge_all(factory)
    u = uuid.uuid4()
    await _seed(factory, u, 1, EXPIRED)
    await _seed(factory, u, 2, FUTURE)
    update = f"UPDATE {TBL} SET outcome='x' WHERE user_id=:u"
    for marker in (False, True):  # UPDATE refused for the owner, with or without the marker
        with pytest.raises(DBAPIError):
            await _owner_exec(factory, update, marker, u=u)
    with pytest.raises(DBAPIError):
        await _owner_exec(factory, f"TRUNCATE {TBL}", True)
    assert await _count(factory, u) == 2
    row = f"WHERE user_id='{u}'"
    for role in ("anon", "authenticated"):
        assert not await _as_role(engine, role, PURGE)
        assert not await _as_role(engine, role, f"DELETE FROM {TBL} WHERE false")
        assert not await _as_role(engine, role, f"DELETE FROM {TBL} {row}")
    assert await _as_role(engine, "service_role", PURGE)
    assert not await _as_role(engine, "service_role", f"UPDATE {TBL} SET outcome='x' {row}")
    assert not await _as_role(engine, "service_role", f"TRUNCATE {TBL}")
    assert not await _as_role(engine, "service_role", f"DELETE FROM {TBL} {row}")
    assert not await _as_role(engine, "service_role", f"SELECT 1 FROM {TBL} LIMIT 1")
    async with engine.connect() as conn:  # SECURITY DEFINER (no table grants), search_path fixed
        sql = (
            "SELECT prosecdef, proconfig::text FROM pg_proc "
            "WHERE proname='security_audit_events_purge_expired'"
        )
        meta = (await conn.execute(text(sql))).one()
    assert meta[0] is True and "search_path" in meta[1]
    assert await _count(factory, u) == 2


@pytest.mark.asyncio
async def test_other_users_rows_and_rls_unchanged_after_purge(factory, engine) -> None:  # noqa: F811
    await _purge_all(factory)
    a, b, c = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    await _seed(factory, a, 1, EXPIRED)
    await _seed(factory, a, 2, FUTURE)
    await _seed(factory, b, 1, FUTURE)
    await _seed(factory, c, 1, None)
    assert await _purge_all(factory) == 1
    assert [await _count(factory, x) for x in (a, b, c)] == [1, 1, 1]
    for user in (a, b):
        async with engine.connect() as conn:
            tx = await conn.begin()
            await conn.execute(text("SET LOCAL ROLE authenticated"))
            claim = "SELECT set_config('request.jwt.claim.sub', :u, true)"
            await conn.execute(text(claim), {"u": str(user)})
            seen = (await conn.execute(text(f"SELECT DISTINCT user_id FROM {TBL}"))).scalars().all()
            await tx.rollback()
        assert seen == [user]  # RLS: each user sees only their own surviving rows


async def _revision(eng) -> str | None:
    async with eng.connect() as conn:
        return (await conn.execute(text("SELECT version_num FROM alembic_version"))).scalar()


async def _state(eng) -> tuple[bool, bool]:
    fn_sql = "SELECT to_regproc('public.security_audit_events_purge_expired') IS NOT NULL"
    gate_sql = (
        "SELECT prosrc LIKE '%app.security_audit_purge%' FROM pg_proc "
        "WHERE proname='deny_security_audit_events_mutation'"
    )
    async with eng.connect() as conn:
        fn = (await conn.execute(text(fn_sql))).scalar()
        gate = (await conn.execute(text(gate_sql))).scalar()
    return bool(fn), bool(gate)


@pytest.mark.skipif(not ROUNDTRIP_URL, reason="MIGRATION_ROUNDTRIP_URL not set (fresh DB)")
def test_migration_0030_upgrade_downgrade_upgrade_on_fresh_db(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert ROUNDTRIP_URL is not None and ROUNDTRIP_URL != URL
    monkeypatch.setattr(config_module, "BASE_DIR", tmp_path)
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("DATABASE_URL", ROUNDTRIP_URL)

    async def run(fn):
        eng = create_async_engine(ROUNDTRIP_URL)
        try:
            return await fn(eng)
        finally:
            await eng.dispose()

    async def prepare(eng) -> None:
        async with eng.begin() as conn:
            for statement in STUBS:
                await conn.execute(text(statement))

    asyncio.run(run(prepare))
    cfg = make_config()
    command.upgrade(cfg, "0030")
    assert asyncio.run(run(_revision)) == "0030" and asyncio.run(run(_state)) == (True, True)
    command.downgrade(cfg, "-1")
    assert asyncio.run(run(_revision)) == "0029" and asyncio.run(run(_state)) == (False, False)
    command.upgrade(cfg, "0030")
    assert asyncio.run(run(_revision)) == "0030" and asyncio.run(run(_state)) == (True, True)
