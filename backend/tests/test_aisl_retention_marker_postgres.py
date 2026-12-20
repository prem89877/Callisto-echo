"""AISL retention marker is tied to retention_expires_at (migration 0031, G2) on real PostgreSQL.

Skipped unless TEST_POSTGRES_URL points at a THROW-AWAY database. Reuses the module fixtures of
``test_aisl_postgres_integration``. The round-trip test also needs MIGRATION_ROUNDTRIP_URL.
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

from app.aisl.security_monitoring import (
    purge_expired_security_data,
    safe_record_event,
    verify_event_chain,
)
from app.core import config as config_module
from tests.test_aisl_postgres_integration import (  # noqa: F401  (fixtures and helpers)
    EV_TRIGGER,
    URL,
    _ev,
    _tenant,
    _with_triggers_off,
    engine,
    factory,
    migrated,
)
from tests.test_migrations import make_config
from tests.test_rls_postgres import STUBS

pytestmark = pytest.mark.skipif(not URL, reason="TEST_POSTGRES_URL not set (needs real PostgreSQL)")
ROUNDTRIP_URL = os.environ.get("MIGRATION_ROUNDTRIP_URL")
MARKER = "SELECT set_config('aisl.retention_purge','on',true)"
EV_DELETE = "DELETE FROM aisl_security_events WHERE tenant_id=:t"
REV_DELETE = "DELETE FROM aisl_security_reviews WHERE review_id=:r"


async def _exec(factory, sql: str, marker: bool, **params) -> None:  # noqa: F811
    async with factory() as s:
        try:
            if marker:
                await s.execute(text(MARKER))
            await s.execute(text(sql), params)
            await s.commit()
        except DBAPIError:
            await s.rollback()
            raise


async def _scalar(factory, sql: str, **params) -> int:  # noqa: F811
    async with factory() as s:
        return int((await s.execute(text(sql), params)).scalar_one())


async def _events(factory, tenant: str) -> int:  # noqa: F811
    sql = "SELECT count(*) FROM aisl_security_events WHERE tenant_id=:t"
    return await _scalar(factory, sql, t=tenant)


async def _expire(factory, tenant: str, upto: int) -> None:  # noqa: F811
    await _with_triggers_off(
        factory,
        "aisl_security_events",
        EV_TRIGGER,
        "UPDATE aisl_security_events SET retention_expires_at=now()-interval '1 day' "
        "WHERE tenant_id=:t AND chain_sequence<=:n",
        t=tenant,
        n=upto,
    )


@pytest.mark.asyncio
async def test_marker_alone_cannot_delete_unexpired_event(factory) -> None:  # noqa: F811
    t = _tenant("g2-unexp")
    await safe_record_event(factory, _ev(t, 0))
    with pytest.raises(DBAPIError):
        await _exec(factory, EV_DELETE, True, t=t)
    assert await _events(factory, t) == 1


@pytest.mark.asyncio
async def test_direct_delete_needs_marker_and_expiry_both(factory) -> None:  # noqa: F811
    t = _tenant("g2-both")
    await safe_record_event(factory, _ev(t, 0))
    await _expire(factory, t, 1)
    with pytest.raises(DBAPIError):  # expired but no marker
        await _exec(factory, EV_DELETE, False, t=t)
    assert await _events(factory, t) == 1
    await _exec(factory, EV_DELETE, True, t=t)  # marker AND expired: the only open path
    assert await _events(factory, t) == 0


@pytest.mark.asyncio
async def test_update_and_truncate_stay_blocked_even_with_marker(factory) -> None:  # noqa: F811
    t = _tenant("g2-upd")
    await safe_record_event(factory, _ev(t, 0))
    await _expire(factory, t, 1)
    cases = (
        ("UPDATE aisl_security_events SET severity='LOW' WHERE tenant_id=:t", {"t": t}),
        ("TRUNCATE aisl_security_events", {}),
    )
    for sql, params in cases:
        for marker in (False, True):
            with pytest.raises(DBAPIError):
                await _exec(factory, sql, marker, **params)
    assert await _events(factory, t) == 1


async def _review(factory, expiry: str) -> str:  # noqa: F811
    rid = str(uuid.uuid4())
    async with factory() as s:
        await s.execute(
            text(
                "INSERT INTO aisl_security_reviews (review_id, threat_type, review_label, "
                f"reviewer_user_id, retention_expires_at) VALUES (:r,'x','TP','rev',{expiry})"
            ),
            {"r": rid},
        )
        await s.commit()
    return rid


@pytest.mark.asyncio
async def test_reviews_table_is_gated_the_same_way(factory) -> None:  # noqa: F811
    fut = await _review(factory, "now() + interval '30 days'")
    exp = await _review(factory, "now() - interval '1 day'")
    count = "SELECT count(*) FROM aisl_security_reviews WHERE review_id=:r"
    with pytest.raises(DBAPIError):
        await _exec(factory, REV_DELETE, True, r=fut)
    with pytest.raises(DBAPIError):
        await _exec(factory, REV_DELETE, False, r=exp)
    assert await _scalar(factory, count, r=fut) == 1 and await _scalar(factory, count, r=exp) == 1
    await _exec(factory, REV_DELETE, True, r=exp)
    assert await _scalar(factory, count, r=exp) == 0
    assert await _scalar(factory, count, r=fut) == 1


@pytest.mark.asyncio
async def test_purge_function_still_works_chain_valid_and_marker_reset(factory) -> None:  # noqa: F811
    a, b = _tenant("g2-a"), _tenant("g2-b")
    for i in range(4):
        await safe_record_event(factory, _ev(a, i))
        await safe_record_event(factory, _ev(b, i))
    await _expire(factory, a, 2)
    async with factory() as s:
        await purge_expired_security_data(s)
    assert await _events(factory, a) == 2 and await _events(factory, b) == 4
    async with factory() as s:
        assert await verify_event_chain(s, a) and await verify_event_chain(s, b)
    async with factory() as s:
        await s.execute(text("SELECT * FROM aisl_purge_expired_security_data()"))
        sql = "SELECT current_setting('aisl.retention_purge', true)"
        marker = (await s.execute(text(sql))).scalar()
        await s.rollback()
    assert marker in (None, "", "off")


async def _revision(eng) -> str | None:
    async with eng.connect() as conn:
        return (await conn.execute(text("SELECT version_num FROM alembic_version"))).scalar()


async def _tied(eng) -> bool:
    sql = (
        "SELECT prosrc LIKE '%retention_expires_at%' FROM pg_proc "
        "WHERE proname='aisl_reject_security_event_mutation'"
    )
    async with eng.connect() as conn:
        return bool((await conn.execute(text(sql))).scalar())


@pytest.mark.skipif(not ROUNDTRIP_URL, reason="MIGRATION_ROUNDTRIP_URL not set (fresh DB)")
def test_migration_0031_upgrade_downgrade_upgrade_on_fresh_db(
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
    command.upgrade(cfg, "0031")  # pinned: later revisions have their own round-trip tests
    assert asyncio.run(run(_revision)) == "0031" and asyncio.run(run(_tied)) is True
    command.downgrade(cfg, "-1")
    assert asyncio.run(run(_revision)) == "0030" and asyncio.run(run(_tied)) is False
    command.upgrade(cfg, "0031")
    assert asyncio.run(run(_revision)) == "0031" and asyncio.run(run(_tied)) is True
