"""Audit retention on real PostgreSQL: only expired rows go, other tenants and chains stay intact.

Skipped unless TEST_POSTGRES_URL points at a THROW-AWAY PostgreSQL database. Reuses the module
fixtures of ``test_aisl_postgres_integration`` (public schema dropped, migrations to head).
Scope: the AISL purge function. ``security_audit_events`` has its own purge (migration 0030),
tested in ``test_security_audit_purge_postgres.py``.
"""

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.aisl.security_monitoring import (
    purge_expired_security_data,
    safe_record_event,
    verify_event_chain,
)
from tests.test_aisl_postgres_integration import (  # noqa: F401  (fixtures and helpers)
    EV_TRIGGER,
    URL,
    _as_role,
    _ev,
    _tenant,
    _with_triggers_off,
    engine,
    factory,
    migrated,
)

pytestmark = pytest.mark.skipif(not URL, reason="TEST_POSTGRES_URL not set (needs real PostgreSQL)")


async def _count(factory, tenant: str) -> int:  # noqa: F811
    async with factory() as s:
        return int(
            (
                await s.execute(
                    text("SELECT count(*) FROM aisl_security_events WHERE tenant_id=:t"),
                    {"t": tenant},
                )
            ).scalar()
            or 0
        )


@pytest.mark.asyncio
async def test_purge_is_tenant_neutral_and_never_touches_unexpired_rows(factory) -> None:  # noqa: F811
    a, b = _tenant("ret-a"), _tenant("ret-b")
    for i in range(4):
        await safe_record_event(factory, _ev(a, i))
        await safe_record_event(factory, _ev(b, i))
    await _with_triggers_off(
        factory,
        "aisl_security_events",
        EV_TRIGGER,
        "UPDATE aisl_security_events SET retention_expires_at=now()-interval '1 day' "
        "WHERE tenant_id=:t AND chain_sequence<=2",
        t=a,
    )
    async with factory() as s:
        await purge_expired_security_data(s)
    assert await _count(factory, a) == 2  # only the 2 expired rows of A are gone
    assert await _count(factory, b) == 4  # tenant B untouched
    async with factory() as s:
        assert await verify_event_chain(s, a)
        assert await verify_event_chain(s, b)
    async with factory() as s:  # a second purge removes nothing more
        await purge_expired_security_data(s)
    assert await _count(factory, a) == 2


async def _try_delete(factory, tenant: str, marker: bool) -> None:  # noqa: F811
    async with factory() as s:
        if marker:
            await s.execute(text("SELECT set_config('aisl.retention_purge','on',true)"))
        try:
            await s.execute(
                text("DELETE FROM aisl_security_events WHERE tenant_id=:t"), {"t": tenant}
            )
            await s.commit()
        except DBAPIError:
            await s.rollback()
            raise


@pytest.mark.asyncio
async def test_direct_delete_of_an_unexpired_event_is_refused_without_the_purge_marker(
    factory,  # noqa: F811
) -> None:
    tenant = _tenant("ret-direct")
    await safe_record_event(factory, _ev(tenant, 0))
    with pytest.raises(DBAPIError):
        await _try_delete(factory, tenant, marker=False)
    assert await _count(factory, tenant) == 1


@pytest.mark.asyncio
async def test_direct_delete_of_an_unexpired_event_is_refused_even_with_the_purge_marker(
    factory,  # noqa: F811
) -> None:
    tenant = _tenant("ret-marker")
    await safe_record_event(factory, _ev(tenant, 0))
    with pytest.raises(DBAPIError):
        await _try_delete(factory, tenant, marker=True)
    assert await _count(factory, tenant) == 1


@pytest.mark.asyncio
async def test_client_and_api_roles_cannot_purge_or_delete_audit_rows(engine) -> None:  # noqa: F811
    denied = (
        "DELETE FROM aisl_security_events",
        "TRUNCATE aisl_security_events",
        "DELETE FROM aisl_forensic_evidence",
        "DELETE FROM security_audit_events",
        "TRUNCATE security_audit_events",
    )
    purge = "SELECT aisl_purge_expired_security_data()"
    allowed: list[tuple[str, str]] = []
    for role in ("anon", "authenticated", "service_role"):
        for sql in denied:
            if await _as_role(engine, role, sql):
                allowed.append((role, sql))
    assert allowed == []
    # The purge function is the only allowed path: granted to service_role (backend), not clients.
    assert not await _as_role(engine, "anon", purge)
    assert not await _as_role(engine, "authenticated", purge)
    assert await _as_role(engine, "service_role", purge)
