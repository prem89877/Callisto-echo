"""Hash-chain and persistence-failure behaviour on an in-memory SQLite database."""

import asyncio

import pytest
from sqlalchemy import delete, update
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.aisl.security_monitoring import (
    PostgreSQLUnavailable,
    SecurityEventInput,
    record_security_event,
    safe_record_event,
    verify_event_chain,
)
from app.db.models.aisl_security_monitoring import AislEventChainHead, AislSecurityEvent


def _event(tenant):
    return SecurityEventInput("aisl", "prompt_injection", "HIGH", "BLOCK", tenant_id=tenant)


def _verify_after(statement):
    async def scenario():
        engine = create_async_engine("sqlite+aiosqlite://")
        async with engine.begin() as conn:
            for model in (AislSecurityEvent, AislEventChainHead):
                await conn.run_sync(model.__table__.create)
        sessions = async_sessionmaker(engine, expire_on_commit=False)
        for tenant in ("a", "a", "b"):
            async with sessions() as session:
                await record_security_event(session, _event(tenant))
                await session.commit()
        if statement is not None:
            async with sessions() as session:
                await session.execute(statement)
                await session.commit()
        async with sessions() as session:
            result = (
                await verify_event_chain(session, "a"),
                await verify_event_chain(session, "b"),
            )
        await engine.dispose()
        return result

    return asyncio.run(scenario())


def test_untouched_chains_verify():
    assert _verify_after(None) == (True, True)


@pytest.mark.parametrize(
    "statement",
    [
        update(AislSecurityEvent)
        .where(AislSecurityEvent.tenant_id == "a")
        .values(action_taken="ALLOW"),
        delete(AislSecurityEvent).where(
            AislSecurityEvent.tenant_id == "a", AislSecurityEvent.chain_sequence == 1
        ),
        delete(AislSecurityEvent).where(
            AislSecurityEvent.tenant_id == "a", AislSecurityEvent.chain_sequence == 2
        ),
    ],
)
def test_tampering_is_detected_only_in_the_affected_tenant(statement):
    assert _verify_after(statement) == (False, True)


def test_database_outage_is_never_reported_as_success():
    def broken_factory():
        raise ConnectionError("database down")

    with pytest.raises(PostgreSQLUnavailable):
        asyncio.run(safe_record_event(broken_factory, _event("a")))
