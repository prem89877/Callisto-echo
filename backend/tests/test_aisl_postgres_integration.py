"""AISL PostgreSQL integration tests (event chain, immutability, grants, retention).

Skipped unless TEST_POSTGRES_URL points at a THROW-AWAY PostgreSQL database (never Supabase
production). The fixture DROPS and recreates the ``public`` and ``auth`` schemas, adds
Supabase-like stand-ins (``auth.users``, ``auth.uid()``, roles ``anon``, ``authenticated``,
``service_role``) and applies the real migrations to head.

Findings 1, 2 and 4 of the 2026-12-11 review are fixed by migration 0017 and covered below
(open-incident evidence kept, forked chain sequence rejected, purge marker reset).
"""

import asyncio
import base64
import os
import uuid
from datetime import UTC, datetime
from pathlib import Path

import pytest
import pytest_asyncio
from alembic import command
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.aisl.security_monitoring import (
    AislSecurityAlert,
    ForensicCipher,
    IncidentAssessment,
    PostgreSQLUnavailable,
    SecurityEventInput,
    open_incident,
    purge_expired_security_data,
    safe_record_event,
    store_forensic_evidence,
    verify_event_chain,
)
from app.core import config as config_module
from tests.test_migrations import make_config

URL = os.environ.get("TEST_POSTGRES_URL")
pytestmark = pytest.mark.skipif(not URL, reason="TEST_POSTGRES_URL not set (needs real PostgreSQL)")

SETUP = [
    "DROP SCHEMA IF EXISTS public CASCADE",
    "CREATE SCHEMA public",
    "DROP SCHEMA IF EXISTS auth CASCADE",
    "CREATE SCHEMA auth",
    "CREATE TABLE auth.users (id uuid PRIMARY KEY)",
    "CREATE OR REPLACE FUNCTION auth.uid() RETURNS uuid LANGUAGE sql STABLE AS "
    "$$ SELECT nullif(current_setting('request.jwt.claim.sub', true), '')::uuid $$",
    "DO $$ BEGIN "
    "IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='anon') THEN CREATE ROLE anon NOLOGIN; END IF; "  # noqa: E501
    "IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='authenticated') THEN CREATE ROLE authenticated NOLOGIN; END IF; "  # noqa: E501
    "IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='service_role') THEN CREATE ROLE service_role NOLOGIN BYPASSRLS; END IF; "  # noqa: E501
    "END $$",
    "GRANT USAGE ON SCHEMA public, auth TO anon, authenticated, service_role",
    "GRANT EXECUTE ON FUNCTION auth.uid() TO anon, authenticated, service_role",
]


@pytest.fixture(scope="module")
def migrated() -> None:
    assert URL is not None
    os.environ["APP_ENV"] = "test"
    os.environ["DATABASE_URL"] = URL
    old_base = config_module.BASE_DIR
    config_module.BASE_DIR = Path(__import__("tempfile").mkdtemp())

    async def prepare() -> None:
        engine = create_async_engine(URL)
        async with engine.begin() as conn:
            for statement in SETUP:
                await conn.execute(text(statement))
        await engine.dispose()

    asyncio.run(prepare())
    command.upgrade(make_config(), "head")
    yield
    config_module.BASE_DIR = old_base


@pytest_asyncio.fixture
async def engine(migrated):
    eng = create_async_engine(URL, pool_size=30)
    yield eng
    await eng.dispose()


@pytest.fixture
def factory(engine) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(engine, expire_on_commit=False)


def _ev(tenant: str, n: int = 0) -> SecurityEventInput:
    return SecurityEventInput(
        "AISL", "PROMPT_INJECTION", "HIGH", "BLOCKED", tenant_id=tenant, trace_id=f"tr{n}"
    )


def _tenant(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:8]}"


async def _as_role(engine, role: str, sql: str) -> bool:
    """True if the statement is allowed for the role (always rolled back)."""
    async with engine.connect() as conn:
        tx = await conn.begin()
        try:
            await conn.execute(text(f"SET LOCAL ROLE {role}"))
            await conn.execute(text(sql))
            return True
        except Exception:
            return False
        finally:
            await tx.rollback()


async def _with_triggers_off(factory, tbl: str, trigger: str, sql: str, **params) -> None:
    """Simulate a DB-level attacker/superuser (test only)."""
    async with factory() as s:
        await s.execute(text(f"ALTER TABLE {tbl} DISABLE TRIGGER {trigger}"))
        await s.execute(text(sql), params)
        await s.execute(text(f"ALTER TABLE {tbl} ENABLE TRIGGER {trigger}"))
        await s.commit()


EV_TRIGGER = "trg_aisl_security_events_immutable"


@pytest.mark.asyncio
async def test_all_aisl_tables_have_rls_and_force_rls(factory) -> None:
    async with factory() as s:
        rows = (
            (
                await s.execute(
                    text(
                        "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace "  # noqa: E501
                        "WHERE n.nspname='public' AND c.relkind='r' AND c.relname LIKE 'aisl%' "
                        "AND NOT (c.relrowsecurity AND c.relforcerowsecurity)"
                    )
                )
            )
            .scalars()
            .all()
        )
        total = (
            await s.execute(
                text(
                    "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace "
                    "WHERE n.nspname='public' AND c.relkind='r' AND c.relname LIKE 'aisl%'"
                )
            )
        ).scalar()
    assert total >= 19 and rows == []


@pytest.mark.asyncio
async def test_client_roles_cannot_read_aisl_tables_or_run_purge(engine) -> None:
    for role in ("anon", "authenticated"):
        for tbl in (
            "aisl_security_events",
            "aisl_forensic_evidence",
            "aisl_event_chain_heads",
            "aisl_jailbreak_signatures",
        ):
            assert not await _as_role(engine, role, f"SELECT 1 FROM {tbl} LIMIT 1"), (role, tbl)
        assert not await _as_role(engine, role, "SELECT aisl_purge_expired_security_data()"), role


@pytest.mark.asyncio
async def test_service_role_is_append_only_on_events(engine) -> None:
    assert await _as_role(engine, "service_role", "SELECT 1 FROM aisl_security_events LIMIT 1")
    assert not await _as_role(
        engine, "service_role", "UPDATE aisl_security_events SET severity='LOW' WHERE false"
    )
    assert not await _as_role(
        engine, "service_role", "DELETE FROM aisl_security_events WHERE false"
    )
    assert not await _as_role(
        engine, "service_role", "DELETE FROM aisl_forensic_evidence WHERE false"
    )
    assert not await _as_role(
        engine, "service_role", "DELETE FROM aisl_event_chain_heads WHERE false"
    )


@pytest.mark.asyncio
async def test_event_update_and_delete_blocked_by_trigger(factory) -> None:
    t = _tenant("imm")
    await safe_record_event(factory, _ev(t))
    for sql in (
        "UPDATE aisl_security_events SET severity='LOW' WHERE tenant_id=:t",
        "DELETE FROM aisl_security_events WHERE tenant_id=:t",
    ):
        async with factory() as s:
            with pytest.raises(Exception):  # noqa: B017 - fail-closed; exact type is backend-specific
                await s.execute(text(sql), {"t": t})
                await s.commit()
            await s.rollback()


@pytest.mark.asyncio
async def test_concurrent_writers_keep_one_contiguous_chain(factory) -> None:
    t = _tenant("conc")
    results = await asyncio.gather(
        *[safe_record_event(factory, _ev(t, i)) for i in range(40)], return_exceptions=True
    )
    assert [r for r in results if isinstance(r, Exception)] == []
    async with factory() as s:
        seqs = (
            (
                await s.execute(
                    text(
                        "SELECT chain_sequence FROM aisl_security_events WHERE tenant_id=:t ORDER BY 1"  # noqa: E501
                    ),
                    {"t": t},
                )
            )
            .scalars()
            .all()
        )
        assert seqs == list(range(1, 41))
        assert await verify_event_chain(s, t)


@pytest.mark.asyncio
async def test_tenant_chains_are_independent_under_concurrency(factory) -> None:
    a, b = _tenant("A"), _tenant("B")
    await asyncio.gather(
        *[safe_record_event(factory, _ev(t, i)) for i in range(10) for t in (a, b)]
    )
    async with factory() as s:
        assert await verify_event_chain(s, a) and await verify_event_chain(s, b)


@pytest.mark.asyncio
async def test_tamper_and_truncation_are_detected(factory) -> None:
    t1, t2 = _tenant("tam"), _tenant("trn")
    for t in (t1, t2):
        for i in range(5):
            await safe_record_event(factory, _ev(t, i))
    await _with_triggers_off(
        factory,
        "aisl_security_events",
        EV_TRIGGER,
        "UPDATE aisl_security_events SET verdict='TAMPERED' WHERE tenant_id=:t AND chain_sequence=3",  # noqa: E501
        t=t1,
    )
    await _with_triggers_off(
        factory,
        "aisl_security_events",
        EV_TRIGGER,
        "DELETE FROM aisl_security_events WHERE tenant_id=:t AND chain_sequence=5",
        t=t2,
    )
    async with factory() as s:
        assert not await verify_event_chain(s, t1)
        assert not await verify_event_chain(s, t2)


@pytest.mark.asyncio
async def test_database_outage_fails_closed() -> None:
    bad = async_sessionmaker(
        create_async_engine("postgresql+asyncpg://postgres:x@127.0.0.1:1/none"),
        expire_on_commit=False,
    )
    with pytest.raises(PostgreSQLUnavailable):
        await safe_record_event(bad, _ev("x"))


@pytest.mark.asyncio
async def test_retention_purge_removes_only_expired_and_keeps_chain_valid(factory) -> None:
    t = _tenant("purge")
    for i in range(6):
        await safe_record_event(factory, _ev(t, i))
    await _with_triggers_off(
        factory,
        "aisl_security_events",
        EV_TRIGGER,
        "UPDATE aisl_security_events SET retention_expires_at=now()-interval '1 day' "
        "WHERE tenant_id=:t AND chain_sequence<=3",
        t=t,
    )
    async with factory() as s:
        await purge_expired_security_data(s)
    async with factory() as s:
        left = (
            await s.execute(
                text("SELECT count(*) FROM aisl_security_events WHERE tenant_id=:t"), {"t": t}
            )
        ).scalar()
        assert left == 3
        assert await verify_event_chain(s, t)


@pytest.mark.asyncio
async def test_purge_keeps_forensic_evidence_of_open_incident(factory) -> None:
    now, t = datetime.now(UTC), _tenant("inc")
    async with factory() as s:
        alert = AislSecurityAlert(
            alert_id=str(uuid.uuid4()),
            dedupe_key=uuid.uuid4().hex,
            tenant_id=t,
            threat_type="X",
            severity="P1",
            status="OPEN",
            title="t",
            summary="s",
            event_ids=[],
            occurrence_count=1,
            first_seen_at=now,
            last_seen_at=now,
        )
        s.add(alert)
        await s.flush()
        inc = await open_incident(
            s, alert=alert, assessment=IncidentAssessment(90, "HIGH", {"a": 1})
        )
        cipher = ForensicCipher(base64.b64encode(os.urandom(32)).decode(), "k1")
        ev = await store_forensic_evidence(
            s,
            incident_id=inc.incident_id,
            tenant_id=t,
            payload=b"evidence",
            retention_days=1,
            cipher=cipher,
        )
        await s.commit()
        evidence_id = ev.evidence_id
    async with factory() as s:
        await s.execute(
            text(
                "UPDATE aisl_forensic_evidence SET retention_expires_at=now()-interval '1 hour' "
                "WHERE evidence_id=:e"
            ),
            {"e": evidence_id},
        )
        await s.commit()
    async with factory() as s:
        await purge_expired_security_data(s)
    async with factory() as s:
        left = (
            await s.execute(
                text("SELECT count(*) FROM aisl_forensic_evidence WHERE evidence_id=:e"),
                {"e": evidence_id},
            )
        ).scalar()
    assert left == 1


@pytest.mark.asyncio
async def test_db_rejects_forked_chain_sequence(factory) -> None:
    t = _tenant("fork")
    await safe_record_event(factory, _ev(t))
    async with factory() as s:
        row = dict(
            (
                await s.execute(
                    text(
                        "SELECT * FROM aisl_security_events WHERE tenant_id=:t AND chain_sequence=1"
                    ),
                    {"t": t},
                )
            )
            .mappings()
            .one()
        )
        row["event_id"], row["event_hash"] = "dup-" + uuid.uuid4().hex[:8], "f" * 64
        for k, v in list(row.items()):
            if isinstance(v, (dict, list)):
                row[k] = __import__("json").dumps(v)
        cols = list(row)
        with pytest.raises(Exception):  # noqa: B017 - fail-closed; exact type is backend-specific
            await s.execute(
                text(
                    f"INSERT INTO aisl_security_events ({','.join(cols)}) "
                    f"VALUES ({','.join(':' + c for c in cols)})"
                ),
                row,
            )
            await s.commit()


async def _open_incident_with_expired_evidence(factory, tenant: str, *, close: bool) -> str:
    now = datetime.now(UTC)
    async with factory() as s:
        alert = AislSecurityAlert(
            alert_id=str(uuid.uuid4()),
            dedupe_key=uuid.uuid4().hex,
            tenant_id=tenant,
            threat_type="X",
            severity="P1",
            status="OPEN",
            title="t",
            summary="s",
            event_ids=[],
            occurrence_count=1,
            first_seen_at=now,
            last_seen_at=now,
        )
        s.add(alert)
        await s.flush()
        inc = await open_incident(
            s, alert=alert, assessment=IncidentAssessment(90, "HIGH", {"a": 1})
        )
        cipher = ForensicCipher(base64.b64encode(os.urandom(32)).decode(), "k1")
        ev = await store_forensic_evidence(
            s,
            incident_id=inc.incident_id,
            tenant_id=tenant,
            payload=b"evidence",
            retention_days=1,
            cipher=cipher,
        )
        await s.commit()
        evidence_id, incident_id = ev.evidence_id, inc.incident_id
    async with factory() as s:
        await s.execute(
            text(
                "UPDATE aisl_forensic_evidence SET retention_expires_at=now()-interval '1 hour' "
                "WHERE evidence_id=:e"
            ),
            {"e": evidence_id},
        )
        if close:
            await s.execute(
                text(
                    "UPDATE aisl_security_incidents SET status='CLOSED', closed_at=now() "
                    "WHERE incident_id=:i"
                ),
                {"i": incident_id},
            )
        await s.commit()
    return evidence_id


@pytest.mark.asyncio
async def test_purge_still_deletes_expired_evidence_of_closed_incident(factory) -> None:
    evidence_id = await _open_incident_with_expired_evidence(factory, _tenant("closed"), close=True)
    async with factory() as s:
        await purge_expired_security_data(s)
    async with factory() as s:
        left = (
            await s.execute(
                text("SELECT count(*) FROM aisl_forensic_evidence WHERE evidence_id=:e"),
                {"e": evidence_id},
            )
        ).scalar()
    assert left == 0


@pytest.mark.asyncio
async def test_purge_resets_retention_bypass_marker(factory) -> None:
    async with factory() as s:
        await s.execute(text("SELECT * FROM aisl_purge_expired_security_data()"))
        marker = (
            await s.execute(text("SELECT current_setting('aisl.retention_purge', true)"))
        ).scalar()
        await s.rollback()
    assert marker in (None, "", "off")


@pytest.mark.asyncio
async def test_db_rejects_forked_sequence_on_global_chain(factory) -> None:
    await safe_record_event(
        factory, SecurityEventInput("AISL", "PROMPT_INJECTION", "HIGH", "BLOCKED")
    )
    async with factory() as s:
        row = dict(
            (
                await s.execute(
                    text(
                        "SELECT * FROM aisl_security_events WHERE tenant_id IS NULL ORDER BY chain_sequence LIMIT 1"  # noqa: E501
                    )
                )
            )
            .mappings()
            .one()
        )
        row["event_id"], row["event_hash"] = "dup-" + uuid.uuid4().hex[:8], "e" * 64
        for k, v in list(row.items()):
            if isinstance(v, (dict, list)):
                row[k] = __import__("json").dumps(v)
        cols = list(row)
        with pytest.raises(Exception):  # noqa: B017 - fail-closed; exact type is backend-specific
            await s.execute(
                text(
                    f"INSERT INTO aisl_security_events ({','.join(cols)}) "
                    f"VALUES ({','.join(':' + c for c in cols)})"
                ),
                row,
            )
            await s.commit()


@pytest.mark.asyncio
async def test_chat_turn_event_owner_persisted_and_not_readable_by_users(factory, engine) -> None:
    from app.aisl.security_monitoring import PostgresAISLEventSink
    from app.aisl.types import AISLOutcome, AISLSecurityEvent

    owner = str(uuid.uuid4())
    tenant = _tenant("owner")
    event = AISLSecurityEvent(
        str(uuid.uuid4()),
        "JAILBREAK_ASSESSMENT",
        AISLOutcome.BLOCK,
        datetime.now(UTC).isoformat(),
        "v1",
        "chat-turn",
        "user",
        ("f1",),
        user_id=owner,
        tenant_id=tenant,
    )
    await PostgresAISLEventSink(factory).append(event)
    async with factory() as s:
        stored = (
            (
                await s.execute(
                    text("SELECT user_id FROM aisl_security_events WHERE tenant_id=:t"),
                    {"t": tenant},
                )
            )
            .scalars()
            .all()
        )
    assert stored == [owner]
    for role in ("anon", "authenticated"):  # RLS/grants: no direct read or write by app roles
        assert not await _as_role(engine, role, "SELECT user_id FROM aisl_security_events")
        assert not await _as_role(
            engine, role, "INSERT INTO aisl_security_events (event_id) VALUES ('x')"
        )
    assert not await _as_role(engine, "service_role", "UPDATE aisl_security_events SET user_id='x'")
