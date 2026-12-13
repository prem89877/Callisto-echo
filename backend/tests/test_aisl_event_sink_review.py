"""Deep-review regression tests for the AISL event sink and its fail-closed callers.

Local SQLite only. These tests do NOT prove PostgreSQL behaviour (advisory locks, RLS,
append-only triggers, retention function); those need a real PostgreSQL test database.
"""

import logging
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
import pytest_asyncio
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.aisl import security_monitoring as sm
from app.aisl.security_monitoring import (
    PostgresAISLEventSink,
    PostgreSQLUnavailable,
    SecurityEventInput,
    purge_expired_security_data,
    record_security_event,
    safe_record_event,
    verify_event_chain,
)
from app.aisl.types import AISLOutcome
from app.db.base import Base
from app.db.models.aisl_security_monitoring import AislEventChainHead, AislSecurityEvent


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield async_sessionmaker(engine, expire_on_commit=False)
    await engine.dispose()


def _input(tenant="a", **kw):
    return SecurityEventInput("AISL", "PROMPT_INJECTION", "HIGH", "BLOCKED", tenant_id=tenant, **kw)


def _aisl_event(outcome, *, occurred_at=None, **kw):
    base = dict(
        outcome=outcome,
        reason_code="x",
        finding_ids=(),
        source_kind="user",
        occurred_at=occurred_at or datetime.now(UTC).isoformat(),
        event_type="CONTENT_INSPECTION",
        run_id="r1",
        content_ref="ref1",
        metadata={},
    )
    base.update(kw)
    return SimpleNamespace(**base)


class BrokenSink:
    async def append(self, event):
        raise PostgreSQLUnavailable("security_event_persistence_failed")


# ---- callers fail closed when the audit sink is unavailable --------------------------------


@pytest.mark.asyncio
async def test_ingress_raises_and_yields_no_payload_when_sink_is_down():
    from app.aisl.runtime import build_aisl_ingress

    ingress = build_aisl_ingress()
    ingress.orchestrator.event_sink = BrokenSink()
    with pytest.raises(PostgreSQLUnavailable):  # exception, never an ALLOW result or payload
        await ingress.inspect(content="hello", source_id="s1", source_kind="user")


@pytest.mark.asyncio
async def test_aasf_provider_does_not_return_signals_when_sink_is_down():
    from app.aisl.aasf_adapter import AISLAASFProvider
    from app.aisl.runtime import build_aisl_ingress

    ingress = build_aisl_ingress()
    ingress.orchestrator.event_sink = BrokenSink()
    with pytest.raises(PostgreSQLUnavailable):  # the AASF endpoint maps any exception to 503
        await AISLAASFProvider(ingress).inspect(
            run_id="r1", step_id="s1", target="t", action="read", parameters={}
        )


# ---- hash-chain tamper detection (extra cases) ----------------------------------------------


async def _seed(db, tenants=("a", "a", "a", "b")):
    for tenant in tenants:
        async with db() as session:
            await record_security_event(session, _input(tenant))
            await session.commit()


@pytest.mark.asyncio
async def test_forged_chain_head_is_detected(db):
    await _seed(db)
    async with db() as session:
        await session.execute(
            update(AislEventChainHead)
            .where(AislEventChainHead.tenant_key == "tenant:a")
            .values(head_hash="f" * 64)
        )
        await session.commit()
    async with db() as session:
        assert await verify_event_chain(session, "a") is False
        assert await verify_event_chain(session, "b") is True


@pytest.mark.asyncio
async def test_missing_chain_head_with_existing_events_is_detected(db):
    await _seed(db)
    async with db() as session:
        head = await session.get(AislEventChainHead, "tenant:a")
        await session.delete(head)
        await session.commit()
    async with db() as session:
        assert await verify_event_chain(session, "a") is False


@pytest.mark.asyncio
async def test_resequenced_event_is_detected(db):
    await _seed(db)
    async with db() as session:
        await session.execute(
            update(AislSecurityEvent)
            .where(AislSecurityEvent.tenant_id == "a", AislSecurityEvent.chain_sequence == 2)
            .values(chain_sequence=9)
        )
        await session.commit()
    async with db() as session:
        assert await verify_event_chain(session, "a") is False


# ---- transaction boundary: a failure must not leave a partial record --------------------------


@pytest.mark.asyncio
async def test_rule_failure_keeps_committed_event_and_still_raises(db, monkeypatch):
    # Round 2 / 1.3: a rule bug must not erase the event, and the caller must stay restrictive.
    async def exploding_rules(session, row):
        raise RuntimeError("rule engine bug")

    monkeypatch.setattr(sm, "evaluate_detection_rules", exploding_rules)
    lines = []

    class _Capture(logging.Handler):  # the "callisto" logger may not propagate to the root
        def emit(self, record):
            lines.append(record.getMessage() + " " + str(record.__dict__))

    handler, log = _Capture(), logging.getLogger("callisto.aisl.security_monitoring")
    log.addHandler(handler)
    try:
        with pytest.raises(PostgreSQLUnavailable):
            await safe_record_event(db, _input("a"))
    finally:
        log.removeHandler(handler)
    async with db() as session:
        assert (await session.scalar(select(func.count()).select_from(AislSecurityEvent))) == 1
        assert (await session.scalar(select(func.count()).select_from(AislEventChainHead))) == 1
        assert await verify_event_chain(session, "a") is True
    joined = "\n".join(lines)
    assert "aisl_detection_rules_degraded" in joined
    assert "rule engine bug" not in joined


@pytest.mark.asyncio
async def test_failure_before_commit_rolls_back_event_and_chain_head(db, monkeypatch):
    async def exploding_record(session, event):
        raise RuntimeError("insert failed")

    monkeypatch.setattr(sm, "record_security_event", exploding_record)
    with pytest.raises(PostgreSQLUnavailable):
        await safe_record_event(db, _input("a"))
    async with db() as session:
        assert (await session.scalar(select(func.count()).select_from(AislSecurityEvent))) == 0
        assert (await session.scalar(select(func.count()).select_from(AislEventChainHead))) == 0


@pytest.mark.asyncio
async def test_successful_event_commits_and_chain_verifies(db):
    event_id = await safe_record_event(db, _input("a"))
    assert event_id
    async with db() as session:
        assert await verify_event_chain(session, "a") is True


# ---- sink mapping and validation are restrictive / loud ---------------------------------------


@pytest.mark.parametrize(
    "outcome,severity,action",
    [
        (AISLOutcome.BLOCK, "HIGH", "BLOCKED"),
        (AISLOutcome.QUARANTINE, "HIGH", "BLOCKED_OR_QUARANTINED"),
        (AISLOutcome.UNKNOWN, "MEDIUM", "RESTRICTED_FAIL_CLOSED"),
    ],
)
def test_restrictive_outcomes_are_never_recorded_as_routine_inspection(outcome, severity, action):
    mapped = PostgresAISLEventSink.to_input(_aisl_event(outcome))
    assert (str(mapped.severity), mapped.action_taken) == (severity, action)
    assert mapped.verdict == outcome.value


def test_naive_timestamp_is_rejected_loudly_not_dropped():
    mapped = PostgresAISLEventSink.to_input(
        _aisl_event(AISLOutcome.ALLOW, occurred_at="2026-12-11T10:00:00")
    )
    with pytest.raises(ValueError, match="occurred_at_must_be_timezone_aware"):
        mapped.validate()


@pytest.mark.asyncio
async def test_sink_append_with_naive_timestamp_raises_and_persists_nothing(db):
    sink = PostgresAISLEventSink(db)
    with pytest.raises(ValueError):
        await sink.append(_aisl_event(AISLOutcome.ALLOW, occurred_at="2026-12-11T10:00:00"))
    async with db() as session:
        assert (await session.scalar(select(func.count()).select_from(AislSecurityEvent))) == 0


# ---- sensitive-data and tenant handling -------------------------------------------------------


@pytest.mark.asyncio
async def test_unlisted_attributes_never_reach_the_database(db):
    secret = "sk-live-" + "A1b2C3d4" * 4
    async with db() as session:
        row = await record_security_event(
            session,
            _input(
                "a",
                safe_attributes={
                    "prompt": secret,
                    "payload": secret,
                    "reason_code": "ok",
                    "risk_score": 7,
                },
            ),
        )
        await session.commit()
    assert set(row.safe_attributes) <= {"reason_code", "risk_score"}
    assert secret not in repr(row.safe_attributes)


@pytest.mark.asyncio
async def test_tenant_events_use_separate_chains(db):
    await _seed(db, ("a", "b", "a"))
    async with db() as session:
        heads = {
            h.tenant_key: h.sequence_no
            for h in (await session.scalars(select(AislEventChainHead))).all()
        }
    assert heads == {"tenant:a": 2, "tenant:b": 1}


# ---- retention is database-owned and never silently "succeeds" off PostgreSQL ------------------


@pytest.mark.asyncio
async def test_retention_purge_refuses_to_run_outside_postgresql(db):
    async with db() as session:
        with pytest.raises(RuntimeError, match="retention_purge_requires_postgresql"):
            await purge_expired_security_data(session)
