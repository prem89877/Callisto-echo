"""NEIA Integration backends on REAL PostgreSQL (RLS on): approvals_db + audit_sink.

Skipped unless TEST_POSTGRES_URL points at a THROW-AWAY database (the public schema is dropped).
Same set-up as tests/test_rls_postgres.py: Supabase stand-ins, real migrations, SET ROLE
authenticated. The approval is decided with ``approval_store.transition`` (what the web endpoint
calls), not over HTTP.
"""

import asyncio
import os
import uuid
from pathlib import Path
from typing import Any

import pytest
from alembic import command
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.aasf.approval_store import get_request, transition
from app.core import config as config_module
from app.db.rls import attach_user_context
from app.neia.approvals import NEIAApprovalHandler
from app.neia.approvals_db import DatabaseApprovalBackend
from app.neia.audit_sink import NEIAAuditSink
from app.neia.security import NEIASecurityError
from tests.test_migrations import make_config
from tests.test_rls_postgres import STUBS, USER_A, USER_B

URL = os.environ.get("TEST_POSTGRES_URL")
pytestmark = pytest.mark.skipif(not URL, reason="TEST_POSTGRES_URL not set (needs real PostgreSQL)")

KEY = "k" * 40
OTHER_KEY = "z" * 40
RUN = "neia:5b0c8c1e-0d54-4c1b-9d7e-3f6a1b2c4d02"
REQUEST = {
    "requestId": "r1",
    "action": "click",
    "origin": "https://shop.test",
    "risk": "high",
    "targetFingerprint": "f" * 64,
    "summary": "Pay now",
}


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
    return async_sessionmaker(create_async_engine(URL), expire_on_commit=False)


def as_user(factory: async_sessionmaker[AsyncSession], user: uuid.UUID) -> AsyncSession:
    session = factory()
    assert attach_user_context(session, user)
    return session


def handler(factory: Any, user: uuid.UUID, key: str | None = KEY) -> NEIAApprovalHandler:
    backend = DatabaseApprovalBackend(factory, user, key)
    return NEIAApprovalHandler(backend, user_id=str(user), run_id=RUN, signing_key=key)


async def decide(factory: Any, user: uuid.UUID, approval_id: str, status: str) -> bool:
    async with as_user(factory, user) as s:
        row = await get_request(s, user_id=user, approval_id=uuid.UUID(approval_id))
        assert row is not None
        key = KEY if status == "APPROVED" else None
        return await transition(s, row, new_status=status, key=key)


async def status_of(factory: Any, user: uuid.UUID, approval_id: str) -> str:
    async with as_user(factory, user) as s:
        query = text("SELECT status FROM aasf_approval_records WHERE id = :i")
        return (await s.execute(query, {"i": approval_id})).scalar_one()


def test_pending_approved_then_consumed_once(factory: Any) -> None:
    async def body() -> None:
        h = handler(factory, USER_A)
        first = await h.request_approval(REQUEST)
        assert first["decision"] == "pending"
        again = await h.request_approval(REQUEST)
        assert again["approvalId"] == first["approvalId"]  # same step: reused, not duplicated
        assert await h.verify_receipt(first, REQUEST) is False  # pending never runs
        assert await decide(factory, USER_A, first["approvalId"], "APPROVED") is True
        approved = await h.request_approval(REQUEST)
        assert approved["decision"] == "approved"
        assert await h.verify_receipt(approved, REQUEST) is True
        assert await h.verify_receipt(approved, REQUEST) is False  # replay denied
        assert await status_of(factory, USER_A, first["approvalId"]) == "CONSUMED"

    asyncio.run(body())


def test_other_user_cannot_see_or_consume(factory: Any) -> None:
    async def body() -> None:
        a, b = handler(factory, USER_A), handler(factory, USER_B)
        receipt = await a.request_approval(REQUEST)
        assert await decide(factory, USER_A, receipt["approvalId"], "APPROVED")
        approved = await a.request_approval(REQUEST)
        backend_b = DatabaseApprovalBackend(factory, USER_B, KEY)
        assert await backend_b.get(approved["approvalId"]) is None
        assert await backend_b.find(RUN, "r1") is None
        assert await b.verify_receipt(approved, REQUEST) is False
        assert await status_of(factory, USER_A, approved["approvalId"]) == "APPROVED"  # untouched
        assert await a.verify_receipt(approved, REQUEST) is True

    asyncio.run(body())


def test_rejected_tampered_wrong_key_and_missing_key_never_run(factory: Any) -> None:
    async def body() -> None:
        h = handler(factory, USER_A)
        receipt = await h.request_approval(REQUEST)
        assert await decide(factory, USER_A, receipt["approvalId"], "REJECTED")
        denied = await h.request_approval(REQUEST)
        assert denied["decision"] == "denied"
        assert await h.verify_receipt(denied, REQUEST) is False
        with pytest.raises(NEIASecurityError):  # same request id, other content
            await h.request_approval({**REQUEST, "risk": "critical"})

        second = {**REQUEST, "requestId": "r2"}
        pending = await h.request_approval(second)
        assert await decide(factory, USER_A, pending["approvalId"], "APPROVED")
        approved = await h.request_approval(second)
        assert approved["decision"] == "approved"
        assert await handler(factory, USER_A, OTHER_KEY).verify_receipt(approved, second) is False
        assert await handler(factory, USER_A, None).verify_receipt(approved, second) is False
        with pytest.raises(NEIASecurityError):
            await handler(factory, USER_A, None).request_approval(second)
        approval_id = approved["approvalId"]
        assert await status_of(factory, USER_A, approval_id) == "APPROVED"  # not consumed
        assert await h.verify_receipt(approved, second) is True

    asyncio.run(body())


def test_audit_sink_writes_a_real_row_without_secrets(factory: Any) -> None:
    event = {
        "id": "evt-1",
        "category": "approval",
        "outcome": "blocked",
        "reasonCode": "NEIA_TEST",
        "operation": "click",
        "origin": "https://shop.test",
        "correlationId": "corr-1",
        "userId": str(USER_B),  # must never be read
        "details": {"targetType": "button", "typedText": "123456", "otp": "654321"},
    }

    async def body() -> None:
        sink = NEIAAuditSink(factory, USER_A)
        await sink(event)
        await sink("not an object")  # type: ignore[arg-type]
        assert sink.failed == 0
        async with as_user(factory, USER_A) as s:
            rows = (
                await s.execute(
                    text(
                        "SELECT user_id, action, outcome, resource_id, request_id, details::text "
                        "FROM audit_logs WHERE resource_type = 'neia_browser_event' ORDER BY action"
                    )
                )
            ).all()
        assert [r[1] for r in rows] == ["neia.approval", "neia.invalid_event"]
        stored = rows[0]
        assert stored[0] == USER_A and stored[2] == "denied"
        assert stored[3] == "evt-1" and stored[4] == "corr-1"
        for needle in ("neia_outcome", "NEIA_TEST", "https://shop.test", "detail_targetType"):
            assert needle in stored[5]
        assert "123456" not in str(rows) and "654321" not in str(rows)
        assert rows[1][2] == "error"
        async with as_user(factory, USER_B) as s:
            count = text(
                "SELECT count(*) FROM audit_logs WHERE resource_type = 'neia_browser_event'"
            )
            other = (await s.execute(count)).scalar_one()
        assert other == 0  # RLS: B sees nothing

    asyncio.run(body())
