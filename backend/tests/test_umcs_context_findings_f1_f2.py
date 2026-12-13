"""Regression tests for checklist findings F1 and F2 (UMCS context assembly).

F2 (HTTP): ``model_not_verified`` must reach the client body, not the generic 5xx envelope.
F1 (PostgreSQL + RLS): ``assemble_context`` must refresh short-term context / TEMPORARY memory
under the restrictive UPDATE policy. The F1 tests are skipped unless TEST_POSTGRES_URL points
at a THROW-AWAY PostgreSQL database with pgvector (same convention as
``test_umcs_prompt5_postgres_pgvector.py``). SQLite has no RLS, so it cannot see F1.
"""

from __future__ import annotations

import asyncio
import os
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from alembic import command
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api.deps import get_sensitive_user, get_user_db_session
from app.auth.models import AuthenticatedUser
from app.core import config as config_module
from app.db.models.user_data import MemoryRecord
from app.db.rls import attach_umcs_write_context, attach_user_context
from app.main import create_app
from app.umcs.lifecycle import assemble_context, store_context
from app.umcs.models import ConversationContext
from app.umcs.repository import create_memory
from app.umcs.schemas import ContextCreate, MemoryCreate
from tests.test_migrations import make_config
from tests.test_umcs_prompt5_postgres_pgvector import STUBS, USER_A, USER_B

PG_URL = os.environ.get("TEST_POSTGRES_URL")


# --------------------------------------------------------------------------- F2 (HTTP)


def _user(user_id: uuid.UUID) -> AuthenticatedUser:
    return AuthenticatedUser(
        id=user_id,
        email="a@example.test",
        email_verified=True,
        role="authenticated",
        token_expires_at=datetime.now(UTC) + timedelta(hours=1),
    )


@pytest.fixture
def verified_model_app(make_settings: Any) -> Iterator[FastAPI]:
    application = create_app(make_settings(umcs_context_require_verified_model=True))

    async def _fake_user() -> AuthenticatedUser:
        return _user(USER_A)

    async def _fake_session() -> Any:
        # The model check runs before any database access, so no session is needed.
        yield None

    application.dependency_overrides[get_sensitive_user] = _fake_user
    application.dependency_overrides[get_user_db_session] = _fake_session
    yield application
    application.dependency_overrides.clear()


def test_f2_unverified_model_code_reaches_client(verified_model_app: FastAPI) -> None:
    with TestClient(verified_model_app) as client:
        response = client.post(
            "/api/v1/umcs/context/assemble",
            json={"user_command": "hello", "conversation_ref": "c1", "model_id": "not-a-model"},
        )

    assert response.status_code == 503  # status unchanged
    error = response.json()["error"]
    assert error["code"] == "model_not_verified"  # was the generic "service_unavailable"
    assert "UMCS_CONTEXT_REQUIRE_VERIFIED_MODEL" in error["message"]
    assert error["request_id"] == response.headers["x-request-id"]


# --------------------------------------------------------------------------- F1 (PostgreSQL)

pg_only = pytest.mark.skipif(
    not PG_URL, reason="TEST_POSTGRES_URL not set (needs real PostgreSQL with pgvector)"
)


@pytest.fixture
def pg_factory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> async_sessionmaker[AsyncSession]:
    assert PG_URL is not None
    monkeypatch.setattr(config_module, "BASE_DIR", tmp_path)
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("DATABASE_URL", PG_URL)

    async def prepare() -> None:
        engine = create_async_engine(PG_URL)
        async with engine.begin() as connection:
            for statement in STUBS:
                await connection.execute(text(statement))
        await engine.dispose()

    asyncio.run(prepare())
    command.upgrade(make_config(), "head")
    return async_sessionmaker(create_async_engine(PG_URL), expire_on_commit=False)


def _as_user(factory: async_sessionmaker[AsyncSession], user: uuid.UUID) -> AsyncSession:
    session = factory()
    assert attach_user_context(session, user)
    return session


@pg_only
def test_f1_assemble_context_refreshes_short_term_context_under_rls(
    pg_factory: async_sessionmaker[AsyncSession],
) -> None:
    near_expiry = datetime.now(UTC) + timedelta(hours=1)

    async def body() -> None:
        async with _as_user(pg_factory, USER_A) as s:
            stored = await store_context(
                s,
                owner_user_id=USER_A,
                payload=ContextCreate(
                    conversation_ref="conv-f1",
                    context_type="summary",
                    content="short-term note",
                    expires_at=near_expiry,
                ),
            )
            context_id = stored.id

        # Fresh session/transaction: this is what the HTTP endpoint does. Before the fix this
        # raised StaleDataError (0 rows updated by the restrictive UPDATE policy).
        async with _as_user(pg_factory, USER_A) as s:
            bundle = await assemble_context(
                s, owner_user_id=USER_A, conversation_ref="conv-f1", limit=50
            )
        assert [item["content"] for item in bundle["short_term"]] == ["short-term note"]

        async with _as_user(pg_factory, USER_A) as s:
            row = await s.scalar(
                select(ConversationContext).where(ConversationContext.id == context_id)
            )
            assert row is not None
            # The inactivity window was really persisted (about now + 30 days), not just returned.
            assert row.expires_at > near_expiry + timedelta(days=29)

        # Isolation is unchanged: another user sees nothing for the same conversation_ref.
        async with _as_user(pg_factory, USER_B) as s:
            other = await assemble_context(
                s, owner_user_id=USER_B, conversation_ref="conv-f1", limit=50
            )
        assert other["short_term"] == []

    asyncio.run(body())


@pg_only
def test_f1_assemble_context_refreshes_temporary_memory_under_rls(
    pg_factory: async_sessionmaker[AsyncSession],
) -> None:
    """The memory branch commits in a later transaction, which needs its own write marker."""
    soon = datetime.now(UTC) + timedelta(days=2)

    async def body() -> None:
        async with _as_user(pg_factory, USER_A) as s:
            memory = await create_memory(
                s,
                owner_user_id=USER_A,
                payload=MemoryCreate(
                    memory_type="FACT", content="temporary fact", retention_class="TEMPORARY"
                ),
            )
            memory_id = memory.memory_id
            memory.retention_until = soon
            await attach_umcs_write_context(s)
            await s.commit()
            # Short-term context too, so both commit paths run in a single assemble call.
            await store_context(
                s,
                owner_user_id=USER_A,
                payload=ContextCreate(
                    conversation_ref="conv-f1-mem",
                    context_type="working_note",
                    content="note",
                    expires_at=datetime.now(UTC) + timedelta(hours=1),
                ),
            )

        async with _as_user(pg_factory, USER_A) as s:
            bundle = await assemble_context(
                s, owner_user_id=USER_A, conversation_ref="conv-f1-mem", limit=50
            )
        assert [m["content"] for m in bundle["long_term"]] == ["temporary fact"]

        async with _as_user(pg_factory, USER_A) as s:
            row = await s.scalar(select(MemoryRecord).where(MemoryRecord.memory_id == memory_id))
            assert row is not None
            assert row.retention_until > soon + timedelta(days=20)

    asyncio.run(body())
