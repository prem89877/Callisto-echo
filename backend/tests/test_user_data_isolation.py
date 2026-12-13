"""Cross-user isolation at the data layer (SQLite test DB; RLS itself is tested on PostgreSQL).

Covers profile, chat, memory, payment, task and browser-profile records: user A must never
read or address user B's rows, and child rows can never point at another user's parent.
"""

import asyncio
import uuid
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import event
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from app.db.base import Base
from app.db.models import user_data as m
from app.security.ownership import get_owned, owned_select

USER_A = uuid.UUID("11111111-1111-4111-8111-111111111111")
USER_B = uuid.UUID("22222222-2222-4222-8222-222222222222")


Body = Callable[[async_sessionmaker[AsyncSession]], Awaitable[Any]]


def run_with_db(tmp_path: Path, body: Body) -> Any:
    async def main() -> Any:
        url = f"sqlite+aiosqlite:///{(tmp_path / 'iso.db').as_posix()}"
        engine: AsyncEngine = create_async_engine(url)

        @event.listens_for(engine.sync_engine, "connect")
        def _fk_on(dbapi_connection: Any, _record: Any) -> None:
            dbapi_connection.execute("PRAGMA foreign_keys=ON")

        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
        try:
            return await body(async_sessionmaker(engine, expire_on_commit=False))
        finally:
            await engine.dispose()

    return asyncio.run(main())


OWNED_MODELS = [
    (m.ChatConversation, {"title": "t"}),
    (m.Task, {"title": "t", "status": "pending"}),
    (m.MemoryRecord, {"kind": "note", "content": "c"}),
    (m.PaymentRecord, {"amount_minor": 100, "currency": "USD", "status": "paid"}),
    (m.BookingOrder, {"kind": "flight", "status": "booked"}),
    (m.ConnectedAccount, {"provider": "example.com"}),
    (m.SensitiveDocument, {"name": "passport", "storage_ref": "vault://x"}),
    (
        m.BrowserProfile,
        {
            "device_id": "device-0001",
            "label": "L",
            "site_domain": "example.com",
            "status": "active",
        },
    ),
]


@pytest.mark.parametrize("model, values", OWNED_MODELS)
def test_user_cannot_list_or_fetch_other_users_rows(
    tmp_path: Path, model: Any, values: dict[str, Any]
) -> None:
    async def body(factory: async_sessionmaker[AsyncSession]) -> None:
        async with factory() as session:
            a_row = model(user_id=USER_A, **values)
            b_row = model(user_id=USER_B, **values)
            session.add_all([a_row, b_row])
            await session.commit()
            a_id, b_id = a_row.id, b_row.id

        async with factory() as session:
            rows = (await session.execute(owned_select(model, USER_A))).scalars().all()
            assert [row.id for row in rows] == [a_id]
            assert await get_owned(session, model, b_id, USER_A) is None
            assert await get_owned(session, model, a_id, USER_A) is not None
            assert await get_owned(session, model, a_id, USER_B) is None

    run_with_db(tmp_path, body)


def test_profile_rows_are_keyed_by_owner(tmp_path: Path) -> None:
    async def body(factory: async_sessionmaker[AsyncSession]) -> None:
        async with factory() as session:
            session.add_all(
                [
                    m.Profile(user_id=USER_A, display_name="A"),
                    m.Profile(user_id=USER_B, display_name="B"),
                ]
            )
            await session.commit()
        async with factory() as session:
            rows = (await session.execute(owned_select(m.Profile, USER_A))).scalars().all()
            assert [row.display_name for row in rows] == ["A"]

    run_with_db(tmp_path, body)


def test_chat_message_cannot_attach_to_another_users_conversation(tmp_path: Path) -> None:
    async def body(factory: async_sessionmaker[AsyncSession]) -> None:
        async with factory() as session:
            conversation = m.ChatConversation(user_id=USER_A, title="private")
            session.add(conversation)
            await session.commit()
            conversation_id = conversation.id

        async with factory() as session:
            session.add(
                m.ChatMessage(
                    user_id=USER_B, conversation_id=conversation_id, role="user", content="x"
                )
            )
            with pytest.raises(IntegrityError):
                await session.commit()

    run_with_db(tmp_path, body)


def test_task_checkpoint_cannot_attach_to_another_users_task(tmp_path: Path) -> None:
    async def body(factory: async_sessionmaker[AsyncSession]) -> None:
        async with factory() as session:
            task = m.Task(user_id=USER_A, title="t", status="pending")
            session.add(task)
            await session.commit()
            task_id = task.id

        async with factory() as session:
            session.add(m.TaskCheckpoint(user_id=USER_B, task_id=task_id, sequence=1, state={}))
            with pytest.raises(IntegrityError):
                await session.commit()

        async with factory() as session:  # the owner can
            session.add(m.TaskCheckpoint(user_id=USER_A, task_id=task_id, sequence=1, state={}))
            await session.commit()

    run_with_db(tmp_path, body)


def test_invalid_status_and_negative_amount_rejected(tmp_path: Path) -> None:
    async def body(factory: async_sessionmaker[AsyncSession]) -> None:
        async with factory() as session:
            session.add(
                m.BrowserProfile(
                    user_id=USER_A,
                    device_id="device-0001",
                    label="L",
                    site_domain="example.com",
                    status="hacked",
                )
            )
            with pytest.raises(IntegrityError):
                await session.commit()
        async with factory() as session:
            session.add(
                m.PaymentRecord(user_id=USER_A, amount_minor=-1, currency="USD", status="x")
            )
            with pytest.raises(IntegrityError):
                await session.commit()

    run_with_db(tmp_path, body)
