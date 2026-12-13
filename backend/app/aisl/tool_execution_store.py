"""Durable multi-worker tool execution controls backed by the application database.

Only SHA-256 digests of actor/idempotency keys are persisted. Rate and budget windows
are fixed 60-second buckets and are atomically incremented by the database.
"""

from __future__ import annotations

import hashlib
import time
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol, cast

from sqlalchemy import CursorResult, delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db.models.aisl_tool_execution import AislToolExecutionState


class ToolExecutionStore(Protocol):
    async def reserve_idempotency(
        self, *, actor_id: str, idempotency_key: str, payload_hash: str, ttl_seconds: int = 86_400
    ) -> str: ...
    async def allow(
        self,
        *,
        namespace: str,
        key: str,
        limit: int,
        cost: int = 1,
        window_seconds: int = 60,
        now: float | None = None,
    ) -> bool: ...
    async def finish_idempotency(
        self, *, actor_id: str, idempotency_key: str, status: str
    ) -> None: ...
    async def release_idempotency(self, *, actor_id: str, idempotency_key: str) -> None: ...


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class SQLAlchemyToolExecutionStore:
    """PostgreSQL/SQLite atomic store; unsupported dialects fail closed."""

    def __init__(self, sessions: async_sessionmaker[AsyncSession]) -> None:
        self.sessions = sessions

    @staticmethod
    def _insert_for(session: AsyncSession) -> Any:
        dialect = session.get_bind().dialect.name
        if dialect == "postgresql":
            from sqlalchemy.dialects.postgresql import insert as pg_insert

            return pg_insert
        if dialect == "sqlite":
            from sqlalchemy.dialects.sqlite import insert as sqlite_insert

            return sqlite_insert
        raise RuntimeError("shared tool execution store requires PostgreSQL or SQLite")

    async def reserve_idempotency(
        self, *, actor_id: str, idempotency_key: str, payload_hash: str, ttl_seconds: int = 86_400
    ) -> str:
        if not actor_id or not idempotency_key or not 60 <= ttl_seconds <= 604_800:
            raise ValueError("invalid idempotency reservation")
        key_hash = _digest(f"{actor_id}\0{idempotency_key}")
        now = datetime.now(UTC)
        async with self.sessions() as session, session.begin():
            await session.execute(
                delete(AislToolExecutionState).where(
                    AislToolExecutionState.expires_at <= now,
                )
            )
            insert = self._insert_for(session)
            statement = (
                insert(AislToolExecutionState)
                .values(
                    namespace="idem",
                    key_hash=key_hash,
                    window_start=0,
                    counter=1,
                    payload_hash=payload_hash,
                    status="RESERVED",
                    expires_at=now + timedelta(seconds=ttl_seconds),
                )
                .on_conflict_do_nothing(index_elements=["namespace", "key_hash", "window_start"])
            )
            result = await session.execute(statement)
            if cast(CursorResult[Any], result).rowcount == 1:
                return "RESERVED"
            existing = await session.execute(
                select(AislToolExecutionState.payload_hash).where(
                    AislToolExecutionState.namespace == "idem",
                    AislToolExecutionState.key_hash == key_hash,
                    AislToolExecutionState.window_start == 0,
                )
            )
            row = existing.scalar_one_or_none()
            return "DUPLICATE" if row == payload_hash else "PAYLOAD_MISMATCH"

    async def allow(
        self,
        *,
        namespace: str,
        key: str,
        limit: int,
        cost: int = 1,
        window_seconds: int = 60,
        now: float | None = None,
    ) -> bool:
        if (
            namespace not in {"rate", "budget"}
            or not key
            or limit < 1
            or cost < 1
            or cost > limit
            or not 1 <= window_seconds <= 3600
        ):
            raise ValueError("invalid rate/budget reservation")
        current = time.time() if now is None else now
        window_start = int(current // window_seconds) * window_seconds
        expires = datetime.fromtimestamp(window_start + 2 * window_seconds, UTC)
        key_hash = _digest(key)
        async with self.sessions() as session, session.begin():
            await session.execute(
                delete(AislToolExecutionState).where(
                    AislToolExecutionState.expires_at <= datetime.now(UTC),
                )
            )
            insert = self._insert_for(session)
            table = AislToolExecutionState.__table__
            statement = (
                insert(AislToolExecutionState)
                .values(
                    namespace=namespace,
                    key_hash=key_hash,
                    window_start=window_start,
                    counter=cost,
                    payload_hash=None,
                    status="RESERVED",
                    expires_at=expires,
                )
                .on_conflict_do_update(
                    index_elements=["namespace", "key_hash", "window_start"],
                    set_={"counter": table.c.counter + cost, "expires_at": expires},
                    where=table.c.counter + cost <= limit,
                )
            )
            result = await session.execute(statement)
            _ret: bool = cast(CursorResult[Any], result).rowcount == 1
            return _ret

    async def finish_idempotency(self, *, actor_id: str, idempotency_key: str, status: str) -> None:
        if status not in {"COMPLETED", "FAILED"}:
            raise ValueError("invalid terminal idempotency status")
        key_hash = _digest(f"{actor_id}\0{idempotency_key}")
        async with self.sessions() as session, session.begin():
            await session.execute(
                update(AislToolExecutionState)
                .where(
                    AislToolExecutionState.namespace == "idem",
                    AislToolExecutionState.key_hash == key_hash,
                    AislToolExecutionState.window_start == 0,
                )
                .values(status=status)
            )

    async def release_idempotency(self, *, actor_id: str, idempotency_key: str) -> None:
        """Delete a still-RESERVED key when the call was refused before any provider call."""
        key_hash = _digest(f"{actor_id}\0{idempotency_key}")
        async with self.sessions() as session, session.begin():
            await session.execute(
                delete(AislToolExecutionState).where(
                    AislToolExecutionState.namespace == "idem",
                    AislToolExecutionState.key_hash == key_hash,
                    AislToolExecutionState.window_start == 0,
                    AislToolExecutionState.status == "RESERVED",
                )
            )
