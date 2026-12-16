"""PostgreSQL backend for ``NEIAApprovalHandler``: reuses ``app/aasf/approval_store.py``.

Every call opens its own short session bound to ONE user (``attach_user_context``), so RLS
applies and another user's approval is never visible. It adds no table and no migration.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Mapping, Sequence
from contextlib import asynccontextmanager
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.aasf.approval_store import DatabaseApprovalProvider, as_record, create_request, get_request
from app.db.models.aasf import ApprovalRecord
from app.db.rls import attach_user_context
from app.neia.grants import ensure_step_grant


class DatabaseApprovalBackend:
    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        user_id: uuid.UUID,
        signing_key: str | None,
        *,
        own_urls: Sequence[str] = (),
    ) -> None:
        self._factory = session_factory
        self._user_id = user_id
        self._key = signing_key
        # CALLISTO's own frontend URLs: never a valid target for a NEIA grant or approval.
        self._own_urls = tuple(own_urls)

    @asynccontextmanager
    async def _session(self) -> AsyncIterator[AsyncSession]:
        async with self._factory() as session:
            attach_user_context(session, self._user_id)
            yield session

    async def find(self, run_id: str, step_id: str) -> Mapping[str, Any] | None:
        async with self._session() as session:
            row = (
                (
                    await session.execute(
                        select(ApprovalRecord)
                        .where(
                            ApprovalRecord.user_id == self._user_id,
                            ApprovalRecord.run_id == run_id,
                            ApprovalRecord.step_id == step_id,
                        )
                        .order_by(ApprovalRecord.issued_at.desc())
                    )
                )
                .scalars()
                .first()
            )
            return None if row is None else as_record(row)

    async def get(self, approval_id: str) -> Mapping[str, Any] | None:
        async with self._session() as session:
            row = await get_request(
                session, user_id=self._user_id, approval_id=uuid.UUID(approval_id)
            )
            return None if row is None else as_record(row)

    async def create(
        self,
        *,
        run_id: str,
        step_id: str,
        action: str,
        target: str,
        parameters: dict[str, Any],
        ttl_seconds: int,
    ) -> Mapping[str, Any]:
        async with self._session() as session:
            # Owner decision 6: the existing grant rule is not bypassed. The grant is issued
            # here, server-side, in the same transaction as the approval request.
            await ensure_step_grant(
                session,
                user_id=self._user_id,
                run_id=run_id,
                step_id=step_id,
                action=action,
                target=target,
                ttl_seconds=ttl_seconds,
                own_urls=self._own_urls,
            )
            row = await create_request(
                session,
                user_id=self._user_id,
                run_id=run_id,
                step_id=step_id,
                action=action,
                target=target,
                parameters=parameters,
                ttl_seconds=ttl_seconds,
            )
            return as_record(row)

    async def consume(self, approval_id: str) -> bool:
        async with self._session() as session:
            provider = DatabaseApprovalProvider(session, self._key)
            return await provider.consume(user_id=str(self._user_id), approval_id=approval_id)
