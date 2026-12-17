"""UMCS implementation of the BBPS ``DuplicatePaymentGuard`` port (structural, no BBPS import).

Build one instance per authenticated user. ``claim`` uses its own session and commits before
returning, so the claim survives whatever the caller's transaction does next.
"""

from __future__ import annotations

import re
import uuid

from sqlalchemy import insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db.rls import attach_user_context
from app.umcs.models import IdempotencyClaim

_MAX_KEY_LENGTH = 128
_FINGERPRINT = re.compile(r"[0-9a-f]{64}")


def _is_duplicate_key(error: IntegrityError) -> bool:
    """Only a primary-key/unique violation; other integrity errors must not read as duplicate."""
    original = error.orig
    if getattr(original, "sqlstate", None) == "23505":  # PostgreSQL (asyncpg)
        return True
    return getattr(original, "sqlite_errorname", None) in {  # SQLite (tests)
        "SQLITE_CONSTRAINT_PRIMARYKEY",
        "SQLITE_CONSTRAINT_UNIQUE",
    }


class UMCSDuplicatePaymentGuard:
    def __init__(self, factory: async_sessionmaker[AsyncSession], *, user_id: uuid.UUID) -> None:
        self._factory = factory
        self._user_id = user_id

    async def claim(self, *, idempotency_key: str, action_fingerprint: str) -> bool:
        """True on the first claim, False for a claimed key; every other failure raises."""
        if not idempotency_key.strip() or len(idempotency_key) > _MAX_KEY_LENGTH:
            raise ValueError("idempotency_key must contain 1-128 characters")
        if not _FINGERPRINT.fullmatch(action_fingerprint):
            raise ValueError("action_fingerprint must be 64 lowercase hex characters")
        async with self._factory() as session:
            attach_user_context(session, self._user_id)
            try:
                await session.execute(
                    insert(IdempotencyClaim).values(
                        user_id=self._user_id,
                        idempotency_key=idempotency_key,
                        action_fingerprint=action_fingerprint,
                    )
                )
                await session.commit()
            except IntegrityError as error:
                await session.rollback()
                if _is_duplicate_key(error):
                    return False
                raise
        return True
