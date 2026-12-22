"""Durable fixed-window rate limiter for provider+operation. No configured limit: denied."""

from __future__ import annotations

import time
from collections.abc import Callable

from sqlalchemy import case, or_, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.cims.foundation.registry import RateLimitRow


class DatabaseRateLimiter:
    """Uses its own transactions, so a caller's rollback never refunds a consumed call."""

    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._sessions = sessions
        self._clock = clock

    async def set_limit(
        self, provider_id: str, operation_id: str, *, max_calls: int, window_seconds: int
    ) -> None:
        """Admin mutation: the caller must already be authorized by AASF."""
        if max_calls <= 0 or window_seconds <= 0:
            raise ValueError("max_calls and window_seconds must be positive")
        async with self._sessions.begin() as session:
            row = await session.get(RateLimitRow, (provider_id, operation_id))
            if row is None:
                session.add(
                    RateLimitRow(
                        provider_id=provider_id,
                        operation_id=operation_id,
                        max_calls=max_calls,
                        window_seconds=window_seconds,
                    )
                )
            else:
                row.max_calls, row.window_seconds = max_calls, window_seconds

    async def available(self, provider_id: str, operation_id: str) -> bool:
        """Read-only check used for routing; it consumes nothing."""
        async with self._sessions() as session:
            row = await session.get(RateLimitRow, (provider_id, operation_id))
        if row is None:
            return False
        expired = row.window_start + row.window_seconds <= int(self._clock())
        return expired or row.used < row.max_calls

    async def acquire(self, provider_id: str, operation_id: str) -> bool:
        """Consume one call in a single conditional UPDATE (safe across workers)."""
        now = int(self._clock())
        expired = RateLimitRow.window_start + RateLimitRow.window_seconds <= now
        statement = (
            update(RateLimitRow)
            .where(
                RateLimitRow.provider_id == provider_id,
                RateLimitRow.operation_id == operation_id,
                or_(expired, RateLimitRow.used < RateLimitRow.max_calls),
            )
            .values(
                used=case((expired, 1), else_=RateLimitRow.used + 1),
                window_start=case((expired, now), else_=RateLimitRow.window_start),
            )
            .returning(RateLimitRow.used)
        )
        async with self._sessions.begin() as session:
            return (await session.execute(statement)).first() is not None
