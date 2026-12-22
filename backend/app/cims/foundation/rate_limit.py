"""PostgreSQL rate limit manager for provider and provider+operation keys.

No configured limit: denied. Reservations lock the provider's policy rows (provider-wide
first, then operation), so workers on any instance see one consistent count and other
providers are never blocked. Redis is not used; a later backend implements ``RateLimitPort``.
"""

from __future__ import annotations

import logging
import math
import time
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass

from sqlalchemy import delete, func, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.cims.foundation.rate_limit_models import (
    PROVIDER_WIDE,
    RateLimitLeaseRow,
    RateLimitPolicyRow,
    RateLimitWindowRow,
)

logger = logging.getLogger("callisto.cims.rate_limit")

LEASE_SECONDS = 300.0
MAX_STRIKE_BACKOFF = 300.0
_BUSY_RETRY_SECONDS = 1.0


@dataclass(frozen=True, slots=True)
class Reservation:
    allowed: bool
    reason: str = "ok"  # ok | unconfigured | window_exhausted | concurrency | blocked
    retry_after_seconds: float | None = None
    lease_id: str | None = None


class DatabaseRateLimiter:
    """Uses its own transactions, so a caller's rollback never refunds a consumed call."""

    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        clock: Callable[[], float] | None = None,
        lease_seconds: float = LEASE_SECONDS,
    ) -> None:
        self._sessions = sessions
        self._clock = clock
        self._lease_seconds = lease_seconds

    async def _now(self, session: AsyncSession) -> float:
        """Database time on PostgreSQL, so instance clock skew cannot reset a window."""
        if self._clock is not None:
            return self._clock()
        if session.get_bind().dialect.name != "postgresql":
            return time.time()
        value = await session.scalar(text("SELECT EXTRACT(EPOCH FROM clock_timestamp())"))
        return float(value)

    async def configure(
        self,
        provider_id: str,
        operation_id: str = PROVIDER_WIDE,
        *,
        windows: Mapping[int, int] | None = None,
        max_concurrency: int | None = None,
        source: str,
    ) -> None:
        """Replace a key's limits. Admin mutation: must already be authorized by AASF.

        ``windows`` maps window seconds to max calls; ``source`` cites where the numbers
        came from (provider document or account configuration).
        """
        windows = dict(windows or {})
        if not source.strip():
            raise ValueError("source is required: never invent provider limits")
        if any(s <= 0 or n <= 0 for s, n in windows.items()):
            raise ValueError("window_seconds and max_calls must be positive")
        if max_concurrency is not None and max_concurrency <= 0:
            raise ValueError("max_concurrency must be positive")
        if not windows and max_concurrency is None:
            raise ValueError("at least one limit is required")
        async with self._sessions.begin() as session:
            policy = await session.get(
                RateLimitPolicyRow, (provider_id, operation_id), with_for_update=True
            )
            if policy is None:
                policy = RateLimitPolicyRow(provider_id=provider_id, operation_id=operation_id)
                session.add(policy)
            policy.max_concurrency, policy.source = max_concurrency, source[:500]
            existing = {
                w.window_seconds: w
                for w in await self._windows(session, provider_id, (operation_id,))
            }
            for seconds, row in existing.items():
                if seconds not in windows:
                    await session.delete(row)
            for seconds, max_calls in windows.items():
                if seconds in existing:
                    existing[seconds].max_calls = max_calls  # usage is kept
                else:
                    session.add(
                        RateLimitWindowRow(
                            provider_id=provider_id,
                            operation_id=operation_id,
                            window_seconds=seconds,
                            max_calls=max_calls,
                        )
                    )

    async def set_limit(
        self, provider_id: str, operation_id: str, *, max_calls: int, window_seconds: int
    ) -> None:
        """Single-window shorthand for ``configure``."""
        await self.configure(
            provider_id,
            operation_id,
            windows={window_seconds: max_calls},
            source="admin_configured",
        )

    @staticmethod
    async def _windows(
        session: AsyncSession, provider_id: str, keys: tuple[str, ...]
    ) -> list[RateLimitWindowRow]:
        statement = select(RateLimitWindowRow).where(
            RateLimitWindowRow.provider_id == provider_id,
            RateLimitWindowRow.operation_id.in_(keys),
        )
        return list((await session.execute(statement)).scalars())

    async def _evaluate(
        self, session: AsyncSession, provider_id: str, operation_id: str, now: float
    ) -> tuple[Reservation, list[RateLimitWindowRow]]:
        keys = (PROVIDER_WIDE, operation_id)
        policies = list(
            (
                await session.execute(
                    select(RateLimitPolicyRow).where(
                        RateLimitPolicyRow.provider_id == provider_id,
                        RateLimitPolicyRow.operation_id.in_(keys),
                    )
                )
            ).scalars()
        )
        windows = await self._windows(session, provider_id, keys)
        # A policy created only by a 429 penalty has no limit and does not count.
        if not windows and all(p.max_concurrency is None for p in policies):
            blocked = max((p.blocked_until - now for p in policies), default=0)
            return Reservation(False, "unconfigured", blocked if blocked > 0 else None), []
        blocked = max((p.blocked_until - now for p in policies), default=0)
        if blocked > 0:
            return Reservation(False, "blocked", blocked), []
        waits = [
            w.window_start + w.window_seconds - now
            for w in windows
            if w.window_start + w.window_seconds > now and w.used >= w.max_calls
        ]
        if waits:
            return Reservation(False, "window_exhausted", max(waits)), []
        for policy in policies:
            if policy.max_concurrency is None:
                continue
            statement = select(func.count()).where(
                RateLimitLeaseRow.provider_id == provider_id,
                RateLimitLeaseRow.expires_at > now,
            )
            if policy.operation_id != PROVIDER_WIDE:
                statement = statement.where(RateLimitLeaseRow.operation_id == operation_id)
            if (await session.scalar(statement) or 0) >= policy.max_concurrency:
                return Reservation(False, "concurrency", _BUSY_RETRY_SECONDS), []
        return Reservation(True), windows

    async def reserve(self, provider_id: str, operation_id: str) -> Reservation:
        """Atomically check every limit, count the call and take a concurrency lease."""
        async with self._sessions.begin() as session:
            # A no-op UPDATE takes the row lock (PostgreSQL) or write lock (SQLite).
            for key in (PROVIDER_WIDE, operation_id):
                await session.execute(
                    update(RateLimitPolicyRow)
                    .where(
                        RateLimitPolicyRow.provider_id == provider_id,
                        RateLimitPolicyRow.operation_id == key,
                    )
                    .values(strikes=RateLimitPolicyRow.strikes)
                )
            now = await self._now(session)
            result, windows = await self._evaluate(session, provider_id, operation_id, now)
            if not result.allowed:
                logger.info(
                    "rate limit denied provider=%s operation=%s reason=%s",
                    provider_id,
                    operation_id,
                    result.reason,
                )
                return result
            for window in windows:
                if window.window_start + window.window_seconds <= now:
                    window.window_start, window.used = now, 0
                window.used += 1
            await session.execute(
                delete(RateLimitLeaseRow).where(
                    RateLimitLeaseRow.provider_id == provider_id,
                    RateLimitLeaseRow.expires_at <= now,
                )
            )
            lease_id = str(uuid.uuid4())
            session.add(
                RateLimitLeaseRow(
                    id=lease_id,
                    provider_id=provider_id,
                    operation_id=operation_id,
                    expires_at=now + self._lease_seconds,
                )
            )
            return Reservation(True, lease_id=lease_id)

    async def release(self, lease_id: str, *, succeeded: bool = False) -> None:
        """Free the concurrency slot; the counted call is never refunded."""
        async with self._sessions.begin() as session:
            lease = await session.get(RateLimitLeaseRow, lease_id)
            if lease is None:
                return
            if succeeded:
                await session.execute(
                    update(RateLimitPolicyRow)
                    .where(
                        RateLimitPolicyRow.provider_id == lease.provider_id,
                        RateLimitPolicyRow.operation_id == lease.operation_id,
                    )
                    .values(strikes=0)
                )
            await session.delete(lease)

    async def penalize(
        self, provider_id: str, operation_id: str, retry_after_seconds: float | None = None
    ) -> float:
        """Record a provider 429. Without Retry-After the block doubles up to a cap."""
        if retry_after_seconds is not None and not (
            math.isfinite(retry_after_seconds) and retry_after_seconds >= 0
        ):
            retry_after_seconds = None
        async with self._sessions.begin() as session:
            policy = await session.get(
                RateLimitPolicyRow, (provider_id, operation_id), with_for_update=True
            )
            if policy is None:
                policy = RateLimitPolicyRow(
                    provider_id=provider_id, operation_id=operation_id, strikes=0, blocked_until=0
                )
                session.add(policy)
            now = await self._now(session)
            delay = retry_after_seconds
            if delay is None:
                delay = min(float(2 ** min(policy.strikes, 16)), MAX_STRIKE_BACKOFF)
            policy.strikes += 1
            policy.blocked_until = max(policy.blocked_until, now + delay)
        logger.warning(
            "provider throttled provider=%s operation=%s seconds=%.1f",
            provider_id,
            operation_id,
            delay,
        )
        return delay

    async def available(self, provider_id: str, operation_id: str) -> bool:
        """Read-only check used for routing; it consumes nothing."""
        async with self._sessions() as session:
            now = await self._now(session)
            result, _ = await self._evaluate(session, provider_id, operation_id, now)
        return result.allowed

    async def acquire(self, provider_id: str, operation_id: str) -> bool:
        """Count one call without holding a concurrency slot."""
        result = await self.reserve(provider_id, operation_id)
        if result.lease_id:
            await self.release(result.lease_id)
        return result.allowed

    async def cleanup(self) -> int:
        """Delete expired leases. Windows are one row per key and reset in place."""
        async with self._sessions.begin() as session:
            now = await self._now(session)
            done = await session.execute(
                delete(RateLimitLeaseRow)
                .where(RateLimitLeaseRow.expires_at <= now)
                .returning(RateLimitLeaseRow.id)
            )
            return len(done.all())
