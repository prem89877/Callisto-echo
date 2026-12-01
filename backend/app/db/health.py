"""Database connectivity check."""

import asyncio
import logging
import time
from dataclasses import dataclass
from typing import Literal

from sqlalchemy import text
from sqlalchemy.exc import TimeoutError as PoolTimeoutError
from sqlalchemy.ext.asyncio import AsyncEngine

logger = logging.getLogger("callisto.db")

DatabaseState = Literal["ok", "unavailable", "not_configured"]
FailureReason = Literal["timeout", "connection_failed"]


@dataclass(frozen=True, slots=True)
class DatabaseCheckResult:
    status: DatabaseState
    latency_ms: float | None = None
    reason: FailureReason | None = None


async def check_database(engine: AsyncEngine | None, timeout: float) -> DatabaseCheckResult:
    """Run ``SELECT 1`` on a real connection. Never reports ``ok`` unless it succeeded.

    Only the exception class name is logged at WARNING level (no URL, SQL or
    parameters). Full details appear at DEBUG level, which production forbids.
    """
    if engine is None:
        return DatabaseCheckResult(status="not_configured")

    started = time.perf_counter()
    try:
        async with asyncio.timeout(timeout):
            async with engine.connect() as connection:
                await connection.execute(text("SELECT 1"))
    except (TimeoutError, PoolTimeoutError):
        logger.warning("Database check timed out after %.1fs", timeout)
        return DatabaseCheckResult(status="unavailable", reason="timeout")
    except Exception as exc:
        logger.warning("Database check failed: %s", type(exc).__name__)
        logger.debug("Database check failure details", exc_info=True)
        return DatabaseCheckResult(status="unavailable", reason="connection_failed")

    latency_ms = round((time.perf_counter() - started) * 1000, 1)
    return DatabaseCheckResult(status="ok", latency_ms=latency_ms)
