"""429 / Retry-After parsing, bounded backoff with jitter and a throttle hook."""

from __future__ import annotations

import asyncio
import math
import random
import time
from collections.abc import Awaitable, Callable
from email.utils import parsedate_to_datetime
from typing import Protocol, TypeVar

from app.cims.foundation.rate_limit import Reservation
from app.shared_types.failures import FailureClass

MAX_ATTEMPTS = 3
BASE_SECONDS = 0.5
CAP_SECONDS = 30.0
T = TypeVar("T")
# Retrying permanent, auth, policy, invalid or uncertain outcomes is never allowed.
_RETRYABLE = frozenset(
    {
        FailureClass.RATE_LIMIT,
        FailureClass.TRANSIENT,
        FailureClass.TIMEOUT_BEFORE_DISPATCH,
        FailureClass.DEPENDENCY_UNAVAILABLE,
    }
)


def parse_retry_after(value: str | None, *, now: float | None = None) -> float | None:
    """Delta-seconds or HTTP-date (RFC 9110). Unparseable input returns None."""
    if not value:
        return None
    text = value.strip()
    if text.isascii() and text.isdigit():
        seconds = float(text)
        return seconds if math.isfinite(seconds) else None
    try:
        when = parsedate_to_datetime(text)
    except (TypeError, ValueError):
        return None
    if when.tzinfo is None:
        return None
    return max(0.0, when.timestamp() - (time.time() if now is None else now))


def backoff_delay(
    attempt: int,
    retry_after: float | None = None,
    rand: Callable[[], float] = random.random,
) -> float:
    """Full jitter over an exponential cap; never shorter than Retry-After."""
    ceiling = min(CAP_SECONDS, BASE_SECONDS * 2 ** min(max(attempt, 0), 16))
    jittered = rand() * ceiling
    return jittered if retry_after is None else retry_after + rand() * BASE_SECONDS


async def call_with_retry(
    call: Callable[[], Awaitable[T]],
    *,
    side_effect: bool,
    max_attempts: int = MAX_ATTEMPTS,
    max_wait_seconds: float = 60.0,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    rand: Callable[[], float] = random.random,
) -> T:
    """Retry errors that declare a retryable ``failure_class``, within both bounds.

    With ``side_effect`` only a provider refusal (rate limit) is retried. If Retry-After is
    longer than the remaining wait budget the error is raised for WORE to reschedule.
    """
    if max_attempts < 1:
        raise ValueError("max_attempts must be at least 1")
    waited = 0.0
    attempt = 0
    while True:
        try:
            return await call()
        except Exception as exc:
            kind = getattr(exc, "failure_class", None)
            allowed = {FailureClass.RATE_LIMIT} if side_effect else _RETRYABLE
            attempt += 1
            if kind not in allowed or attempt >= max_attempts:
                raise
            delay = backoff_delay(attempt - 1, getattr(exc, "retry_after_seconds", None), rand)
            if waited + delay > max_wait_seconds:
                raise
            waited += delay
            await sleep(delay)


class Reservable(Protocol):
    async def reserve(self, provider_id: str, operation_id: str) -> Reservation: ...


async def wait_for_slot(
    limiter: Reservable,
    provider_id: str,
    operation_id: str,
    *,
    max_wait_seconds: float,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    rand: Callable[[], float] = random.random,
) -> Reservation:
    """Queue hook: wait a bounded time for capacity. Unconfigured keys never wait."""
    waited = 0.0
    while True:
        result = await limiter.reserve(provider_id, operation_id)
        if result.allowed or result.reason == "unconfigured":
            return result
        delay = (result.retry_after_seconds or BASE_SECONDS) + rand() * BASE_SECONDS
        if waited + delay > max_wait_seconds:
            return result
        waited += delay
        await sleep(delay)
