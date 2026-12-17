"""Provider availability / rate-limit interface and an in-memory implementation.

The in-memory class is for tests and single-process MVP use only; production needs
a shared store so that limits and outages are seen by every worker.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol


class ProviderStatus(StrEnum):
    AVAILABLE = "available"
    RATE_LIMITED = "rate_limited"
    UNAVAILABLE = "unavailable"


@dataclass(frozen=True, slots=True)
class Admission:
    allowed: bool
    rate_limited: bool = False
    retry_after_seconds: float | None = None

    @property
    def status(self) -> ProviderStatus:
        if self.allowed:
            return ProviderStatus.AVAILABLE
        return ProviderStatus.RATE_LIMITED if self.rate_limited else ProviderStatus.UNAVAILABLE


class ProviderStatusPort(Protocol):
    async def admit(self, *, provider_id: str, model_id: str, input_tokens: int) -> Admission: ...


class InMemoryProviderStatus:
    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._outages: set[str] = set()
        self._limited_until: dict[str, float] = {}

    def set_outage(self, provider_id: str, down: bool = True) -> None:
        (self._outages.add if down else self._outages.discard)(provider_id)

    def set_rate_limited(self, provider_id: str, seconds: float) -> None:
        self._limited_until[provider_id] = self._clock() + seconds

    async def admit(self, *, provider_id: str, model_id: str, input_tokens: int) -> Admission:
        if provider_id in self._outages:
            return Admission(False)
        remaining = self._limited_until.get(provider_id, 0.0) - self._clock()
        if remaining > 0:
            return Admission(False, rate_limited=True, retry_after_seconds=remaining)
        return Admission(True)
