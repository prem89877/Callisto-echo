"""Typed port for the absent WORE runtime. NOT INTEGRATED: no implementation here."""

from __future__ import annotations

from typing import Protocol

from app.cims.retry import RetryState


class RetryStatePort(Protocol):
    async def load(self, task_id: str, action_id: str) -> tuple[RetryState, int]:
        """Return the state and its version."""
        ...

    async def compare_and_set(
        self, task_id: str, action_id: str, state: RetryState, expected_version: int
    ) -> bool:
        """Persist only if the version is unchanged."""
        ...
