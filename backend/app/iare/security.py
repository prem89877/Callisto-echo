"""IARE's consumption of AISL decisions. No detection logic lives here (decision I4)."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

from app.aisl.types import AISLInspectionResult, AISLOutcome


class Gate(StrEnum):
    PROCEED = "proceed"
    PROCEED_CONFIRM = "proceed_with_confirmation"
    CLARIFY = "clarify"
    BLOCK = "block"
    UNAVAILABLE = "unavailable"


_GATES = {
    AISLOutcome.ALLOW: Gate.PROCEED,
    AISLOutcome.ALLOW_WITH_RESTRICTIONS: Gate.PROCEED,
    AISLOutcome.REQUIRE_APPROVAL: Gate.PROCEED_CONFIRM,
    AISLOutcome.REQUIRE_CLARIFICATION: Gate.CLARIFY,
    AISLOutcome.QUARANTINE: Gate.BLOCK,
    AISLOutcome.BLOCK: Gate.BLOCK,
    AISLOutcome.UNKNOWN: Gate.UNAVAILABLE,
}


class AISLInspectPort(Protocol):
    """Production adapter: ``(await AISLIngress.inspect(...)).result``."""

    async def inspect(
        self, *, content: str, source_id: str, source_kind: str, owner: str
    ) -> AISLInspectionResult: ...


class SecurityEventPort(Protocol):
    async def record(self, event: dict[str, object]) -> None: ...


@dataclass(frozen=True, slots=True)
class SecurityDecision:
    gate: Gate
    categories: tuple[str, ...] = ()
    reason_code: str = ""


async def consult(
    aisl: AISLInspectPort, *, content: str, source_id: str, source_kind: str, owner: str
) -> SecurityDecision:
    try:
        result = await aisl.inspect(
            content=content, source_id=source_id, source_kind=source_kind, owner=owner
        )
        return SecurityDecision(
            _GATES[result.outcome],
            tuple(f.category for f in result.findings),
            result.reason_code,
        )
    except Exception:  # fail closed
        return SecurityDecision(Gate.UNAVAILABLE, (), "aisl_unavailable")


class CCTDEScreen:
    """Implements ``app.cctde.ports.ScreenPort`` with the same AISL decision."""

    def __init__(self, aisl: AISLInspectPort) -> None:
        self._aisl = aisl

    async def is_allowed(self, *, owner_user_id: str, text: str) -> bool:
        decision = await consult(
            self._aisl,
            content=text,
            source_id="cctde-command",
            source_kind="user",
            owner=owner_user_id,
        )
        return decision.gate in (Gate.PROCEED, Gate.PROCEED_CONFIRM)
