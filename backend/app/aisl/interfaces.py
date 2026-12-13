"""AISL integration ports. Concrete providers and wire contracts remain UNDEFINED."""

from __future__ import annotations

from typing import Protocol

from app.aisl.types import (
    AISLFinding,
    AISLInspectionRequest,
    AISLInspectionResult,
    AISLSecurityEvent,
)


class AISLDetector(Protocol):
    """PROPOSED: trusted detector adapter; must return validated findings."""

    async def inspect(self, request: AISLInspectionRequest) -> tuple[AISLFinding, ...]: ...


class AISLEventSink(Protocol):
    """PROPOSED: persistence adapter; storage ownership/schema mapping is UNDEFINED."""

    async def append(self, event: AISLSecurityEvent) -> None: ...


class AISLPolicyProvider(Protocol):
    """PROPOSED: versioned policy source; remote policy distribution is UNDEFINED."""

    def version(self) -> str: ...
    def evaluate(
        self, request: AISLInspectionRequest, findings: tuple[AISLFinding, ...]
    ) -> AISLInspectionResult: ...
