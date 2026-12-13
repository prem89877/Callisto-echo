"""AISL side of the NEIA browser-content contract.

NEIA remains the owner of browser inspection, capture and compact-IR production.
This adapter ensures AISL scans both raw captured content and the compact IR before
Context Builder receives a data-only segment.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from app.aisl.context_boundary import AISLContextBoundary, ContextSegment, NEIAInspectedContent
from app.aisl.ingress import AISLIngress, AISLSourceKind
from app.aisl.types import AISLOutcome


@dataclass(frozen=True, slots=True)
class NEIAPageSnapshot:
    source_id: str
    raw_content: str
    compact_ir: str
    owner: str | None = None
    source_uri: str | None = None


class NEIACapturePort(Protocol):
    """PROPOSED adapter contract; concrete NEIA capture API is not in this repository."""

    async def capture_and_inspect(self, source_id: str) -> NEIAPageSnapshot: ...


@dataclass(frozen=True, slots=True)
class AISLNEIAResult:
    raw_outcome: AISLOutcome
    compact_outcome: AISLOutcome | None
    context_segment: ContextSegment | None


class AISLNEIAAdapter:
    def __init__(self, *, ingress: AISLIngress, boundary: AISLContextBoundary) -> None:
        self.ingress = ingress
        self.boundary = boundary

    async def inspect_source(self, capture: NEIACapturePort, source_id: str) -> AISLNEIAResult:
        """Ask NEIA to inspect/capture first, then scan its raw evidence and compact IR."""
        if not source_id or len(source_id) > 256:
            raise ValueError("source_id must contain 1-256 characters")
        snapshot = await capture.capture_and_inspect(source_id)
        if not isinstance(snapshot, NEIAPageSnapshot) or snapshot.source_id != source_id:
            raise ValueError("NEIA returned an invalid or mismatched capture snapshot")
        return await self.scan_snapshot(snapshot)

    async def scan_snapshot(self, snapshot: NEIAPageSnapshot) -> AISLNEIAResult:
        raw = await self.ingress.inspect(
            content=snapshot.raw_content,
            source_id=snapshot.source_id,
            source_kind=AISLSourceKind.WEBPAGE,
            owner=snapshot.owner,
            source_uri=snapshot.source_uri,
        )
        if raw.result.outcome not in {
            AISLOutcome.ALLOW,
            AISLOutcome.ALLOW_WITH_RESTRICTIONS,
            AISLOutcome.REQUIRE_CLARIFICATION,
            AISLOutcome.REQUIRE_APPROVAL,
        }:
            return AISLNEIAResult(raw.result.outcome, None, None)
        compact = await self.ingress.inspect(
            content=snapshot.compact_ir,
            source_id=f"{snapshot.source_id}:compact-ir",
            source_kind=AISLSourceKind.WEBPAGE,
            owner=snapshot.owner,
            source_uri=snapshot.source_uri,
            metadata={"derived_from": snapshot.source_id, "representation": "NEIA_COMPACT_IR"},
        )
        if compact.result.outcome not in {
            AISLOutcome.ALLOW,
            AISLOutcome.ALLOW_WITH_RESTRICTIONS,
            AISLOutcome.REQUIRE_CLARIFICATION,
            AISLOutcome.REQUIRE_APPROVAL,
        }:
            return AISLNEIAResult(raw.result.outcome, compact.result.outcome, None)
        # The compact IR has its own capture ID plus a derivation reference. Preserve
        # original source lineage and mark the transformation; never promote trust.
        if raw.payload is None:
            return AISLNEIAResult(raw.result.outcome, None, None)
        compact_taint = raw.payload.taint.derive("neia_compact_ir")
        from dataclasses import replace

        inspected = NEIAInspectedContent(
            source_request=replace(raw.request, source_kind="webpage"),
            compact_ir=snapshot.compact_ir,
            compact_ir_taint=compact_taint,
            inspection_result=raw.result,
        )
        segment = await self.boundary.from_neia(inspected)
        return AISLNEIAResult(raw.result.outcome, compact.result.outcome, segment)
