"""AISL side of the NEIA browser-content contract.

NEIA remains the owner of browser inspection, capture and compact-IR production.
This adapter ensures AISL scans both raw captured content and the compact IR before
Context Builder receives a data-only segment.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import asdict, dataclass, replace
from typing import Any, Protocol

from app.aisl.context_boundary import AISLContextBoundary, ContextSegment, NEIAInspectedContent
from app.aisl.ingress import AISLIngress, AISLSourceKind
from app.aisl.types import AISLOutcome
from app.shared_types.browser_provenance import (
    BrowserProvenance,
    NEIASecurityError,
    provenance_from_wire,
)


@dataclass(frozen=True, slots=True)
class NEIAPageSnapshot:
    source_id: str
    raw_content: str
    compact_ir: str
    owner: str | None = None
    source_uri: str | None = None
    provenance: tuple[BrowserProvenance, ...] = ()
    # (text, index into provenance); together they are exactly raw_content.
    segments: tuple[tuple[str, int], ...] = ()

    def __post_init__(self) -> None:
        if not self.provenance and not self.segments:
            return  # non-browser producers of the pre-1.1 shape
        if not all(isinstance(item, BrowserProvenance) for item in self.provenance):
            raise NEIASecurityError("NEIA_PROVENANCE_INVALID")
        for segment in self.segments:
            if not (
                isinstance(segment, tuple)
                and len(segment) == 2
                and isinstance(segment[0], str)
                and type(segment[1]) is int
                and 0 <= segment[1] < len(self.provenance)
            ):
                raise NEIASecurityError("NEIA_PROVENANCE_SEGMENT_INVALID")
        if "\n".join(text for text, _ in self.segments) != self.raw_content:
            raise NEIASecurityError("NEIA_PROVENANCE_COVERAGE_INVALID")


def _record(value: object) -> BrowserProvenance:
    if not isinstance(value, Mapping):
        raise NEIASecurityError("NEIA_PROVENANCE_INVALID")
    required = ("source_id", "frame_id", "captured_at")
    if value.get("trust") != "untrusted" or not all(
        isinstance(value.get(name), str) and value[name] for name in required
    ):
        raise NEIASecurityError("NEIA_PROVENANCE_INVALID")
    return provenance_from_wire(value)


def snapshot_from_wire(source_id: str, wire: Mapping[str, Any]) -> NEIAPageSnapshot:
    """Strict form for NEIA captures: missing or invalid provenance rejects the snapshot."""
    records, segments = wire.get("provenance"), wire.get("segments")
    if not isinstance(records, list) or not records or not isinstance(segments, list):
        raise NEIASecurityError("NEIA_PROVENANCE_MISSING")
    if not all(isinstance(item, Mapping) for item in segments):
        raise NEIASecurityError("NEIA_PROVENANCE_SEGMENT_INVALID")
    return NEIAPageSnapshot(
        source_id=source_id,
        raw_content=wire["raw_content"],
        compact_ir=wire["compact_ir"],
        source_uri=wire.get("source_uri"),
        provenance=tuple(_record(item) for item in records),
        segments=tuple((item.get("text"), item.get("provenance")) for item in segments),
    )


def _aisl_metadata(snapshot: NEIAPageSnapshot) -> dict[str, Any]:
    """Provenance and taint for AISL. Detection stays entirely inside AISL."""
    if not snapshot.provenance:
        return {}
    return {
        "neia_provenance": [
            {**asdict(item), "taint": list(item.taint)} for item in snapshot.provenance
        ],
        "neia_taint": sorted({tag for item in snapshot.provenance for tag in item.taint}),
        "neia_origins": sorted({item.origin for item in snapshot.provenance}),
    }


class NEIACapturePort(Protocol):
    """PROPOSED adapter contract; concrete NEIA capture API is not in this repository."""

    async def capture_and_inspect(self, source_id: str) -> NEIAPageSnapshot: ...


@dataclass(frozen=True, slots=True)
class AISLNEIAResult:
    raw_outcome: AISLOutcome
    compact_outcome: AISLOutcome | None
    context_segment: ContextSegment | None
    provenance: tuple[BrowserProvenance, ...] = ()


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
            metadata=_aisl_metadata(snapshot),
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
            metadata={
                **_aisl_metadata(snapshot),
                "derived_from": snapshot.source_id,
                "representation": "NEIA_COMPACT_IR",
            },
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

        inspected = NEIAInspectedContent(
            source_request=replace(raw.request, source_kind="webpage"),
            compact_ir=snapshot.compact_ir,
            compact_ir_taint=compact_taint,
            inspection_result=raw.result,
        )
        segment = await self.boundary.from_neia(inspected)
        return AISLNEIAResult(
            raw.result.outcome, compact.result.outcome, segment, snapshot.provenance
        )
