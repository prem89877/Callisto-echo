"""Planner-facing Context Builder boundary: typed instructions and data remain separate."""

from __future__ import annotations

from dataclasses import dataclass

from app.aisl.context_boundary import AISLContextBoundary, ContextSegment, TrustedInstruction


@dataclass(frozen=True, slots=True)
class PlannerContext:
    """Structured planner input; untrusted data is not concatenated into instructions."""

    instruction_segment: ContextSegment
    data_segments: tuple[ContextSegment, ...]

    def __post_init__(self) -> None:
        if self.instruction_segment.trust_zone != "TRUSTED_INSTRUCTIONS":
            raise ValueError("planner instruction segment must be platform policy")
        if any(
            item.trust_zone != "UNTRUSTED_DATA" or item.instruction_authority != "DATA_ONLY"
            for item in self.data_segments
        ):
            raise ValueError("planner data segments must remain untrusted data")


class AISLContextBuilder:
    def __init__(self, boundary: AISLContextBoundary) -> None:
        self.boundary = boundary

    def build(
        self, *, trusted_policy: TrustedInstruction, data_segments: tuple[ContextSegment, ...]
    ) -> PlannerContext:
        assembled = self.boundary.assemble(trusted_policy, data_segments)
        return PlannerContext(assembled[0], assembled[1:])
