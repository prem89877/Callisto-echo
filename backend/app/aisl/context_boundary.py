"""Safe context assembly contracts for NEIA → AISL → Context Builder → Planner."""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Protocol

from app.aisl.detection import AISLPromptInjectionDetector
from app.aisl.types import (
    AISLInspectionRequest,
    AISLInspectionResult,
    AISLOutcome,
    TaintLevel,
    TaintMetadata,
)


@dataclass(frozen=True, slots=True)
class NEIAInspectedContent:
    """NEIA adapter output; raw page remains evidence, never planner instructions."""

    source_request: AISLInspectionRequest
    compact_ir: str
    compact_ir_taint: TaintMetadata
    inspection_result: AISLInspectionResult


class NEIAInspectionPort(Protocol):
    async def inspect_and_extract(self, source_id: str) -> NEIAInspectedContent: ...


@dataclass(frozen=True, slots=True)
class TrustedInstruction:
    text: str
    policy_id: str
    policy_version: str

    def __post_init__(self) -> None:
        if not self.text.strip() or not self.policy_id or not self.policy_version:
            raise ValueError("trusted instructions require a non-empty platform policy reference")


@dataclass(frozen=True, slots=True)
class ContextSegment:
    text: str
    trust_zone: str
    instruction_authority: str
    taint: TaintMetadata
    source_id: str

    def __post_init__(self) -> None:
        if self.trust_zone not in {"TRUSTED_INSTRUCTIONS", "UNTRUSTED_DATA"}:
            raise ValueError("invalid context trust zone")
        if self.trust_zone == "UNTRUSTED_DATA" and self.instruction_authority != "DATA_ONLY":
            raise ValueError("untrusted content cannot have instruction authority")
        if self.trust_zone == "TRUSTED_INSTRUCTIONS" and (
            self.source_id != "platform-policy" or self.instruction_authority != "SYSTEM_POLICY"
        ):
            raise ValueError("trusted instruction segments require platform policy provenance")
        if self.trust_zone == "TRUSTED_INSTRUCTIONS" and any(
            label
            in {
                TaintLevel.UNTRUSTED,
                TaintLevel.EXTERNAL,
                TaintLevel.USER_SUPPLIED,
                TaintLevel.DERIVED_FROM_UNTRUSTED,
            }
            for label in self.taint.labels
        ):
            raise ValueError("tainted content cannot enter trusted instruction context")


class AISLContextBoundary:
    """Builds typed separated segments; it never authorizes platform actions."""

    def __init__(self, detector: AISLPromptInjectionDetector) -> None:
        self.detector = detector

    async def from_neia(self, inspected: NEIAInspectedContent) -> ContextSegment:
        req = inspected.source_request
        if req.source_kind.lower() not in {"webpage", "browser", "web"}:
            raise ValueError("NEIA browser contract requires webpage source kind")
        if inspected.compact_ir_taint != req.taint.derive("neia_compact_ir"):
            raise ValueError("NEIA compact IR taint mismatch")
        result = inspected.inspection_result
        if result.taint != req.taint or result.provenance != req.provenance:
            raise ValueError("NEIA inspection result provenance/taint mismatch")
        if result.outcome not in {
            AISLOutcome.ALLOW,
            AISLOutcome.ALLOW_WITH_RESTRICTIONS,
            AISLOutcome.REQUIRE_CLARIFICATION,
            AISLOutcome.REQUIRE_APPROVAL,
        }:
            raise ValueError("NEIA content is not eligible for context assembly")
        # Inspect the raw webpage too; caller must supply NEIA's raw-source inspection result.
        compact_request = AISLInspectionRequest(
            content=inspected.compact_ir,
            content_ref=req.content_ref + ":compact-ir",
            source_kind="neia_compact_ir",
            provenance=replace(
                req.provenance,
                source_kind="neia_compact_ir",
                content_sha256=None,
                integrity_reference=req.provenance.content_sha256
                or req.provenance.integrity_reference,
            ),
            taint=inspected.compact_ir_taint.derive("aisl_compact_ir_scan"),
            run_id=req.run_id,
            step_id=req.step_id,
        )
        compact_findings = await self.detector.inspect(compact_request)
        if compact_findings:
            raise ValueError("NEIA compact IR contains suspicious instructions")
        return ContextSegment(
            inspected.compact_ir,
            "UNTRUSTED_DATA",
            "DATA_ONLY",
            inspected.compact_ir_taint,
            req.provenance.source_id or req.content_ref,
        )

    @staticmethod
    def assemble(
        trusted_instructions: TrustedInstruction, untrusted_segments: tuple[ContextSegment, ...]
    ) -> tuple[ContextSegment, ...]:
        if not isinstance(trusted_instructions, TrustedInstruction):
            raise ValueError("trusted instruction context must originate from a platform policy")
        if any(
            segment.trust_zone != "UNTRUSTED_DATA" or segment.instruction_authority != "DATA_ONLY"
            for segment in untrusted_segments
        ):
            raise ValueError("untrusted context cannot be promoted into instruction context")
        trusted = ContextSegment(
            trusted_instructions.text,
            "TRUSTED_INSTRUCTIONS",
            "SYSTEM_POLICY",
            TaintMetadata(labels=()),
            "platform-policy",
        )
        return (trusted, *untrusted_segments)
