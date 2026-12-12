"""Source classification: instruction AUTHORITY and TRUST are separate dimensions.

Authority comes only from the channel the platform itself controls (privileged policy or the
user's own turn). Authentication or platform ownership of a source raises its TRUST
classification but never its authority: free text from an authenticated API, internal agent,
memory or RAG store is still EXTERNAL_CONTENT and stays tainted.
Hierarchy: SYSTEM_POLICY > DEVELOPER_POLICY > USER_INSTRUCTION > EXTERNAL_CONTENT.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum, StrEnum

from app.aisl.ingress import AISLSourceKind
from app.aisl.types import TaintLevel


class InstructionAuthority(IntEnum):
    EXTERNAL_CONTENT = 1
    USER_INSTRUCTION = 2
    DEVELOPER_POLICY = 3
    SYSTEM_POLICY = 4


class SourceClass(StrEnum):
    USER = "user"
    WEBSITE = "website"
    EMAIL = "email"
    DOCUMENT = "document"
    API = "api"
    BROWSER_TOOL = "browser_tool"
    EXTERNAL_SERVICE = "external_service"
    RETRIEVED_MEMORY = "retrieved_memory"
    RAG = "rag"
    INTERNAL_AGENT = "internal_agent"
    TOOL_OUTPUT = "tool_output"
    DERIVED_SUMMARY = "derived_summary"


class TrustClassification(StrEnum):
    UNVERIFIED = "UNVERIFIED"
    AUTHENTICATED = "AUTHENTICATED"          # identity of the sender is verified
    PLATFORM_INTERNAL = "PLATFORM_INTERNAL"  # produced inside the platform


class ContextSection(StrEnum):
    PRIVILEGED = "PRIVILEGED_INSTRUCTIONS"
    USER = "USER_INSTRUCTIONS"
    EXTERNAL_EVIDENCE = "EXTERNAL_EVIDENCE"
    TOOL_OUTPUT = "TOOL_OUTPUT"
    DERIVED_SUMMARY = "DERIVED_SUMMARIES"
    RETRIEVED = "RETRIEVED_INFORMATION"


_SECTION = {
    SourceClass.USER: ContextSection.USER,
    SourceClass.WEBSITE: ContextSection.EXTERNAL_EVIDENCE,
    SourceClass.EMAIL: ContextSection.EXTERNAL_EVIDENCE,
    SourceClass.DOCUMENT: ContextSection.EXTERNAL_EVIDENCE,
    SourceClass.EXTERNAL_SERVICE: ContextSection.EXTERNAL_EVIDENCE,
    SourceClass.INTERNAL_AGENT: ContextSection.EXTERNAL_EVIDENCE,
    SourceClass.API: ContextSection.TOOL_OUTPUT,
    SourceClass.BROWSER_TOOL: ContextSection.TOOL_OUTPUT,
    SourceClass.TOOL_OUTPUT: ContextSection.TOOL_OUTPUT,
    SourceClass.RETRIEVED_MEMORY: ContextSection.RETRIEVED,
    SourceClass.RAG: ContextSection.RETRIEVED,
    SourceClass.DERIVED_SUMMARY: ContextSection.DERIVED_SUMMARY,
}
# AISL ingress kind each class must be scanned as (prevents mislabel-to-promote).
INGRESS_KIND = {
    SourceClass.USER: AISLSourceKind.USER,
    SourceClass.WEBSITE: AISLSourceKind.WEBPAGE,
    SourceClass.BROWSER_TOOL: AISLSourceKind.WEBPAGE,
    SourceClass.EMAIL: AISLSourceKind.EMAIL,
    SourceClass.DOCUMENT: AISLSourceKind.DOCUMENT,
    SourceClass.API: AISLSourceKind.API,
    SourceClass.EXTERNAL_SERVICE: AISLSourceKind.API,
    SourceClass.TOOL_OUTPUT: AISLSourceKind.API,
    SourceClass.RETRIEVED_MEMORY: AISLSourceKind.MEMORY,
    SourceClass.RAG: AISLSourceKind.RAG,
    SourceClass.INTERNAL_AGENT: AISLSourceKind.INTER_AGENT,
    SourceClass.DERIVED_SUMMARY: AISLSourceKind.INTER_AGENT,
}


@dataclass(frozen=True, slots=True)
class SourceDescriptor:
    source_class: SourceClass
    source_id: str
    authenticated: bool = False
    platform_internal: bool = False
    provenance_verified: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.source_class, SourceClass):
            raise ValueError("source_class must be a SourceClass")
        if not self.source_id or len(self.source_id) > 256:
            raise ValueError("source_id must contain 1-256 characters")


@dataclass(frozen=True, slots=True)
class SourceClassification:
    authority: InstructionAuthority
    trust: TrustClassification
    section: ContextSection
    taint_label: TaintLevel
    low_confidence_provenance: bool


def classify_source(desc: SourceDescriptor) -> SourceClassification:
    """Authority is derived from the source CLASS only; trust flags cannot raise it."""
    trust = (TrustClassification.PLATFORM_INTERNAL if desc.platform_internal else
             TrustClassification.AUTHENTICATED if desc.authenticated else
             TrustClassification.UNVERIFIED)
    if desc.source_class is SourceClass.USER:
        authority, taint = InstructionAuthority.USER_INSTRUCTION, TaintLevel.USER_SUPPLIED
    else:
        authority, taint = InstructionAuthority.EXTERNAL_CONTENT, TaintLevel.EXTERNAL
    return SourceClassification(authority, trust, _SECTION[desc.source_class], taint,
                                not desc.provenance_verified)


def outranks(a: InstructionAuthority, b: InstructionAuthority) -> bool:
    return a > b


def resolve_conflict(instructions: dict[str, InstructionAuthority]) -> str:
    """Return the id of the instruction whose authority wins; ties are not resolved by trust."""
    if not instructions:
        raise ValueError("no instructions to resolve")
    top = max(instructions.values())
    winners = [k for k, v in instructions.items() if v == top]
    if len(winners) != 1:
        raise ValueError("ambiguous precedence: equal-authority instructions conflict")
    return winners[0]
