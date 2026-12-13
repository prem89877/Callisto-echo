"""AISL untrusted-input & context isolation (Prompt 3/14, Component 3)."""

from app.aisl.isolation.context import (
    ContextItem,
    ContextRejected,
    SecureContext,
    SecureContextBuilder,
)
from app.aisl.isolation.dual_llm import (
    ActionClass,
    DualLLMSecurityGate,
    GateResult,
    SecondaryValidationPolicy,
    ToolCallProposal,
)
from app.aisl.isolation.sources import (
    ContextSection,
    InstructionAuthority,
    SourceClass,
    SourceDescriptor,
    TrustClassification,
    classify_source,
)
from app.aisl.isolation.tool_taint import ArgumentProvenance, assess_arguments

__all__ = [
    "ActionClass",
    "ArgumentProvenance",
    "ContextItem",
    "ContextRejected",
    "ContextSection",
    "DualLLMSecurityGate",
    "GateResult",
    "InstructionAuthority",
    "SecondaryValidationPolicy",
    "SecureContext",
    "SecureContextBuilder",
    "SourceClass",
    "SourceDescriptor",
    "ToolCallProposal",
    "TrustClassification",
    "assess_arguments",
    "classify_source",
]
