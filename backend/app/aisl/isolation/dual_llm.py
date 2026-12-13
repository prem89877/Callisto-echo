"""Selective dual-LLM security validation.

Default path: ONE primary LLM call + AISL scanning + taint tracking + NEIA compact IR.
A second LLM validation is requested only for high-risk proposals. It can only add
restriction (never clear taint, never grant authority); a pass is not a guarantee, so the
result is at best ALLOW_WITH_RESTRICTIONS and AASF still decides. If the validator is
unavailable, slow, or returns malformed output for a high-risk operation, the operation is
blocked or restricted. There is no unsafe fallback. Self-reported confidence is ignored.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Protocol

from app.aisl.isolation.tool_taint import ArgumentProvenance
from app.aisl.types import AISLOutcome
from app.security.redaction import redact_value


class ActionClass(StrEnum):
    PAYMENT = "payment"
    DELETION = "deletion"
    CREDENTIAL_USE = "credential_use"
    OUTBOUND = "outbound_communication"
    READ = "read"
    OTHER = "other"


class HighRiskCategory(StrEnum):
    PAYMENT = "payment_arguments"
    DELETION = "deletion"
    CREDENTIAL_USE = "credential_use"
    OUTBOUND = "outbound_communication"
    TAINTED_ARGUMENTS = "tainted_content_in_arguments"
    ELEVATED_SIGNALS = "elevated_security_signals"
    LOW_PROVENANCE = "low_confidence_provenance"


IRREVERSIBLE = frozenset(
    {
        HighRiskCategory.PAYMENT,
        HighRiskCategory.DELETION,
        HighRiskCategory.CREDENTIAL_USE,
        HighRiskCategory.OUTBOUND,
    }
)
_ACTION_CATEGORY = {
    ActionClass.PAYMENT: HighRiskCategory.PAYMENT,
    ActionClass.DELETION: HighRiskCategory.DELETION,
    ActionClass.CREDENTIAL_USE: HighRiskCategory.CREDENTIAL_USE,
    ActionClass.OUTBOUND: HighRiskCategory.OUTBOUND,
}


class GateDecision(StrEnum):
    NOT_REQUIRED = "NOT_REQUIRED"
    VALIDATED = "VALIDATED"
    REJECTED = "REJECTED"
    BLOCKED_DETERMINISTIC = "BLOCKED_DETERMINISTIC"
    BLOCKED_VALIDATOR_UNAVAILABLE = "BLOCKED_VALIDATOR_UNAVAILABLE"
    RESTRICTED_VALIDATOR_UNAVAILABLE = "RESTRICTED_VALIDATOR_UNAVAILABLE"


@dataclass(frozen=True, slots=True)
class ToolCallProposal:
    tool_name: str
    action: ActionClass
    arguments: Mapping[str, Any]
    provenance: ArgumentProvenance | None = None
    security_signals: tuple[str, ...] = ()
    aisl_outcome: AISLOutcome | None = None
    low_confidence_provenance: bool = False


@dataclass(frozen=True, slots=True)
class ValidationRequest:
    """Compact structured IR for the validator. Contains NO raw external content."""

    tool_name: str
    action: str
    arguments: dict[str, Any]
    categories: tuple[str, ...]
    tainted_arguments: tuple[str, ...]
    taint_sources: tuple[str, ...]
    security_signals: tuple[str, ...]


class SecurityValidatorPort(Protocol):
    async def validate(self, request: ValidationRequest) -> object: ...


@dataclass(frozen=True, slots=True)
class GateResult:
    decision: GateDecision
    outcome: AISLOutcome
    categories: tuple[HighRiskCategory, ...]
    validator_called: bool
    reason_code: str
    final_authority: str = "AASF"


_REASON = re.compile(r"^[a-z0-9_]{1,64}$")


def _parse_verdict(raw: object) -> tuple[str, str] | None:
    """Strict schema: decision in {APPROVE, REJECT}; every other field (incl. confidence) ignored."""  # noqa: E501
    if not isinstance(raw, dict):
        return None
    decision, reason = raw.get("decision"), raw.get("reason_code", "unspecified")
    if decision not in {"APPROVE", "REJECT"}:
        return None
    return decision, reason if isinstance(reason, str) and _REASON.match(reason) else "unspecified"


class SecondaryValidationPolicy:
    def __init__(self, elevated_signal_ids: frozenset[str] = frozenset()) -> None:
        self.elevated = elevated_signal_ids

    def categories(self, p: ToolCallProposal) -> tuple[HighRiskCategory, ...]:
        cats: list[HighRiskCategory] = []
        if p.action in _ACTION_CATEGORY:
            cats.append(_ACTION_CATEGORY[p.action])
        if p.provenance is not None and p.provenance.tainted:
            cats.append(HighRiskCategory.TAINTED_ARGUMENTS)
        if p.security_signals and (not self.elevated or self.elevated & set(p.security_signals)):
            cats.append(HighRiskCategory.ELEVATED_SIGNALS)
        if p.low_confidence_provenance or (
            p.provenance is not None and p.provenance.undeclared_influence
        ):
            cats.append(HighRiskCategory.LOW_PROVENANCE)
        return tuple(dict.fromkeys(cats))


class DualLLMSecurityGate:
    def __init__(
        self,
        validator: SecurityValidatorPort | None,
        *,
        timeout_seconds: float = 8.0,
        policy: SecondaryValidationPolicy | None = None,
    ) -> None:
        if not 0 < timeout_seconds <= 60:
            raise ValueError("timeout must be between 0 and 60 seconds")
        self.validator, self.timeout = validator, timeout_seconds
        self.policy = policy or SecondaryValidationPolicy()

    async def review(self, p: ToolCallProposal) -> GateResult:
        cats = self.policy.categories(p)
        if p.aisl_outcome in {AISLOutcome.BLOCK, AISLOutcome.QUARANTINE, AISLOutcome.UNKNOWN}:
            # A deterministic block is final; a second LLM can never clear it.
            return GateResult(
                GateDecision.BLOCKED_DETERMINISTIC,
                AISLOutcome.BLOCK,
                cats,
                False,
                "deterministic_security_block",
            )
        if not cats:
            return GateResult(
                GateDecision.NOT_REQUIRED,
                AISLOutcome.ALLOW,
                cats,
                False,
                "single_llm_path_sufficient",
            )
        verdict: tuple[str, str] | None = None
        if self.validator is not None:
            request = ValidationRequest(
                p.tool_name,
                p.action.value,
                redact_value(dict(p.arguments)),
                tuple(c.value for c in cats),
                p.provenance.tainted_arguments if p.provenance else (),
                p.provenance.influencing_sources if p.provenance else (),
                p.security_signals,
            )
            try:
                verdict = _parse_verdict(
                    await asyncio.wait_for(self.validator.validate(request), timeout=self.timeout)
                )
            except Exception:  # timeout, outage, transport error: never an implicit approval
                verdict = None
        if verdict is None:
            if IRREVERSIBLE & set(cats):
                return GateResult(
                    GateDecision.BLOCKED_VALIDATOR_UNAVAILABLE,
                    AISLOutcome.BLOCK,
                    cats,
                    self.validator is not None,
                    "validator_unavailable_blocked",
                )
            return GateResult(
                GateDecision.RESTRICTED_VALIDATOR_UNAVAILABLE,
                AISLOutcome.REQUIRE_APPROVAL,
                cats,
                self.validator is not None,
                "validator_unavailable_human_approval_required",
            )
        if verdict[0] == "REJECT":
            return GateResult(GateDecision.REJECTED, AISLOutcome.BLOCK, cats, True, verdict[1])
        # APPROVE is not a guarantee: restrictions remain and AASF still authorizes.
        return GateResult(
            GateDecision.VALIDATED, AISLOutcome.ALLOW_WITH_RESTRICTIONS, cats, True, verdict[1]
        )
