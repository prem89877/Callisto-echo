"""AISL PEP adapter. AASF remains the only authorization decision point."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import inspect
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, replace
from typing import Any, Protocol

from app.aasf.contracts import AuthorizationDecision, AuthorizationRequest, DecisionStatus
from app.aisl.policy_evaluator import (
    AISLSecuritySignal,
    SecurityRuleEvaluator,
    SecurityRuleInput,
    SecurityRuleResult,
)
from app.aisl.types import AISLInspectionResult, AISLOutcome, TaintLevel

# Unanswered external decisions or reads fail closed (TimeoutError).
_EXTERNAL_TIMEOUT_SECONDS = 10.0


_RISK_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
_CLASS_ORDER = {"PUBLIC": 0, "INTERNAL": 1, "CONFIDENTIAL": 2, "RESTRICTED": 3, "SECRET": 3}


def _max_level(first: str | None, second: str | None, order: dict[str, int], unknown: str) -> str:
    """Highest of two levels; any unrecognised non-empty value fails closed to ``unknown``."""
    values = [v.upper() for v in (first, second) if isinstance(v, str) and v]
    if not values:
        return unknown
    if any(v not in order for v in values):
        return unknown
    return max(values, key=lambda v: order[v])


def _effective_classification(first: str | None, second: str | None) -> str:
    """Highest known classification. UNKNOWN/unrecognised never hides a CONFIDENTIAL+ value,
    and never lowers certainty below UNKNOWN."""
    values = [v.upper() for v in (first, second) if isinstance(v, str) and v]
    known = [v for v in values if v in _CLASS_ORDER]
    best = max(known, key=lambda v: _CLASS_ORDER[v]) if known else None
    has_unknown = any(v not in _CLASS_ORDER for v in values) or not values
    if best is not None and (not has_unknown or _CLASS_ORDER[best] >= _CLASS_ORDER["CONFIDENTIAL"]):
        return best
    return "UNKNOWN"


class AASFDecisionClient(Protocol):
    async def authorize(self, request: AuthorizationRequest) -> AuthorizationDecision: ...


class SecurityAuditSink(Protocol):
    async def append(self, record: dict[str, Any]) -> None: ...


@dataclass(frozen=True, slots=True)
class ExecutionContext:
    user_id: str
    resource_id: str
    action: str
    agent_id: str | None = None
    delegated_identity: str | None = None


@dataclass(frozen=True, slots=True)
class PEPResult:
    permitted_for_execution: bool
    reason_code: str
    aasf_decision: AuthorizationDecision | None
    security_result: SecurityRuleResult
    enforcement_obligations: tuple[str, ...]
    audit_id: str
    security_signal: AISLSecuritySignal


class AASFExecutionGatewayClient:
    """Adapter to AASF's trusted execution gateway, which loads persisted grants/context.

    Never call ``app.aasf.pdp.authorize`` directly from AISL: that would trust caller-supplied
    scopes instead of the gateway's persisted authorization context.
    """

    def __init__(self, gateway: Any) -> None:
        if not callable(getattr(gateway, "authorize_for_execution", None)):
            raise ValueError("a trusted AASFExecutionGateway is required")
        self.gateway = gateway

    async def authorize(self, request: AuthorizationRequest) -> AuthorizationDecision:
        _ret: AuthorizationDecision = await self.gateway.authorize_for_execution(request)
        return _ret


class AISLPolicyEnforcementPoint:
    """Calls AASF, then applies AISL-only monotonic restrictions to AISL paths."""

    _AASF_SATISFIABLE_RESTRICTIONS = frozenset(
        {
            "require_aasf_fresh_authorization",
            "require_human_approval_through_aasf",
        }
    )

    def __init__(
        self,
        *,
        aasf: AASFDecisionClient | None,
        evaluator: SecurityRuleEvaluator,
        audit_sink: SecurityAuditSink | None = None,
        context_hash_key: bytes | None = None,
    ) -> None:
        self.aasf = aasf
        self.evaluator = evaluator
        self.audit_sink = audit_sink
        self.context_hash_key = context_hash_key

    async def authorize_for_execution(
        self,
        *,
        request: AuthorizationRequest,
        inspection: AISLInspectionResult,
        context: ExecutionContext,
        sensitivity: str = "UNKNOWN",
        threat_categories: tuple[str, ...] = (),
        tool_risk: str = "LOW",
        sensitive_execution: bool = False,
        revalidate_context: Callable[
            [], Awaitable[ExecutionContext | None] | ExecutionContext | None
        ]
        | None = None,
    ) -> PEPResult:
        audit_id = str(uuid.uuid4())
        # Monotonic: the AISL view of tool risk can never be lower than what the request already
        # declares (trusted registry value carried by the caller).
        tool_risk = _max_level(tool_risk, request.declared_tool_risk, _RISK_ORDER, "UNKNOWN")
        sensitivity = _effective_classification(
            sensitivity, request.security_signals.data_classification
        )
        # Audit is mandatory for enforcement: validate its configuration before any _finish().
        if (
            self.audit_sink is None
            or not isinstance(self.context_hash_key, bytes)
            or len(self.context_hash_key) < 32
        ):
            fallback = self.evaluator.evaluate(
                SecurityRuleInput(
                    inspection=inspection,
                    user_id=context.user_id,
                    resource_id=context.resource_id,
                    action=context.action,
                    sensitivity=sensitivity,
                    threat_categories=threat_categories,
                    tool_risk=tool_risk,
                ),
                use_cache=False,
            )
            reason = (
                "security_audit_sink_unavailable"
                if self.audit_sink is None
                else "audit_context_key_unavailable"
            )
            return PEPResult(
                False,
                reason,
                None,
                fallback,
                fallback.recommended_restrictions,
                audit_id,
                fallback.to_signal(),
            )
        if (
            request.authenticated_user_id != context.user_id
            or request.target != context.resource_id
            or request.action.strip().lower() != context.action.strip().lower()
        ):
            fallback = self.evaluator.evaluate(
                SecurityRuleInput(
                    inspection=inspection,
                    user_id=context.user_id,
                    resource_id=context.resource_id,
                    action=context.action,
                    sensitivity=sensitivity,
                    threat_categories=threat_categories,
                    tool_risk=tool_risk,
                ),
                use_cache=False,
            )
            return await self._finish(
                False, "aasf_context_does_not_match_pep_context", None, fallback, audit_id, context
            )
        rule_result = self.evaluator.evaluate(
            SecurityRuleInput(
                inspection=inspection,
                user_id=context.user_id,
                resource_id=context.resource_id,
                action=context.action,
                sensitivity=sensitivity,
                threat_categories=threat_categories,
                tool_risk=tool_risk,
            ),
            use_cache=not sensitive_execution,
        )  # sensitive execution always re-evaluates
        if sensitive_execution:
            if revalidate_context is None:
                return await self._finish(
                    False,
                    "sensitive_context_revalidation_unavailable",
                    None,
                    rule_result,
                    audit_id,
                    context,
                )
            try:
                current = revalidate_context()
                if inspect.isawaitable(current):
                    current = await current
            except Exception:
                current = None
            if current is None or current != context:
                return await self._finish(
                    False,
                    "execution_context_changed_or_unavailable",
                    None,
                    rule_result,
                    audit_id,
                    context,
                )

        # AISL can only add restrictions. A hard AISL restriction stops before AASF PERMIT
        # can be interpreted as permission to release quarantined content or execute a tool.
        if rule_result.outcome in {AISLOutcome.BLOCK, AISLOutcome.QUARANTINE, AISLOutcome.UNKNOWN}:
            return await self._finish(
                False, "aisl_security_restriction", None, rule_result, audit_id, context
            )
        if "deny_execution" in rule_result.recommended_restrictions:
            return await self._finish(
                False, "aisl_execution_denied", None, rule_result, audit_id, context
            )
        if rule_result.outcome not in {
            AISLOutcome.ALLOW,
            AISLOutcome.ALLOW_WITH_RESTRICTIONS,
            AISLOutcome.REQUIRE_APPROVAL,
            AISLOutcome.REQUIRE_CLARIFICATION,
        }:
            return await self._finish(
                False, "unknown_aisl_outcome", None, rule_result, audit_id, context
            )
        if self.aasf is None:
            return await self._finish(
                False, "aasf_unavailable", None, rule_result, audit_id, context
            )
        # Map only fields already present in the AASF shared request contract. No new
        # authorization fields are fabricated while the final Shared Contracts are pending.
        mapped_signals = replace(
            request.security_signals,
            threat_categories=tuple(
                sorted(
                    set(request.security_signals.threat_categories)
                    | set(threat_categories)
                    | {f.category for f in inspection.findings}
                )
            ),
            signal_ids=tuple(
                dict.fromkeys(
                    (
                        *request.security_signals.signal_ids,
                        *(f.finding_id for f in inspection.findings),
                    )
                )
            ),
            taint_labels=tuple(
                sorted(
                    set(request.security_signals.taint_labels)
                    | {label.value for label in inspection.taint.labels}
                )
            ),
            untrusted_content_present=(
                request.security_signals.untrusted_content_present
                or any(label is not TaintLevel.SANITIZED for label in inspection.taint.labels)
            ),
            dlp_findings=tuple(
                sorted(
                    set(request.security_signals.dlp_findings)
                    | {
                        f.finding_id
                        for f in inspection.findings
                        if f.category in {"sensitive_data", "dlp"}
                    }
                )
            ),
            # Never preserve caller-supplied provenance: only NEIA-verified inspection
            # metadata may populate this AASF trust field.
            source_provenance=(
                inspection.provenance.source_id
                if inspection.provenance.trust_status == "VERIFIED"
                else None
            ),
            # Monotonic: never lower what the request already carries.
            data_classification=sensitivity,
            aisl_risk_level=_max_level(
                tool_risk, request.security_signals.aisl_risk_level, _RISK_ORDER, "UNKNOWN"
            ),
        )
        request = replace(
            request, security_signals=mapped_signals, declared_tool_risk=tool_risk.upper()
        )
        try:
            decision = await asyncio.wait_for(
                self.aasf.authorize(request), _EXTERNAL_TIMEOUT_SECONDS
            )
        except Exception:
            return await self._finish(
                False, "aasf_decision_unavailable", None, rule_result, audit_id, context
            )
        if not isinstance(decision, AuthorizationDecision):
            return await self._finish(
                False, "unknown_aasf_contract_outcome", None, rule_result, audit_id, context
            )
        if decision.status is not DecisionStatus.PERMIT or decision.allowed is not True:
            return await self._finish(
                False,
                "aasf_denied_or_requires_obligation",
                decision,
                rule_result,
                audit_id,
                context,
            )
        if rule_result.outcome is AISLOutcome.ALLOW_WITH_RESTRICTIONS:
            restrictions = set(rule_result.recommended_restrictions)
            # Only restrictions explicitly delegated to AASF can be satisfied by its PERMIT.
            # Taint/DLP/sensitivity restrictions remain local hard stops until a safe
            # obligation executor exists; an AASF PERMIT cannot erase those restrictions.
            if not restrictions or not restrictions.issubset(self._AASF_SATISFIABLE_RESTRICTIONS):
                return await self._finish(
                    False,
                    "aisl_restriction_not_safely_enforceable",
                    decision,
                    rule_result,
                    audit_id,
                    context,
                )
        elif rule_result.outcome is not AISLOutcome.ALLOW:
            return await self._finish(
                False,
                "aisl_requires_non_overridable_review",
                decision,
                rule_result,
                audit_id,
                context,
            )
        return await self._finish(
            True,
            "aasf_permitted_and_aisl_restrictions_satisfied",
            decision,
            rule_result,
            audit_id,
            context,
        )

    async def _finish(
        self,
        permitted: bool,
        reason: str,
        decision: AuthorizationDecision | None,
        security: SecurityRuleResult,
        audit_id: str,
        context: ExecutionContext,
    ) -> PEPResult:
        if self.audit_sink is not None:
            assert isinstance(self.context_hash_key, bytes)  # validated before enforcement
            record = {
                "audit_id": audit_id,
                "component": "AISL_PEP",
                "context_ref_hash": hmac.new(
                    self.context_hash_key,
                    f"{context.user_id}|{context.resource_id}|{context.action}".encode(),
                    hashlib.sha256,
                ).hexdigest(),
                "permitted_for_execution": permitted,
                "reason_code": reason,
                "aasf_decision": (
                    getattr(decision.status, "value", "UNKNOWN") if decision else "NOT_OBTAINED"
                ),
                "aisl_outcome": security.outcome.value,
                "policy_version": security.policy_version,
                "finding_ids": list(security.finding_ids),
                "evidence_refs": list(security.evidence_refs),
                "obligations": list(security.recommended_restrictions),
            }
            try:
                await self.audit_sink.append(record)
            except Exception:
                # An audit write failure must not turn a deny into allow or vice versa.
                if permitted:
                    permitted = False
                    reason = "security_audit_unavailable"
        # The envelope is informational security context only; AASF remains the PDP.
        signal = security.to_signal()
        return PEPResult(
            permitted,
            reason,
            decision,
            security,
            security.recommended_restrictions,
            audit_id,
            signal,
        )


class SQLAlchemyAISLPolicyAuditSink:
    """Persists only opaque context hashes and security metadata; never raw prompts/params.

    Pass an ``async_sessionmaker`` so each audit row is written in its own short transaction
    (a caller's request session is never committed/rolled back by the audit path). A bare
    session object is still accepted for tests.
    """

    def __init__(self, session_or_factory: Any) -> None:
        self.session = session_or_factory

    def _row(self, record: dict[str, Any]) -> Any:
        from app.db.models.aisl_policy_audit import AislPolicyEvaluationAudit

        required = (
            "audit_id",
            "context_ref_hash",
            "policy_version",
            "aisl_outcome",
            "aasf_decision",
            "permitted_for_execution",
            "reason_code",
        )
        if any(key not in record for key in required):
            raise ValueError("incomplete AISL policy audit record")
        return AislPolicyEvaluationAudit(
            audit_id=record["audit_id"],
            context_ref_hash=record["context_ref_hash"],
            policy_version=record["policy_version"],
            aisl_outcome=record["aisl_outcome"],
            aasf_decision=record["aasf_decision"],
            permitted_for_execution=record["permitted_for_execution"],
            reason_code=record["reason_code"],
            finding_ids=record.get("finding_ids", []),
            evidence_refs=record.get("evidence_refs", []),
            obligations=record.get("obligations", []),
        )

    async def append(self, record: dict[str, Any]) -> None:
        row = self._row(record)
        target = self.session
        if hasattr(target, "add"):  # a session object
            target.add(row)
            try:
                await target.commit()
            except Exception:
                await target.rollback()
                raise
            return
        async with target() as session, session.begin():  # an async_sessionmaker
            session.add(row)
