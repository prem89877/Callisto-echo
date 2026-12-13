"""AASF's single fail-closed Policy Decision Point."""

from __future__ import annotations

import time
from dataclasses import replace

from app.aasf.approvals import approval_required, approval_valid, parameter_fingerprint
from app.aasf.contracts import (
    AuthorizationDecision,
    AuthorizationRequest,
    DecisionStatus,
    RiskLevel,
)
from app.aasf.flows import flow_requires_human_approval
from app.aasf.risk import classify_action

# Public / non-account actions never need a logged-in third-party session.
SESSIONLESS_ACTIONS = frozenset(
    {
        "public_search",
        "policy_retrieval",
        "summary",
        "budget_check",
        "due_date_detection",
        "item_validation",
    }
)


def authorize(request: AuthorizationRequest) -> AuthorizationDecision:
    if request.action != request.action.strip().lower():
        request = replace(request, action=request.action.strip().lower())
    risk = classify_action(request.action)
    if not set(request.required_permissions).issubset(set(request.authorization_scope)):
        # AASF performs the permission-scope check; caller metadata cannot widen the grant.
        request = replace(request, action_intent_state="REJECTED_PERMISSION_SCOPE")
    if request.declared_tool_risk is not None:
        tool_levels = {
            "LOW": RiskLevel.LOW,
            "MEDIUM": RiskLevel.MEDIUM,
            "HIGH": RiskLevel.HIGH,
            "CRITICAL": RiskLevel.CRITICAL,
        }
        declared = tool_levels.get(request.declared_tool_risk.upper())
        if declared is None:
            request = replace(request, action_intent_state="INVALID_TOOL_RISK")
        elif list(RiskLevel).index(declared) > list(RiskLevel).index(risk.level):
            risk = replace(
                risk,
                level=declared,
                factors=tuple(dict.fromkeys((*risk.factors, "tool_registry_risk"))),
            )
    if request.security_signals.aisl_risk_level is not None:
        aisl_levels = {
            "LOW": RiskLevel.LOW,
            "MEDIUM": RiskLevel.MEDIUM,
            "HIGH": RiskLevel.HIGH,
            "CRITICAL": RiskLevel.CRITICAL,
        }
        signaled = aisl_levels.get(request.security_signals.aisl_risk_level.upper())
        if signaled is None:
            request = replace(request, action_intent_state="INVALID_AISL_RISK_SIGNAL")
        elif list(RiskLevel).index(signaled) > list(RiskLevel).index(risk.level):
            risk = replace(
                risk,
                level=signaled,
                factors=tuple(dict.fromkeys((*risk.factors, "aisl_risk_signal"))),
            )
    fingerprint = parameter_fingerprint(request.action, request.target, request.parameters)

    def decide(status: DecisionStatus, reason: str, fresh: bool = False) -> AuthorizationDecision:
        return AuthorizationDecision(
            status,
            status is DecisionStatus.PERMIT,
            reason,
            risk,
            fingerprint,
            fresh,
            (
                "user_id",
                "run_id",
                "step_id",
                "action",
                "target",
                "parameter_fingerprint",
                "decision",
                "risk",
            ),
        )

    if not request.authenticated_user_id:
        return decide(DecisionStatus.REQUIRE_AUTHENTICATION, "authenticated_user_required")
    if not request.resource_owner_id or request.resource_owner_id != request.authenticated_user_id:
        return decide(DecisionStatus.REJECT, "resource_ownership_mismatch")
    if not request.original_user_instruction or not request.original_user_instruction.strip():
        return decide(DecisionStatus.REJECT, "original_user_instruction_missing")
    if not request.authorization_scope or request.action not in request.authorization_scope:
        return decide(DecisionStatus.REJECT, "action_outside_authorization_scope")
    if (
        not request.wore_run_id
        or not request.execution_step_id
        or not request.action.strip()
        or not request.target
    ):
        return decide(DecisionStatus.REJECT, "execution_context_incomplete")
    if (
        request.security_signals.prompt_injection
        or request.security_signals.malicious_content
        or request.security_signals.hidden_instruction
        or request.security_signals.credential_theft_attempt
        or request.security_signals.unauthorized_tool_execution
        or request.security_signals.approval_bypass_attempt
        or request.security_signals.unauthorized_data_transfer
        or request.security_signals.malicious_redirect
        or request.security_signals.unexpected_download
        or bool(request.security_signals.threat_categories)
        or bool(request.security_signals.dlp_findings)
    ):
        return decide(DecisionStatus.REJECT, "aisl_security_signal_blocked")
    if (
        request.security_signals.untrusted_content_present
        and not request.security_signals.source_provenance
    ):
        return decide(DecisionStatus.REQUIRE_USER_INTERVENTION, "neia_source_provenance_required")
    high_value_action = request.action in {
        "place_order",
        "purchase",
        "checkout",
        "payment",
        "final_order_placement",
        "high_value_order",
        "payment_execution",
        "bill_payment",
    }
    if high_value_action and request.order_quote_required and not request.order_quote_validated:
        return decide(DecisionStatus.REQUIRE_USER_INTERVENTION, "trusted_order_quote_required")
    sensitive_read = request.action in {"read_sensitive_record", "sensitive_record_read"}
    classification = (request.security_signals.data_classification or "").upper()
    if sensitive_read and classification not in {"PUBLIC", "INTERNAL", "CONFIDENTIAL", "SECRET"}:
        return decide(
            DecisionStatus.REQUIRE_USER_INTERVENTION, "trusted_data_classification_required"
        )
    if sensitive_read and classification == "SECRET" and not request.sensitive_verification_active:
        return decide(DecisionStatus.REQUIRE_AUTHENTICATION, "email_verification_window_required")
    if request.clarification_required:
        return decide(DecisionStatus.REQUIRE_CLARIFICATION, "action_requires_clarification")
    if request.user_intervention_required:
        return decide(DecisionStatus.REQUIRE_USER_INTERVENTION, "user_intervention_required")
    if request.action_intent_state not in {"NEW", "AUTHORIZED"}:
        return decide(DecisionStatus.REJECT, "action_intent_state_not_authorizable")
    if (
        request.session_required
        and request.action not in SESSIONLESS_ACTIONS
        and request.session_state != "ACTIVE"
    ):
        status = (
            DecisionStatus.REQUIRE_AUTHENTICATION
            if request.session_state == "EXPIRED"
            else DecisionStatus.REQUIRE_USER_INTERVENTION
        )
        return decide(status, "session_not_active")
    if request.security_signals.untrusted_content_present and risk.level in {
        RiskLevel.HIGH,
        RiskLevel.CRITICAL,
    }:
        return decide(
            DecisionStatus.REQUIRE_USER_INTERVENTION, "untrusted_content_in_sensitive_action"
        )
    needs_approval = (
        approval_required(request.action, risk.level, request.approval_required_by_user)
        or (request.flow is not None and flow_requires_human_approval(request.flow, request.action))
        or request.high_value_order
    )
    if request.parameters_changed:
        return decide(
            DecisionStatus.REQUIRE_HUMAN_APPROVAL if needs_approval else DecisionStatus.REJECT,
            "parameters_changed_reauthorization_required",
            True,
        )
    if needs_approval:
        now = request.now_epoch if request.now_epoch is not None else time.time()
        if request.high_value_order and request.approval.standing_approval:
            return decide(
                DecisionStatus.REQUIRE_HUMAN_APPROVAL,
                "high_value_order_requires_explicit_human_approval",
            )
        if not approval_valid(
            request.approval,
            user_id=request.authenticated_user_id,
            fingerprint=fingerprint,
            now=now,
            action=request.action,
        ):
            return decide(DecisionStatus.REQUIRE_HUMAN_APPROVAL, "valid_user_approval_required")
    return decide(DecisionStatus.PERMIT, "policy_permitted")
