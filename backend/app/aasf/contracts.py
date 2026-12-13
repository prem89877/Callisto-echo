"""Typed, immutable contracts for the AASF policy decision point."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class DecisionStatus(StrEnum):
    PERMIT = "PERMIT"
    REJECT = "REJECT"
    REQUIRE_AUTHENTICATION = "REQUIRE_AUTHENTICATION"
    REQUIRE_HUMAN_APPROVAL = "REQUIRE_HUMAN_APPROVAL"
    REQUIRE_CLARIFICATION = "REQUIRE_CLARIFICATION"
    REQUIRE_USER_INTERVENTION = "REQUIRE_USER_INTERVENTION"


class RiskLevel(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class SideEffect(StrEnum):
    READ_ONLY = "read_only"
    REVERSIBLE = "reversible"
    IRREVERSIBLE = "irreversible"
    FINANCIAL = "financially_consequential"
    INVENTORY = "inventory_affecting"
    EXTERNAL = "externally_visible"
    LEGAL = "legally_significant"
    PRIVACY = "privacy_sensitive"
    TIME_LIMITED = "time_limited"
    COST = "cost_generating"


@dataclass(frozen=True, slots=True)
class SecuritySignals:
    prompt_injection: bool = False
    malicious_content: bool = False
    untrusted_content_present: bool = False
    signal_ids: tuple[str, ...] = ()
    threat_categories: tuple[str, ...] = ()
    source_provenance: str | None = None
    hidden_instruction: bool = False
    credential_theft_attempt: bool = False
    unauthorized_tool_execution: bool = False
    approval_bypass_attempt: bool = False
    unauthorized_data_transfer: bool = False
    malicious_redirect: bool = False
    unexpected_download: bool = False
    data_classification: str | None = None  # AISL-owned result; never read from task parameters
    classification_reason: str | None = None
    classification_policy_version: str | None = None
    taint_labels: tuple[str, ...] = ()
    dlp_findings: tuple[str, ...] = ()
    aisl_risk_level: str | None = None  # AISL signal; AASF independently classifies and authorizes


@dataclass(frozen=True, slots=True)
class ApprovalEvidence:
    required: bool = False
    approved_by_user_id: str | None = None
    approved_at_epoch: float | None = None
    expires_at_epoch: float | None = None
    parameter_fingerprint: str | None = None
    standing_approval: bool = False
    standing_scope: tuple[str, ...] = ()
    standing_expires_at_epoch: float | None = None
    approval_id: str | None = None  # set by the server store; consumed once at execution


@dataclass(frozen=True, slots=True)
class AuthorizationRequest:
    authenticated_user_id: str | None
    resource_owner_id: str | None
    original_user_instruction: str | None
    authorization_scope: tuple[str, ...]
    wore_run_id: str | None
    execution_step_id: str | None
    action: str
    target: str | None
    flow: str | None = None
    parameters: dict[str, Any] = field(default_factory=dict)
    security_signals: SecuritySignals = field(default_factory=SecuritySignals)
    approval: ApprovalEvidence = field(default_factory=ApprovalEvidence)
    approval_required_by_user: bool = False
    session_state: str = "UNKNOWN"
    session_required: bool = True
    now_epoch: float | None = None
    action_intent_state: str = "NEW"
    parameters_changed: bool = False
    clarification_required: bool = False
    user_intervention_required: bool = False
    # This field is deliberately informational. It is never used as an identity or approval source.
    requester_type: str = "untrusted_agent"
    sensitive_verification_active: bool = False
    high_value_order: bool = False
    session_id: str | None = None
    order_quote_validated: bool = False
    order_quote_required: bool = False
    required_permissions: tuple[str, ...] = ()
    declared_tool_risk: str | None = None


@dataclass(frozen=True, slots=True)
class RiskAssessment:
    level: RiskLevel
    factors: tuple[str, ...]
    side_effects: tuple[SideEffect, ...]
    recovery_options: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class AuthorizationDecision:
    status: DecisionStatus
    allowed: bool
    reason_code: str
    risk: RiskAssessment
    parameter_fingerprint: str
    requires_fresh_authorization: bool = False
    audit_fields: tuple[str, ...] = ()
