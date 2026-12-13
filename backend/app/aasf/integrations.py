"""Trusted boundaries between AASF and AISL, WORE, the intent ledger and session monitor.

No integration accepts authorization decisions from an LLM or webpage. Deployments must
supply trusted adapters; absent integrations fail closed.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Protocol, cast

from app.aasf.approvals import critical_parameters_changed, parameter_fingerprint
from app.aasf.contracts import (
    ApprovalEvidence,
    AuthorizationDecision,
    AuthorizationRequest,
    DecisionStatus,
    SecuritySignals,
    SideEffect,
)
from app.aasf.pdp import authorize
from app.aasf.signing import targets_own_ui
from app.ledger.core import PAYMENT_ACTIONS, ActionLedger, build_record
from app.security.data_protection import compute_total_payable, high_value_action_category


@dataclass(frozen=True, slots=True)
class AISLSignals:
    prompt_injection: bool = False
    malicious_content: bool = False
    untrusted_content_present: bool = False
    signal_ids: tuple[str, ...] = ()
    threat_categories: tuple[str, ...] = ()
    source_provenance: str | None = None  # supplied by NEIA, not browser-side authority
    hidden_instruction: bool = False
    credential_theft_attempt: bool = False
    unauthorized_tool_execution: bool = False
    approval_bypass_attempt: bool = False
    unauthorized_data_transfer: bool = False
    malicious_redirect: bool = False
    unexpected_download: bool = False
    data_classification: str | None = None
    classification_reason: str | None = None
    classification_policy_version: str | None = None
    taint_labels: tuple[str, ...] = ()
    dlp_findings: tuple[str, ...] = ()

    def to_policy_signals(self) -> SecuritySignals:
        return SecuritySignals(
            prompt_injection=self.prompt_injection,
            malicious_content=self.malicious_content,
            untrusted_content_present=self.untrusted_content_present,
            signal_ids=self.signal_ids,
            threat_categories=self.threat_categories,
            source_provenance=self.source_provenance,
            hidden_instruction=self.hidden_instruction,
            credential_theft_attempt=self.credential_theft_attempt,
            unauthorized_tool_execution=self.unauthorized_tool_execution,
            approval_bypass_attempt=self.approval_bypass_attempt,
            unauthorized_data_transfer=self.unauthorized_data_transfer,
            malicious_redirect=self.malicious_redirect,
            unexpected_download=self.unexpected_download,
            data_classification=self.data_classification,
            classification_reason=self.classification_reason,
            classification_policy_version=self.classification_policy_version,
            taint_labels=self.taint_labels,
            dlp_findings=self.dlp_findings,
        )


class AISLProvider(Protocol):
    async def inspect(
        self, *, run_id: str, step_id: str, target: str, action: str, parameters: dict
    ) -> AISLSignals: ...


class ApprovalProvider(Protocol):
    async def approval_for(
        self, *, user_id: str, run_id: str, step_id: str, action: str, target: str, parameters: dict
    ) -> ApprovalEvidence: ...

    async def consume(self, *, user_id: str, approval_id: str) -> bool: ...


class AuthorizationContextProvider(Protocol):
    async def context_for(
        self, *, user_id: str, run_id: str, step_id: str, target: str
    ) -> tuple[str, tuple[str, ...], str | None, dict] | None: ...


class IntentLedger(Protocol):
    async def claim_execution(
        self, *, user_id: str, run_id: str, step_id: str, fingerprint: str
    ) -> bool: ...

    async def finish_execution(
        self, *, user_id: str, run_id: str, step_id: str, fingerprint: str, completed: bool
    ) -> None: ...

    async def state_for(
        self, *, user_id: str, run_id: str, step_id: str, fingerprint: str
    ) -> str: ...

    async def record_decision(
        self,
        *,
        user_id: str,
        run_id: str,
        step_id: str,
        fingerprint: str,
        decision: str,
        side_effects: tuple[str, ...] = (),
        recovery_options: tuple[str, ...] = (),
    ) -> None: ...


class WOREExecutor(Protocol):
    async def execute(self, request: AuthorizationRequest) -> object: ...


class OrderQuoteProvider(Protocol):
    """Trusted merchant/cart quote; caller must revalidate it immediately before execution."""

    async def quote_total_components(
        self, *, user_id: str, target: str, action: str, parameters: dict
    ) -> dict | None: ...


class HighValuePolicyProvider(Protocol):
    async def requires_human_approval(
        self, *, total_minor: int, currency: str, user_id: str, action_category: str
    ) -> bool | None: ...


class SensitiveVerificationProvider(Protocol):
    async def is_active(self, *, user_id: str, session_id: str) -> bool: ...


class SessionStatusProvider(Protocol):
    async def state_for(self, *, user_id: str, target: str) -> str: ...


class IntegrationUnavailable(RuntimeError):
    """Raised when a required trusted integration is not configured."""


def merge_security_signals(
    existing: SecuritySignals, inspected: SecuritySignals
) -> SecuritySignals:
    """Merge AISL PEP evidence with a fresh gateway scan; signals can only accumulate."""
    risk_order = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
    risk_values = [
        value.upper() for value in (existing.aisl_risk_level, inspected.aisl_risk_level) if value
    ]
    risk_signal: str | None
    if any(value not in risk_order for value in risk_values):
        risk_signal = next(value for value in risk_values if value not in risk_order)
    else:
        risk_signal = max(risk_values, key=lambda value: risk_order[value]) if risk_values else None
    class_order = {"PUBLIC": 0, "INTERNAL": 1, "CONFIDENTIAL": 2, "SECRET": 3}
    class_values = [
        value.upper()
        for value in (existing.data_classification, inspected.data_classification)
        if value
    ]
    classification: str | None
    if any(value not in class_order for value in class_values):
        classification = "UNKNOWN"
    else:
        classification = (
            max(class_values, key=lambda value: class_order[value]) if class_values else None
        )
    provenance_values = {
        value for value in (existing.source_provenance, inspected.source_provenance) if value
    }
    provenance = next(iter(provenance_values)) if len(provenance_values) == 1 else None
    return SecuritySignals(
        prompt_injection=existing.prompt_injection or inspected.prompt_injection,
        malicious_content=existing.malicious_content or inspected.malicious_content,
        untrusted_content_present=(
            existing.untrusted_content_present or inspected.untrusted_content_present
        ),
        signal_ids=tuple(dict.fromkeys((*existing.signal_ids, *inspected.signal_ids))),
        threat_categories=tuple(
            dict.fromkeys((*existing.threat_categories, *inspected.threat_categories))
        ),
        source_provenance=provenance,
        hidden_instruction=existing.hidden_instruction or inspected.hidden_instruction,
        credential_theft_attempt=(
            existing.credential_theft_attempt or inspected.credential_theft_attempt
        ),
        unauthorized_tool_execution=(
            existing.unauthorized_tool_execution or inspected.unauthorized_tool_execution
        ),
        approval_bypass_attempt=(
            existing.approval_bypass_attempt or inspected.approval_bypass_attempt
        ),
        unauthorized_data_transfer=(
            existing.unauthorized_data_transfer or inspected.unauthorized_data_transfer
        ),
        malicious_redirect=existing.malicious_redirect or inspected.malicious_redirect,
        unexpected_download=existing.unexpected_download or inspected.unexpected_download,
        data_classification=classification,
        classification_reason=(inspected.classification_reason or existing.classification_reason),
        classification_policy_version=(
            inspected.classification_policy_version or existing.classification_policy_version
        ),
        taint_labels=tuple(dict.fromkeys((*existing.taint_labels, *inspected.taint_labels))),
        dlp_findings=tuple(dict.fromkeys((*existing.dlp_findings, *inspected.dlp_findings))),
        aisl_risk_level=risk_signal,
    )


@dataclass(slots=True)
class AASFExecutionGateway:
    """Only supported path from a WORE worker to a side-effecting executor."""

    aisl: AISLProvider | None
    ledger: IntentLedger | None
    sessions: SessionStatusProvider | None
    approvals: ApprovalProvider | None = None
    authorization_context: AuthorizationContextProvider | None = None
    own_urls: tuple[str, ...] = ()
    actions: ActionLedger | None = None  # required for anything that is not read-only
    order_quotes: OrderQuoteProvider | None = None
    threshold_policies: HighValuePolicyProvider | None = None
    sensitive_verifications: SensitiveVerificationProvider | None = None

    async def _evaluate(
        self, request: AuthorizationRequest
    ) -> tuple[AuthorizationDecision, AuthorizationRequest]:
        if (
            self.aisl is None
            or self.ledger is None
            or self.sessions is None
            or self.approvals is None
            or self.authorization_context is None
        ):
            raise IntegrationUnavailable(
                "AISL, intent ledger, session health, approval store and user grant store are "
                "required"
            )

        if targets_own_ui(request.target or "", list(self.own_urls)):
            raise PermissionError("Automation may not target CALLISTO ECHO itself")
        user_id = request.authenticated_user_id or ""
        run_id = request.wore_run_id or ""
        step_id = request.execution_step_id or ""
        target = request.target or ""
        if not (user_id and run_id and step_id and target):
            # Incomplete identity/execution context: let the PDP return the fail-closed decision.
            return authorize(request), request

        # Load the user's trusted task scope before asking any external security provider.
        user_context = await self.authorization_context.context_for(
            user_id=user_id, run_id=run_id, step_id=step_id, target=target
        )
        if user_context is None:
            raise PermissionError(
                "No active user authorization grant for this run, step and target"
            )
        instruction, scope, flow, authorized_parameters = user_context
        if request.action not in scope:
            raise PermissionError(
                "Requested action is outside the persisted user authorization scope"
            )

        policy_parameters = dict(request.parameters)
        high_value_order = False
        order_quote_validated = False
        action_category = high_value_action_category(request.action)
        if action_category is not None:
            if self.order_quotes is None or self.threshold_policies is None:
                high_value_order = True  # missing trusted quote/policy fails closed
            else:
                quote = await self.order_quotes.quote_total_components(
                    user_id=user_id,
                    target=target,
                    action=request.action,
                    parameters=request.parameters,
                )
                if not isinstance(quote, dict):
                    high_value_order = True
                else:
                    try:
                        total_minor = compute_total_payable(
                            item_subtotal_minor=cast(int, quote.get("item_subtotal_minor")),
                            taxes_minor=quote.get("taxes_minor", 0),
                            delivery_minor=quote.get("delivery_minor", 0),
                            service_minor=quote.get("service_minor", 0),
                            discounts_minor=quote.get("discounts_minor", 0),
                        )
                        currency = str(quote.get("currency", "INR")).upper()
                    except (ValueError, TypeError):
                        raise IntegrationUnavailable("Trusted order quote is invalid") from None
                    quote_reference = str(quote.get("quote_reference", ""))[:128]
                    if not quote_reference:
                        high_value_order = True
                    else:
                        order_quote_validated = True
                    policy_parameters["trusted_order_quote"] = {
                        "currency": currency,
                        "total_payable_minor": total_minor,
                        "quote_reference": quote_reference,
                    }
                    threshold_result = await self.threshold_policies.requires_human_approval(
                        total_minor=total_minor,
                        currency=currency,
                        user_id=user_id,
                        action_category=action_category,
                    )
                    high_value_order = threshold_result is not False

        signals = await self.aisl.inspect(
            run_id=run_id,
            step_id=step_id,
            target=target,
            action=request.action,
            parameters=policy_parameters,
        )
        sensitive_read = request.action in {"read_sensitive_record", "sensitive_record_read"}
        sensitive_active = False
        if sensitive_read and (signals.data_classification or "").upper() == "SECRET":
            if self.sensitive_verifications is not None and request.session_id:
                sensitive_active = await self.sensitive_verifications.is_active(
                    user_id=user_id, session_id=request.session_id
                )
        fingerprint = parameter_fingerprint(request.action, target, policy_parameters)
        session_state = await self.sessions.state_for(user_id=user_id, target=target)
        intent_state = await self.ledger.state_for(
            user_id=user_id, run_id=run_id, step_id=step_id, fingerprint=fingerprint
        )
        approval = await self.approvals.approval_for(
            user_id=user_id,
            run_id=run_id,
            step_id=step_id,
            action=request.action,
            target=target,
            parameters=policy_parameters,
        )
        trusted_request = replace(
            request,
            resource_owner_id=user_id,
            original_user_instruction=instruction,
            authorization_scope=scope,
            flow=flow,
            approval=approval,
            parameters=policy_parameters,
            high_value_order=high_value_order,
            order_quote_validated=order_quote_validated,
            order_quote_required=action_category is not None,
            sensitive_verification_active=sensitive_active,
            security_signals=merge_security_signals(
                request.security_signals, signals.to_policy_signals()
            ),
            session_state=session_state,
            action_intent_state=intent_state,
            parameters_changed=critical_parameters_changed(
                policy_parameters, authorized_parameters
            ),
        )
        decision = authorize(trusted_request)
        await self.ledger.record_decision(
            user_id=user_id,
            run_id=run_id,
            step_id=step_id,
            fingerprint=fingerprint,
            decision=decision.status.value,
            side_effects=tuple(item.value for item in decision.risk.side_effects),
            recovery_options=decision.risk.recovery_options,
        )
        return decision, trusted_request

    async def authorize_for_execution(self, request: AuthorizationRequest) -> AuthorizationDecision:
        decision, _ = await self._evaluate(request)
        return decision

    async def execute(self, request: AuthorizationRequest, executor: WOREExecutor) -> object:
        decision, trusted_request = await self._evaluate(request)
        ledger, approvals = self.ledger, self.approvals
        if ledger is None or approvals is None:
            raise IntegrationUnavailable("Intent ledger and approval store are required")
        if decision.status is not DecisionStatus.PERMIT:
            raise PermissionError(
                f"AASF denied execution: {decision.status.value}:{decision.reason_code}"
            )
        fingerprint = parameter_fingerprint(
            trusted_request.action, trusted_request.target, trusted_request.parameters
        )
        user_id = request.authenticated_user_id or ""
        run_id = request.wore_run_id or ""
        step_id = request.execution_step_id or ""
        if request.action in PAYMENT_ACTIONS:
            raise PermissionError("PAYMENT_BOUNDARY: user must pay on the merchant page")
        external = bool(
            set(decision.risk.side_effects)
            - {SideEffect.READ_ONLY, SideEffect.REVERSIBLE, SideEffect.PRIVACY}
        )
        approval_id = trusted_request.approval.approval_id
        action_id = None
        active_actions: ActionLedger | None = None
        if external:
            if self.actions is None:
                raise PermissionError("Action Intent Ledger is required for external actions")
            active_actions = self.actions
            # Recorded first, so a duplicate neither runs nor burns the approval.
            action_id = await active_actions.record(
                build_record(
                    user_id=user_id,
                    run_id=run_id,
                    step_id=step_id,
                    action=request.action,
                    target=request.target or "",
                    parameters=trusted_request.parameters,
                    parameter_hash=fingerprint,
                    approval_ref=approval_id,
                    intent=trusted_request.original_user_instruction or "",
                )
            )
        claimed = False
        try:
            # Claim the persisted intent before consuming a one-time approval. A concurrent
            # duplicate must not burn the user's approval when it loses the claim race.
            claimed = await ledger.claim_execution(
                user_id=user_id, run_id=run_id, step_id=step_id, fingerprint=fingerprint
            )
            if not claimed:
                raise PermissionError("AASF intent already claimed or no longer executable")
            if approval_id and not await approvals.consume(
                user_id=user_id, approval_id=approval_id
            ):
                # The claim is now terminal/uncertain rather than reusable: fail closed.
                # No external action has been sent, and a fresh authorization is required.
                await ledger.finish_execution(
                    user_id=user_id,
                    run_id=run_id,
                    step_id=step_id,
                    fingerprint=fingerprint,
                    completed=False,
                )
                raise PermissionError("AASF approval already used, revoked or expired")
        except PermissionError:
            if action_id and active_actions is not None:  # nothing was sent
                await active_actions.move(user_id, action_id, "INTENDED", "FAILED")
            raise
        if action_id and active_actions is not None:
            await active_actions.move(user_id, action_id, "INTENDED", "SENT")
        completed = False
        try:
            result = await executor.execute(trusted_request)
            completed = True
        finally:
            # A returned response is not proof: only the verifier sets the ledger outcome.
            if action_id and active_actions is not None:
                completed = await active_actions.reconcile(user_id, action_id) == "CONFIRMED"
            await ledger.finish_execution(
                user_id=user_id,
                run_id=run_id,
                step_id=step_id,
                fingerprint=fingerprint,
                completed=completed,
            )
        if action_id and not completed:
            raise RuntimeError("OUTCOME_NOT_CONFIRMED: check the ledger; do not retry blindly")
        return result
