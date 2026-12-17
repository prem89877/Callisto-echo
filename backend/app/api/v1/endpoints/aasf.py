"""AASF decision and approval endpoints. Identity is always token-derived."""

import asyncio
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, Literal, cast

from fastapi import APIRouter, HTTPException, Request, status
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.aasf.approval_store import (
    DatabaseApprovalProvider,
    as_record,
    create_request,
    create_standing,
    get_request,
    revoke_standing,
    transition,
)
from app.aasf.approvals import critical_parameters_changed, parameter_fingerprint, standing_eligible
from app.aasf.contracts import AuthorizationRequest
from app.aasf.integrations import AISLProvider
from app.aasf.pdp import authorize
from app.aasf.persistence import (
    DatabaseAuthorizationContextProvider,
    DatabaseIntentLedger,
    DatabaseSessionStatusProvider,
    issue_authorization_grant,
)
from app.aasf.risk import classify_action
from app.aasf.signing import targets_own_ui
from app.aasf.verification import active_verification, create_challenge, verify_code
from app.api.deps import SensitiveUserDep, UserDbSessionDep, aisl_event_sink_available
from app.auth.models import AuthenticatedUser
from app.db.models.aasf import ApprovalRecord
from app.db.models.security import EmailOtpChallenge, HighValueThresholdPolicy
from app.schemas.aasf import (
    AASFDecisionRequest,
    AASFDecisionResponse,
    ApprovalDecisionRequest,
    AuthorizationGrantRequest,
    HumanApprovalRequest,
    SensitiveVerificationSubmit,
    StandingApprovalRequest,
    ThresholdPolicyRequest,
)
from app.security.audit import stage as stage_audit
from app.security.data_protection import compute_total_payable, high_value_action_category

router = APIRouter(prefix="/aasf", tags=["aasf"])


@router.post("/grants", status_code=status.HTTP_201_CREATED)
async def create_authorization_grant(
    body: AuthorizationGrantRequest,
    request: Request,
    user: SensitiveUserDep,
    session: UserDbSessionDep,
) -> dict[str, Any]:
    """Persist the authenticated user's original instruction and exact action/target scope."""
    if user.authentication_level != "aal2":
        raise HTTPException(
            status_code=403, detail={"code": "aal2_required_for_authorization_grant"}
        )
    authorized_parameters = dict(body.authorized_parameters)
    high_value_actions = [
        action
        for action in body.authorized_actions
        if high_value_action_category(action) is not None
    ]
    if len(high_value_actions) > 1:
        raise HTTPException(422, detail={"code": "one_high_value_action_per_grant_step"})
    if high_value_actions:
        authorized_parameters, quote_validated = await _trusted_quote_parameters(
            request,
            user_id=str(user.id),
            action=high_value_actions[0],
            target=body.target,
            parameters=authorized_parameters,
        )
        if not quote_validated:
            raise HTTPException(409, detail={"code": "trusted_order_quote_required"})
    row = await issue_authorization_grant(
        session,
        user_id=user.id,
        run_id=body.wore_run_id,
        step_id=body.execution_step_id,
        original_instruction=body.original_user_instruction,
        authorized_actions=body.authorized_actions,
        authorized_parameters=authorized_parameters,
        target=body.target,
        flow=body.flow,
        ttl_seconds=body.ttl_seconds,
    )
    stage_audit(
        session,
        user_id=user.id,
        action="aasf_authorization_grant_issued",
        resource_type="aasf_authorization_grant",
        resource_id=row.id,
        outcome="success",
        details={
            "run_id": row.run_id,
            "step_id": row.step_id,
            "authorized_actions": row.authorized_actions,
            "target": row.target,
            "expires_at": row.expires_at.isoformat(),
        },
    )
    await session.commit()
    return {
        "grant_id": str(row.id),
        "run_id": row.run_id,
        "step_id": row.step_id,
        "authorized_actions": row.authorized_actions,
        "target": row.target,
        "flow": row.flow,
        "expires_at": row.expires_at.isoformat(),
    }


def _own_urls(request: Request) -> list[str]:
    settings = request.app.state.settings
    return [settings.frontend_url, *settings.cors_origins]


def _require_human(request: Request, user: AuthenticatedUser) -> None:
    """Only an AAL2 user acting from CALLISTO's own frontend may grant authority."""
    if user.authentication_level != "aal2":
        raise HTTPException(403, detail={"code": "aal2_required_for_human_approval"})
    if request.headers.get("origin") not in _own_urls(request):
        raise HTTPException(403, detail={"code": "approval_origin_rejected"})


async def _trusted_quote_parameters(
    request: Request, *, user_id: str, action: str, target: str, parameters: dict
) -> tuple[dict, bool]:
    """Pin an authoritative quote into the approval/decision fingerprint."""
    if high_value_action_category(action) is None:
        return dict(parameters), False
    provider = getattr(request.app.state, "aasf_order_quote_provider", None)
    if provider is None:
        return dict(parameters), False
    try:
        quote = await provider.quote_total_components(
            user_id=user_id, target=target, action=action, parameters=parameters
        )
        if not isinstance(quote, dict):
            return dict(parameters), False
        total_minor = compute_total_payable(
            item_subtotal_minor=cast(int, quote.get("item_subtotal_minor")),
            taxes_minor=quote.get("taxes_minor", 0),
            delivery_minor=quote.get("delivery_minor", 0),
            service_minor=quote.get("service_minor", 0),
            discounts_minor=quote.get("discounts_minor", 0),
        )
        currency = str(quote.get("currency", "INR")).upper()
        quote_reference = str(quote.get("quote_reference", ""))[:128]
        if not quote_reference:
            return dict(parameters), False
    except (TypeError, ValueError):
        return dict(parameters), False
    except Exception:
        return dict(parameters), False
    effective = dict(parameters)
    effective["trusted_order_quote"] = {
        "currency": currency,
        "total_payable_minor": total_minor,
        "quote_reference": quote_reference,
    }
    return effective, True


def _signing_key(request: Request) -> str:
    key = request.app.state.settings.approval_signing_key
    if key is None:
        raise HTTPException(503, detail={"code": "approval_signing_not_configured"})
    return str(key.get_secret_value())


def _view(row: ApprovalRecord) -> dict[str, Any]:
    """Built only from stored server data, never from LLM-written text."""
    record = as_record(row)
    status_ = record["status"]
    if status_ in ("PENDING", "APPROVED") and time.time() >= record["expires_at"]:
        status_ = "EXPIRED"
    risk = classify_action(row.action)
    return {
        "approval_id": record["id"],
        "status": status_,
        "action": row.action,
        "target": row.target,
        "parameters": row.parameters,
        "account": row.parameters.get("account"),
        "amount": row.parameters.get("amount"),
        "currency": row.parameters.get("currency"),
        "risk_level": risk.level.value,
        "side_effects": [e.value for e in risk.side_effects],
        "run_id": row.run_id,
        "step_id": row.step_id,
        "parameter_fingerprint": row.parameter_fingerprint,
        "expires_at": record["expires_at"],
    }


async def _owned(
    session: AsyncSession, user: AuthenticatedUser, approval_id: uuid.UUID
) -> ApprovalRecord:
    row = await get_request(session, user_id=user.id, approval_id=approval_id)
    if row is None:
        raise HTTPException(404, detail={"code": "approval_not_found"})
    return row


@router.post("/approvals", status_code=status.HTTP_201_CREATED)
async def request_approval(
    body: HumanApprovalRequest, request: Request, user: SensitiveUserDep, session: UserDbSessionDep
) -> dict[str, Any]:
    """Create a PENDING request. This grants nothing."""
    if targets_own_ui(body.target, _own_urls(request)):
        raise HTTPException(403, detail={"code": "self_target_forbidden"})
    grant = await DatabaseAuthorizationContextProvider(session).context_for(
        user_id=str(user.id),
        run_id=body.wore_run_id,
        step_id=body.execution_step_id,
        target=body.target,
    )
    if grant is None or body.action not in grant[1]:
        raise HTTPException(403, detail={"code": "authorization_grant_missing_or_out_of_scope"})
    approval_parameters, quote_validated = await _trusted_quote_parameters(
        request,
        user_id=str(user.id),
        action=body.action,
        target=body.target,
        parameters=body.parameters,
    )
    if high_value_action_category(body.action) is not None and not quote_validated:
        raise HTTPException(409, detail={"code": "trusted_order_quote_required"})
    row = await create_request(
        session,
        user_id=user.id,
        run_id=body.wore_run_id,
        step_id=body.execution_step_id,
        action=body.action,
        target=body.target,
        parameters=approval_parameters,
        ttl_seconds=body.ttl_seconds,
    )
    return _view(row)


@router.get("/approvals/{approval_id}")
async def show_approval(
    approval_id: uuid.UUID, user: SensitiveUserDep, session: UserDbSessionDep
) -> dict[str, Any]:
    return _view(await _owned(session, user, approval_id))


@router.post("/approvals/{approval_id}/{decision}")
async def decide_approval(
    approval_id: uuid.UUID,
    decision: Literal["approve", "reject", "revoke"],
    body: ApprovalDecisionRequest,
    request: Request,
    user: SensitiveUserDep,
    session: UserDbSessionDep,
) -> dict[str, Any]:
    _require_human(request, user)
    row = await _owned(session, user, approval_id)
    if body.parameter_fingerprint != row.parameter_fingerprint:
        raise HTTPException(409, detail={"code": "parameters_changed"})
    new = {"approve": "APPROVED", "reject": "REJECTED", "revoke": "REVOKED"}[decision]
    key = _signing_key(request) if new == "APPROVED" else None
    if not await transition(session, row, new_status=new, key=key):
        raise HTTPException(409, detail={"code": "approval_not_actionable"})
    return {"approval_id": str(approval_id), "status": new}


@router.post("/standing-approvals", status_code=status.HTTP_201_CREATED)
async def add_standing(
    body: StandingApprovalRequest,
    request: Request,
    user: SensitiveUserDep,
    session: UserDbSessionDep,
) -> dict[str, Any]:
    _require_human(request, user)
    if not all(standing_eligible(a) for a in body.actions):
        raise HTTPException(422, detail={"code": "action_not_eligible_for_standing_approval"})
    if targets_own_ui(body.target, _own_urls(request)):
        raise HTTPException(403, detail={"code": "self_target_forbidden"})
    row = await create_standing(session, user_id=user.id, **body.model_dump())
    return {"standing_approval_id": str(row.id), "expires_at": row.expires_at.isoformat()}


@router.delete("/standing-approvals/{standing_id}")
async def remove_standing(
    standing_id: uuid.UUID, request: Request, user: SensitiveUserDep, session: UserDbSessionDep
) -> dict[str, Any]:
    _require_human(request, user)
    if not await revoke_standing(session, user_id=user.id, standing_id=standing_id):
        raise HTTPException(404, detail={"code": "standing_approval_not_found"})
    return {"status": "REVOKED"}


@router.post("/decisions", response_model=AASFDecisionResponse)
async def make_decision(
    body: AASFDecisionRequest, request: Request, user: SensitiveUserDep, session: UserDbSessionDep
) -> AASFDecisionResponse:
    """Evaluate policy using trusted AISL/session/ledger evidence; never execute the action."""
    if targets_own_ui(body.target, _own_urls(request)):
        raise HTTPException(403, detail={"code": "self_target_forbidden"})
    user_context = await DatabaseAuthorizationContextProvider(session).context_for(
        user_id=str(user.id),
        run_id=body.wore_run_id,
        step_id=body.execution_step_id,
        target=body.target,
    )
    if user_context is None:
        raise HTTPException(
            status_code=403, detail={"code": "authorization_grant_missing_or_expired"}
        )
    original_instruction, authorization_scope, flow, authorized_parameters = user_context
    if body.action not in authorization_scope:
        raise HTTPException(status_code=403, detail={"code": "action_outside_authorization_scope"})
    if not aisl_event_sink_available(request):
        raise HTTPException(
            status_code=503,
            detail={
                "code": "aisl_event_sink_unavailable",
                "message": "AISL event recording is required; authorization is unavailable.",
            },
        )
    aisl: AISLProvider | None = getattr(request.app.state, "aasf_aisl_provider", None)
    if aisl is None:
        raise HTTPException(
            status_code=503,
            detail={
                "code": "aisl_not_configured",
                "message": "Trusted AISL provider is required; authorization is unavailable.",
            },
        )
    try:
        signals = await asyncio.wait_for(
            aisl.inspect(
                run_id=body.wore_run_id,
                step_id=body.execution_step_id,
                target=body.target,
                action=body.action,
                parameters=body.parameters,
            ),
            timeout=request.app.state.settings.aisl_inspection_timeout_seconds,
        )
    except Exception:
        raise HTTPException(
            status_code=503,
            detail={
                "code": "aisl_unavailable",
                "message": "AISL could not provide trusted security signals.",
            },
        ) from None
    session_state = await DatabaseSessionStatusProvider(session).state_for(
        user_id=str(user.id), target=body.target
    )
    policy_parameters, order_quote_validated = await _trusted_quote_parameters(
        request,
        user_id=str(user.id),
        action=body.action,
        target=body.target,
        parameters=body.parameters,
    )
    action_category = high_value_action_category(body.action)
    high_value_order = bool(action_category is not None and not order_quote_validated)
    if action_category is not None and order_quote_validated:
        quote_total = policy_parameters["trusted_order_quote"]["total_payable_minor"]
        quote_currency = policy_parameters["trusted_order_quote"]["currency"]
        policies = (
            await session.scalars(
                select(HighValueThresholdPolicy).where(
                    HighValueThresholdPolicy.currency == quote_currency,
                    HighValueThresholdPolicy.action_category == action_category,
                    HighValueThresholdPolicy.effective_at <= datetime.now(UTC),
                    (
                        HighValueThresholdPolicy.user_scope.is_(None)
                        | (HighValueThresholdPolicy.user_scope == str(user.id))
                    ),
                )
            )
        ).all()
        if not policies:
            high_value_order = True  # no invented threshold
        else:
            # User-scoped policy takes precedence over a global one; then the latest effective date.
            active_policy = max(
                policies, key=lambda item: (item.user_scope == str(user.id), item.effective_at)
            )
            high_value_order = quote_total > active_policy.threshold_minor
    fingerprint = parameter_fingerprint(body.action, body.target, policy_parameters)
    ledger = DatabaseIntentLedger(session)
    intent_state = await ledger.state_for(
        user_id=str(user.id),
        run_id=body.wore_run_id,
        step_id=body.execution_step_id,
        fingerprint=fingerprint,
    )
    key = request.app.state.settings.approval_signing_key
    approval = await DatabaseApprovalProvider(
        session, key.get_secret_value() if key else None
    ).approval_for(
        user_id=str(user.id),
        run_id=body.wore_run_id,
        step_id=body.execution_step_id,
        action=body.action,
        target=body.target,
        parameters=policy_parameters,
    )
    classification = (signals.data_classification or "").upper()
    sensitive_read = (
        body.action in {"read_sensitive_record", "sensitive_record_read"}
        and classification == "SECRET"
    )
    verification = (
        await active_verification(session, user_id=user.id, session_id=user.session_id)
        if sensitive_read and user.session_id
        else None
    )
    policy_request = AuthorizationRequest(
        authenticated_user_id=str(user.id),
        resource_owner_id=str(user.id),
        original_user_instruction=original_instruction,
        authorization_scope=authorization_scope,
        wore_run_id=body.wore_run_id,
        execution_step_id=body.execution_step_id,
        action=body.action,
        target=body.target,
        parameters=policy_parameters,
        flow=flow,
        security_signals=signals.to_policy_signals(),
        parameters_changed=critical_parameters_changed(policy_parameters, authorized_parameters),
        approval=approval,
        session_state=session_state,
        action_intent_state=intent_state,
        clarification_required=body.clarification_required,
        user_intervention_required=body.user_intervention_required,
        sensitive_verification_active=bool(verification),
        high_value_order=high_value_order,
        session_id=str(user.session_id) if user.session_id else None,
        order_quote_validated=order_quote_validated,
        order_quote_required=action_category is not None,
    )
    decision = authorize(policy_request)
    await ledger.record_decision(
        user_id=str(user.id),
        run_id=body.wore_run_id,
        step_id=body.execution_step_id,
        fingerprint=fingerprint,
        decision=decision.status.value,
        side_effects=tuple(item.value for item in decision.risk.side_effects),
        recovery_options=decision.risk.recovery_options,
    )
    stage_audit(
        session,
        user_id=user.id,
        action="aasf_policy_decision",
        resource_type="aasf_action_intent",
        resource_id=None,
        outcome="success" if decision.allowed else "denied",
        details={
            "run_id": body.wore_run_id,
            "step_id": body.execution_step_id,
            "action": body.action,
            "target": body.target,
            "parameter_fingerprint": fingerprint,
            "decision": decision.status.value,
            "reason_code": decision.reason_code,
            "risk": decision.risk.level.value,
        },
    )
    await session.commit()
    return AASFDecisionResponse(
        status=decision.status.value,
        allowed=decision.allowed,
        reason_code=decision.reason_code,
        risk_level=decision.risk.level.value,
        risk_factors=list(decision.risk.factors),
        side_effects=[item.value for item in decision.risk.side_effects],
        recovery_options=list(decision.risk.recovery_options),
        parameter_fingerprint=decision.parameter_fingerprint,
        requires_fresh_authorization=decision.requires_fresh_authorization,
    )


# Prompt 7 — A6: email verification is an additional gate, never an AASF permit.


@router.post("/sensitive-verification/request", status_code=status.HTTP_202_ACCEPTED)
async def request_sensitive_verification(
    request: Request, user: SensitiveUserDep, session: UserDbSessionDep
) -> dict[str, Any]:
    if not user.email or not user.email_verified or not user.session_id:
        raise HTTPException(403, detail={"code": "verified_email_and_session_required"})
    settings = request.app.state.settings
    key = settings.sensitive_verification_hmac_key
    sender = getattr(request.app.state, "sensitive_verification_email_sender", None)
    if key is None or sender is None:
        raise HTTPException(503, detail={"code": "email_verification_delivery_not_configured"})
    now = datetime.now(UTC)
    existing = await active_verification(
        session, user_id=user.id, session_id=user.session_id, now=now
    )
    if existing is not None:
        return {
            "status": "ACTIVE",
            "expires_at": existing.expires_at.isoformat(),
            "message": "The current 30-minute verification window is already active.",
        }
    if session.get_bind().dialect.name == "postgresql":
        await session.execute(
            text("SELECT pg_advisory_xact_lock(hashtext(:user_id))"), {"user_id": str(user.id)}
        )
    # Conservative per-user cooldown: one challenge per 60 seconds; bounded to five/hour.
    last = await session.scalar(
        select(EmailOtpChallenge)
        .where(EmailOtpChallenge.user_id == user.id)
        .order_by(EmailOtpChallenge.created_at.desc())
        .limit(1)
    )
    if (
        last
        and (
            now
            - (
                last.created_at.replace(tzinfo=UTC)
                if last.created_at.tzinfo is None
                else last.created_at
            )
        ).total_seconds()
        < 60
    ):
        raise HTTPException(429, detail={"code": "verification_rate_limited"})
    hourly = await session.scalar(
        select(func.count())
        .select_from(EmailOtpChallenge)
        .where(
            EmailOtpChallenge.user_id == user.id,
            EmailOtpChallenge.created_at >= now - timedelta(hours=1),
        )
    )
    if (hourly or 0) >= 5:
        raise HTTPException(429, detail={"code": "verification_hourly_limit"})
    await session.execute(text("SELECT set_config('app.callisto_internal', 'true', true)"))
    challenge, code = await create_challenge(
        session, user_id=user.id, session_id=user.session_id, secret=key.get_secret_value(), now=now
    )
    stage_audit(
        session,
        user_id=user.id,
        action="sensitive_email_verification_challenge_issued",
        resource_type="email_otp_challenge",
        resource_id=str(challenge.id),
        outcome="success",
        details={
            "expires_at": challenge.expires_at.isoformat(),
            "session_id": str(user.session_id),
        },
    )
    await session.commit()
    try:
        await sender.send_verification_code(
            email=user.email, code=code, expires_in_seconds=300, purpose="Sensitive record access"
        )
    except Exception:
        stage_audit(
            session,
            user_id=user.id,
            action="sensitive_email_verification_delivery_failed",
            resource_type="email_otp_challenge",
            resource_id=str(challenge.id),
            outcome="error",
            details={"reason": "delivery_failed"},
        )
        await session.commit()
        raise HTTPException(503, detail={"code": "verification_email_delivery_failed"}) from None
    return {
        "challenge_id": str(challenge.id),
        "expires_in_seconds": 300,
        "message": "If the verified email is eligible, a verification code has been sent.",
    }


@router.post("/sensitive-verification/verify")
async def submit_sensitive_verification(
    body: SensitiveVerificationSubmit,
    request: Request,
    user: SensitiveUserDep,
    session: UserDbSessionDep,
) -> dict[str, Any]:
    if not user.email_verified or not user.session_id:
        raise HTTPException(403, detail={"code": "verified_email_and_session_required"})
    key = request.app.state.settings.sensitive_verification_hmac_key
    if key is None:
        raise HTTPException(503, detail={"code": "verification_key_not_configured"})
    try:
        challenge_id = uuid.UUID(body.challenge_id)
    except ValueError:
        raise HTTPException(400, detail={"code": "invalid_verification_challenge"}) from None
    await session.execute(text("SELECT set_config('app.callisto_internal', 'true', true)"))
    record = await verify_code(
        session,
        user_id=user.id,
        session_id=user.session_id,
        challenge_id=challenge_id,
        code=body.code,
        secret=key.get_secret_value(),
    )
    if record is None:
        stage_audit(
            session,
            user_id=user.id,
            action="sensitive_email_verification_failed",
            resource_type="sensitive_verification",
            resource_id=str(challenge_id),
            outcome="denied",
            details={"reason": "invalid_expired_or_reused_code"},
        )
        await session.commit()
        raise HTTPException(401, detail={"code": "verification_failed"})
    stage_audit(
        session,
        user_id=user.id,
        action="sensitive_email_verification_succeeded",
        resource_type="sensitive_verification",
        resource_id=str(record.id),
        outcome="success",
        details={
            "verified_at": record.verified_at.isoformat(),
            "expires_at": record.expires_at.isoformat(),
        },
    )
    await session.commit()
    return {
        "status": "ACTIVE",
        "verified_at": record.verified_at.isoformat(),
        "expires_at": record.expires_at.isoformat(),
        "window_seconds": 1800,
    }


@router.post("/threshold-policies", status_code=status.HTTP_201_CREATED)
async def create_threshold_policy(
    body: ThresholdPolicyRequest,
    request: Request,
    user: SensitiveUserDep,
    session: UserDbSessionDep,
) -> dict[str, Any]:
    """Privileged configuration boundary. No default threshold is seeded or inferred."""
    if user.authentication_level != "aal2":
        raise HTTPException(403, detail={"code": "aal2_required"})
    authorizer = getattr(request.app.state, "threshold_policy_authorizer", None)
    if authorizer is None or not await authorizer(user_id=str(user.id), policy=body.model_dump()):
        raise HTTPException(403, detail={"code": "authorized_threshold_configuration_required"})
    try:
        effective_at = datetime.fromisoformat(body.effective_at.replace("Z", "+00:00"))
    except ValueError:
        raise HTTPException(422, detail={"code": "invalid_effective_at"}) from None
    if effective_at.tzinfo is None:
        raise HTTPException(422, detail={"code": "timezone_required"})
    await session.execute(text("SELECT set_config('app.callisto_internal', 'true', true)"))
    row = HighValueThresholdPolicy(
        user_id=user.id,
        currency=body.currency,
        threshold_minor=body.threshold_minor,
        user_scope=body.user_scope,
        action_category=body.action_category,
        effective_at=effective_at,
        policy_version=body.policy_version,
        configured_by=str(user.id),
        authorized_change=True,
        audit_metadata={"configured_by": str(user.id)},
    )
    session.add(row)
    stage_audit(
        session,
        user_id=user.id,
        action="high_value_threshold_policy_created",
        resource_type="high_value_threshold_policy",
        resource_id=None,
        outcome="success",
        details={
            "currency": body.currency,
            "threshold_minor": body.threshold_minor,
            "user_scope": body.user_scope,
            "action_category": body.action_category,
            "effective_at": effective_at.isoformat(),
            "policy_version": body.policy_version,
        },
    )
    await session.commit()
    return {
        "policy_id": str(row.id),
        "currency": row.currency,
        "threshold_minor": row.threshold_minor,
        "policy_version": row.policy_version,
    }
