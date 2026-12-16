"""Approval boundaries and parameter-bound approval verification."""

from __future__ import annotations

import hashlib
import json

from app.aasf.contracts import ApprovalEvidence, RiskLevel
from app.aasf.risk import classify_action

HUMAN_APPROVAL_ACTIONS = frozenset(
    {
        "final_booking",
        "final_cancellation",
        "refund_acceptance",
        "address_change",
        "official_complaint_submission",
        "payment_execution",
        "bill_payment",
        "claim_submission",
        "replacement_approval",
        "fee_waiver_decision",
        "substitution_approval",
        "escalation",
        "high_impact_financial_operation",
        "final_order_placement",
        "high_value_order",
        "change_fee_payment",
        "alternate_booking_confirmation",
        "refund_credit_acceptance",
        "non_refundable_booking_cancellation",
        "exceptions_and_discounts",
        "legal_official_communication",
    }
)


def parameter_fingerprint(action: str, target: str | None, parameters: dict) -> str:
    payload = json.dumps(
        {"action": action, "target": target, "parameters": parameters},
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(payload.encode()).hexdigest()


def critical_parameters_changed(requested: dict, authorized: dict) -> bool:
    """True when any parameter pinned by the user's grant is missing or different.

    A grant may cover several actions (e.g. search and booking), so it pins only the
    critical values (amount, account, recipient, provider, ...). An empty pin set pins
    nothing; high-impact actions remain bound to an exact-parameter approval fingerprint.
    """
    return any(
        key not in requested or requested[key] != value for key, value in (authorized or {}).items()
    )


def standing_eligible(action: str) -> bool:
    """Immutable: standing approval never covers mandatory, high or critical actions.

    NEIA browser actions (``neia.*``) never qualify, whatever their level: a standing approval
    would let a page-driven agent act without the user deciding each time.
    """
    if action.strip().lower().startswith("neia."):
        return False
    return action not in HUMAN_APPROVAL_ACTIONS and classify_action(action).level in {
        RiskLevel.LOW,
        RiskLevel.MEDIUM,
    }


def approval_valid(
    evidence: ApprovalEvidence, *, user_id: str, fingerprint: str, now: float, action: str
) -> bool:
    if evidence.standing_approval:
        return (
            standing_eligible(action)
            and action in evidence.standing_scope
            and evidence.standing_expires_at_epoch is not None
            and now < evidence.standing_expires_at_epoch
        )
    return (
        evidence.approved_by_user_id == user_id
        and evidence.approved_at_epoch is not None
        and evidence.expires_at_epoch is not None
        and evidence.approved_at_epoch <= now < evidence.expires_at_epoch
        and evidence.parameter_fingerprint == fingerprint
    )


def approval_required(action: str, risk: RiskLevel, user_flag: bool = False) -> bool:
    return (
        user_flag
        or action in HUMAN_APPROVAL_ACTIONS
        or risk in {RiskLevel.HIGH, RiskLevel.CRITICAL}
    )
