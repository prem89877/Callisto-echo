"""Pure BBPS fallback decisions (Prompt 6 section 4.3). No I/O, no partner calls.

The MVP never depends on BBPS (I10). Every decision carries a FIXED code and a limitation-text
KEY; user-facing wording is owned by the response layer, so no prose is stored here.

Invariants carried by every ``BBPSFallbackDecision``:

* a payment success may be reported ONLY for ``ActionOutcome.EXTERNALLY_VERIFIED``;
* an amount or due date is never guessed;
* a second payment is never allowed while the first is unverified/unknown;
* a refund is never claimed; user-supplied proof is labelled ``USER_PROVIDED`` and is never
  provider-verified.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from app.bbps.contracts import BBPSCapability, PartnerAuthorization
from app.reliability.outcomes import ActionOutcome

USER_PROVIDED_LABEL = "USER_PROVIDED"


class BBPSOperation(StrEnum):
    BILL_FETCH = "bill_fetch"
    PAYMENT = "payment"
    STATUS = "status"
    REFUND = "refund"
    COMPLAINT = "complaint"


_REQUIRED_CAPABILITY = {
    BBPSOperation.BILL_FETCH: BBPSCapability.BILL_FETCH,
    BBPSOperation.PAYMENT: BBPSCapability.PAYMENT_INITIATION,
    BBPSOperation.STATUS: BBPSCapability.TRANSACTION_STATUS,
    BBPSOperation.REFUND: BBPSCapability.REFUND,
    BBPSOperation.COMPLAINT: BBPSCapability.COMPLAINT,
}


class BBPSFallbackCode(StrEnum):
    NO_FALLBACK_NEEDED = "no_fallback_needed"
    NO_PARTNER_CONFIGURED = "no_partner_configured"
    PARTNER_INACTIVE = "partner_inactive"
    CAPABILITY_MISSING = "capability_missing"
    BILL_FETCH_FAILED = "bill_fetch_failed"
    PAYMENT_INITIATED_STATUS_UNAVAILABLE = "payment_initiated_status_unavailable"
    PAYMENT_UNKNOWN = "payment_unknown"
    PARTNER_CONFIRMED_FAILURE = "partner_confirmed_failure"
    MANUAL_FALLBACK = "manual_fallback"
    REFUND_COMPLAINT_AUTHORIZED = "refund_complaint_authorized"
    REFUND_COMPLAINT_NOT_AUTHORIZED = "refund_complaint_not_authorized"


@dataclass(frozen=True, slots=True)
class BBPSFallbackDecision:
    code: BBPSFallbackCode
    limitation_text_key: str
    direct_to_official_channel: bool
    schedule_reconciliation: bool
    reconcile_before_any_retry: bool
    second_payment_allowed: bool = False
    may_report_payment_success: bool = False
    may_guess_amount_or_due_date: bool = False
    may_claim_refund: bool = False
    user_proof_label: str | None = None
    provider_verified: bool = False
    blocks_rest_of_task: bool = False  # MVP independence: never True


def _key(code: BBPSFallbackCode) -> str:
    return f"bbps.limitation.{code.value}"


def _decision(
    code: BBPSFallbackCode,
    *,
    official: bool = False,
    reconcile: bool = False,
    proof: bool = False,
) -> BBPSFallbackDecision:
    return BBPSFallbackDecision(
        code=code,
        limitation_text_key=_key(code),
        direct_to_official_channel=official,
        schedule_reconciliation=reconcile,
        reconcile_before_any_retry=reconcile,
        user_proof_label=USER_PROVIDED_LABEL if proof else None,
    )


def decide_bbps_fallback(
    *,
    partner: PartnerAuthorization | None,
    operation: BBPSOperation,
    bill_fetch_failed: bool = False,
    payment_outcome: ActionOutcome | None = None,
    manual_payment_chosen: bool = False,
    user_proof_supplied: bool = False,
    refund_complaint_separately_authorized: bool = False,
) -> BBPSFallbackDecision:
    """Deterministic fallback decision; never raises for a well-typed call."""
    proof = user_proof_supplied
    if partner is None:
        return _decision(
            BBPSFallbackCode.NO_PARTNER_CONFIGURED, official=True, proof=proof
        )
    if not partner.active:
        return _decision(BBPSFallbackCode.PARTNER_INACTIVE, official=True, proof=proof)
    needed = _REQUIRED_CAPABILITY[operation]
    if needed not in partner.permitted_capabilities:
        if operation in (BBPSOperation.REFUND, BBPSOperation.COMPLAINT):
            return _decision(BBPSFallbackCode.REFUND_COMPLAINT_NOT_AUTHORIZED, official=True)
        return _decision(BBPSFallbackCode.CAPABILITY_MISSING, official=True, proof=proof)
    if operation in (BBPSOperation.REFUND, BBPSOperation.COMPLAINT):
        if refund_complaint_separately_authorized:
            return _decision(BBPSFallbackCode.REFUND_COMPLAINT_AUTHORIZED)
        return _decision(BBPSFallbackCode.REFUND_COMPLAINT_NOT_AUTHORIZED, official=True)
    if operation is BBPSOperation.BILL_FETCH and bill_fetch_failed:
        return _decision(BBPSFallbackCode.BILL_FETCH_FAILED, official=True)
    if manual_payment_chosen:
        return _decision(BBPSFallbackCode.MANUAL_FALLBACK, official=True, proof=proof)
    if operation is BBPSOperation.PAYMENT or payment_outcome is not None:
        if payment_outcome is ActionOutcome.EXTERNALLY_VERIFIED:
            return BBPSFallbackDecision(
                code=BBPSFallbackCode.NO_FALLBACK_NEEDED,
                limitation_text_key=_key(BBPSFallbackCode.NO_FALLBACK_NEEDED),
                direct_to_official_channel=False,
                schedule_reconciliation=False,
                reconcile_before_any_retry=False,
                may_report_payment_success=True,
            )
        if payment_outcome is ActionOutcome.FAILED:
            return _decision(BBPSFallbackCode.PARTNER_CONFIRMED_FAILURE, official=True)
        if payment_outcome in (ActionOutcome.DISPATCHED, ActionOutcome.ACKNOWLEDGED):
            return _decision(
                BBPSFallbackCode.PAYMENT_INITIATED_STATUS_UNAVAILABLE, reconcile=True
            )
        if payment_outcome in (ActionOutcome.REQUESTED, ActionOutcome.AUTHORIZED):
            return _decision(BBPSFallbackCode.NO_FALLBACK_NEEDED)  # nothing dispatched yet
        if payment_outcome is not None:
            # UNKNOWN, PARTIALLY_COMPLETED and anything else unresolved: reconcile first.
            return _decision(BBPSFallbackCode.PAYMENT_UNKNOWN, reconcile=True)
    return _decision(BBPSFallbackCode.NO_FALLBACK_NEEDED)
