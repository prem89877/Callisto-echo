"""Fail-closed contracts for a future authorized BBPS partner integration (I10).

BBPS is a future/authorized integration; the MVP never depends on it.

These contracts do not authenticate a partner, persist idempotency keys, or validate
AASF approvals. ``app.bbps.guard.AuthorizedBBPSClient`` enforces the call order (partner
capability, shape validation, AASF approval bound to the action fingerprint, duplicate guard,
then dispatch) through ports implemented by the existing AASF and UMCS owners.

State vocabularies (no fourth vocabulary is introduced):

=========== ================================ =========================== =================
BBPS state  ``razorpay_contract.STATES``     ``ActionOutcome`` (owner)   Notes
=========== ================================ =========================== =================
initiated   CREATED                          ACKNOWLEDGED                not final
pending     PENDING / PROCESSING             ACKNOWLEDGED                not final
success     SUCCESSFUL                       EXTERNALLY_VERIFIED only    needs bound,
                                                                         authoritative
                                                                         evidence; else
                                                                         UNKNOWN
failed      FAILED                           FAILED                      late success is
                                                                         possible: reconcile
unknown     UNKNOWN                          UNKNOWN                     reconcile first
other       (none)                           UNKNOWN                     never success
=========== ================================ =========================== =================

``ActionOutcome`` and ``classify_action_outcome`` in ``app.reliability.outcomes`` are the only
definition of "verified".
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

from app.reliability.outcomes import ActionEvidence, ActionOutcome, classify_action_outcome

_CURRENCY_RE = re.compile(r"^[A-Z]{3}$")

# BBPS bill payments are INR-only. Change this only when a signed partner contract states
# another currency; it is deliberately not configurable at runtime.
SUPPORTED_CURRENCY = "INR"

# Documentation-only mapping onto razorpay_contract.STATES names (asserted by a test).
BBPS_TO_RAZORPAY_STATE_NAMES = {
    "initiated": ("CREATED",),
    "pending": ("PENDING", "PROCESSING"),
    "success": ("SUCCESSFUL",),
    "failed": ("FAILED",),
    "unknown": ("UNKNOWN",),
}


class BBPSCapability(StrEnum):
    BILL_FETCH = "bill_fetch"
    PAYMENT_INITIATION = "payment_initiation"
    TRANSACTION_STATUS = "transaction_status"
    RECONCILIATION = "reconciliation"
    REFUND = "refund"
    COMPLAINT = "complaint"


class BBPSError(RuntimeError):
    """Base error for BBPS adapter contract failures."""


class PartnerUnavailableError(BBPSError):
    """No partner is configured/reachable. Nothing is known about any payment."""


class PartnerTimeoutError(BBPSError):
    """The partner did not answer in time. The outcome is UNKNOWN: never retry a payment
    blindly; reconcile with ``get_transaction_status`` first."""


class PartnerRejectedError(BBPSError):
    """The partner confirmed a rejection (confirmed failure, not a timeout)."""


class PartnerCapabilityError(BBPSError, PermissionError):
    """Partner is inactive or the capability was not explicitly granted."""


@dataclass(frozen=True, slots=True)
class PartnerAuthorization:
    partner_id: str
    authorization_reference: str
    permitted_capabilities: frozenset[BBPSCapability]
    active: bool

    def __post_init__(self) -> None:
        if not isinstance(self.partner_id, str) or not self.partner_id.strip():
            raise ValueError("partner_id is required")
        if (
            not isinstance(self.authorization_reference, str)
            or not self.authorization_reference.strip()
        ):
            raise ValueError("authorization_reference is required")
        if not isinstance(self.permitted_capabilities, frozenset) or any(
            not isinstance(item, BBPSCapability) for item in self.permitted_capabilities
        ):
            raise ValueError("permitted_capabilities must be a frozenset of BBPSCapability")
        if not isinstance(self.active, bool):
            raise ValueError("active must be a boolean")


@dataclass(frozen=True, slots=True)
class BillFetchRequest:
    biller_id: str
    customer_reference_token: str
    idempotency_key: str

    def __post_init__(self) -> None:
        for field_name in ("biller_id", "customer_reference_token", "idempotency_key"):
            value = getattr(self, field_name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{field_name} is required")


@dataclass(frozen=True, slots=True)
class BillSummary:
    partner_reference: str
    biller_id: str
    amount_minor: int
    currency: str
    due_date: str | None
    status: str

    def __post_init__(self) -> None:
        for field_name in ("partner_reference", "biller_id", "status"):
            value = getattr(self, field_name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{field_name} is required")
        if isinstance(self.amount_minor, bool) or not isinstance(self.amount_minor, int):
            raise ValueError("amount_minor must be an integer")
        if self.amount_minor < 0:
            raise ValueError("amount_minor cannot be negative")
        _require_supported_currency(self.currency)
        if self.due_date is not None and (
            not isinstance(self.due_date, str) or not self.due_date.strip()
        ):
            raise ValueError("due_date must be null or a non-empty string")


def _require_supported_currency(value: object) -> None:
    if not isinstance(value, str) or not _CURRENCY_RE.fullmatch(value):
        raise ValueError("currency must be a three-letter uppercase code")
    if value != SUPPORTED_CURRENCY:
        raise ValueError("currency is not supported by the BBPS contract")


@dataclass(frozen=True, slots=True)
class PaymentRequest:
    bill_reference: str
    amount_minor: int
    currency: str
    idempotency_key: str
    approval_reference: str

    def __post_init__(self) -> None:
        if isinstance(self.amount_minor, bool) or not isinstance(self.amount_minor, int):
            raise ValueError("payment amount_minor must be an integer")
        if self.amount_minor <= 0:
            raise ValueError("payment amount_minor must be positive")
        _require_supported_currency(self.currency)
        for field_name in ("bill_reference", "idempotency_key"):
            value = getattr(self, field_name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{field_name} is required")
        if not isinstance(self.approval_reference, str) or not self.approval_reference.strip():
            raise PermissionError("AASF approval reference is required before payment initiation")


@dataclass(frozen=True, slots=True)
class TransactionStatus:
    partner_reference: str
    state: str  # initiated | pending | success | failed | unknown
    provider_status_reference: str | None
    # What the partner echoed about the transaction. ``None`` means "not echoed", which can
    # never be verified against an expected transaction.
    amount_minor: int | None = None
    currency: str | None = None
    bill_reference: str | None = None

    def __post_init__(self) -> None:
        if self.amount_minor is not None and (
            isinstance(self.amount_minor, bool)
            or not isinstance(self.amount_minor, int)
            or self.amount_minor < 0
        ):
            raise ValueError("amount_minor must be null or a non-negative integer")
        if self.currency is not None and (
            not isinstance(self.currency, str) or not _CURRENCY_RE.fullmatch(self.currency)
        ):
            raise ValueError("currency must be null or a three-letter uppercase code")
        if self.bill_reference is not None and (
            not isinstance(self.bill_reference, str) or not self.bill_reference.strip()
        ):
            raise ValueError("bill_reference must be null or a non-empty string")
        if not isinstance(self.partner_reference, str) or not self.partner_reference.strip():
            raise ValueError("partner_reference is required")
        if not isinstance(self.state, str) or self.state not in {
            "initiated",
            "pending",
            "success",
            "failed",
            "unknown",
        }:
            raise ValueError("unsupported transaction state")
        if self.provider_status_reference is not None and (
            not isinstance(self.provider_status_reference, str)
            or not self.provider_status_reference.strip()
        ):
            raise ValueError("provider_status_reference must be null or a non-empty string")


class AuthorizedBBPSPartner(Protocol):
    """Adapter interface; implementations must document actual partner-supported calls."""

    authorization: PartnerAuthorization

    async def fetch_bill(self, request: BillFetchRequest) -> BillSummary: ...
    async def initiate_payment(self, request: PaymentRequest) -> TransactionStatus: ...
    async def get_transaction_status(self, partner_reference: str) -> TransactionStatus: ...


def require_partner_capability(
    authorization: PartnerAuthorization, capability: BBPSCapability
) -> None:
    """Require a registered active partner and an explicitly granted capability."""
    if not isinstance(capability, BBPSCapability):
        raise TypeError("capability must be a BBPSCapability")
    if not isinstance(authorization, PartnerAuthorization):
        raise TypeError("authorization must be a PartnerAuthorization")
    if not authorization.active or capability not in authorization.permitted_capabilities:
        raise PartnerCapabilityError("authorized BBPS partner capability is unavailable")


def validate_payment_request(
    request: PaymentRequest, *, max_amount_minor: int | None = None
) -> None:
    """AASF-structural check only; construction already validated the shape.

    ``max_amount_minor`` is supplied by configuration (nothing is hard-coded here). A
    non-empty approval reference is not proof that approval is current, valid, or bound to
    this exact bill/amount/currency; ``AuthorizedBBPSClient`` verifies that through AASF.
    Never call the partner based on this function alone.
    """
    if not isinstance(request, PaymentRequest):
        raise TypeError("request must be a PaymentRequest")
    if not request.approval_reference.strip():
        raise PermissionError("AASF approval reference is required before payment initiation")
    if max_amount_minor is not None:
        if (
            isinstance(max_amount_minor, bool)
            or not isinstance(max_amount_minor, int)
            or max_amount_minor <= 0
        ):
            raise ValueError("max_amount_minor must be a positive integer")
        if request.amount_minor > max_amount_minor:
            raise ValueError("payment amount_minor exceeds the configured maximum")


_KNOWN_STATES = frozenset({"initiated", "pending", "success", "failed", "unknown"})


def bbps_state_to_action_outcome(
    status: TransactionStatus,
    *,
    expected_partner_reference: str,
    expected_amount_minor: int,
    expected_currency: str,
    expected_bill_reference: str,
    retrieved_from_authorized_partner: bool = False,
) -> ActionOutcome:
    """The single mapping from a BBPS status to ``ActionOutcome`` (see module table).

    ``success`` becomes EXTERNALLY_VERIFIED only when the status was retrieved from the
    authorized partner AND the partner echoed exactly the expected partner reference, amount,
    currency and bill reference AND carries a provider status reference. A success for a
    different or un-echoed transaction maps to UNKNOWN, never to success. Any unrecognised
    state maps to UNKNOWN. The decision itself is made by ``classify_action_outcome``.
    """
    state = getattr(status, "state", None)
    if not isinstance(status, TransactionStatus) or state not in _KNOWN_STATES:
        return ActionOutcome.UNKNOWN
    bound = (
        status.partner_reference == expected_partner_reference
        and status.amount_minor == expected_amount_minor
        and status.currency == expected_currency
        and status.bill_reference == expected_bill_reference
    )
    if state in {"initiated", "pending"}:
        return classify_action_outcome(
            dispatched=True, acknowledged=True, evidence=None, authorized=True
        )
    if state == "failed":
        if bound and retrieved_from_authorized_partner:
            return classify_action_outcome(
                dispatched=True, acknowledged=True, evidence=None, authorized=True, failed=True
            )
        return ActionOutcome.UNKNOWN
    # "success" and "unknown": only authoritative evidence for THIS action can prove state.
    if not retrieved_from_authorized_partner:
        return ActionOutcome.UNKNOWN if state == "unknown" else ActionOutcome.ACKNOWLEDGED
    evidence = ActionEvidence(
        provider_ref=status.provider_status_reference,
        expected_state="success",
        actual_state=state if bound else "binding_mismatch",
        retrieved=True,
        authoritative=True,
        action_matched=bound,
    )
    return classify_action_outcome(
        dispatched=True, acknowledged=True, evidence=evidence, authorized=True
    )


def payment_result_is_verified(
    status: TransactionStatus,
    *,
    expected_partner_reference: str,
    expected_amount_minor: int,
    expected_currency: str,
    expected_bill_reference: str,
    retrieved_from_authorized_partner: bool = False,
) -> bool:
    """True only for ``ActionOutcome.EXTERNALLY_VERIFIED`` of THIS expected transaction."""
    return (
        bbps_state_to_action_outcome(
            status,
            expected_partner_reference=expected_partner_reference,
            expected_amount_minor=expected_amount_minor,
            expected_currency=expected_currency,
            expected_bill_reference=expected_bill_reference,
            retrieved_from_authorized_partner=retrieved_from_authorized_partner,
        )
        is ActionOutcome.EXTERNALLY_VERIFIED
    )
