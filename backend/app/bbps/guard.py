"""Order-enforcing wrapper around an ``AuthorizedBBPSPartner`` (future integration, I10).

``AuthorizedBBPSClient.initiate_payment`` performs, in EXACTLY this order:

1. active partner + ``PAYMENT_INITIATION`` capability  (``require_partner_capability``)
2. request validation                                   (``validate_payment_request``)
3. ``ApprovalVerifier`` port: ``approval_reference`` against the exact action fingerprint of
   bill/amount/currency (production adapter: ``AASFApprovalVerifier`` below, which calls the
   EXISTING ``app.aasf.approvals`` fingerprint/validity API)
4. ``DuplicatePaymentGuard`` port: idempotency / execution uniqueness (implementation:
   ``app.umcs.idempotency.UMCSDuplicatePaymentGuard``)
5. only then the partner call

Any failure in steps 1-4 raises and the partner is NOT called. After dispatch, a timeout or
any exception yields outcome UNKNOWN with ``reconcile_first=True``; the claimed idempotency
key is never released, so a blind second payment is refused by step 4.

Nothing here persists data. No partner endpoint, limit or capability is assumed.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable
from dataclasses import dataclass
from typing import Any, Protocol, TypeVar

from app.aasf.approvals import approval_valid, parameter_fingerprint
from app.aasf.integrations import ApprovalProvider
from app.bbps.contracts import (
    AuthorizedBBPSPartner,
    BBPSCapability,
    BBPSError,
    BillFetchRequest,
    BillSummary,
    PartnerAuthorization,
    PartnerCapabilityError,
    PartnerRejectedError,
    PartnerTimeoutError,
    PartnerUnavailableError,
    PaymentRequest,
    TransactionStatus,
    bbps_state_to_action_outcome,
    require_partner_capability,
    validate_payment_request,
)
from app.bbps.fallback import (
    BBPSFallbackDecision,
    BBPSOperation,
    decide_bbps_fallback,
)
from app.reliability.outcomes import ActionOutcome

# Must be a member of app.aasf.approvals.HUMAN_APPROVAL_ACTIONS (asserted by a test).
BBPS_APPROVAL_ACTION = "bill_payment"

_T = TypeVar("_T")


class ApprovalBindingError(BBPSError, PermissionError):
    """Approval is missing, expired, or not bound to this exact bill/amount/currency."""


class DuplicatePaymentError(BBPSError):
    """The idempotency key / execution was already claimed. The partner was NOT called."""


class BBPSConfigurationError(BBPSError):
    """A required configuration value (for example the maximum amount) is not supplied."""


def payment_approval_target(request: PaymentRequest) -> str:
    return request.bill_reference


def payment_approval_parameters(request: PaymentRequest) -> dict[str, Any]:
    """The exact parameters an AASF approval for this payment must have been issued for."""
    return {
        "bill_reference": request.bill_reference,
        "amount_minor": request.amount_minor,
        "currency": request.currency,
    }


def payment_action_fingerprint(request: PaymentRequest) -> str:
    return parameter_fingerprint(
        BBPS_APPROVAL_ACTION, payment_approval_target(request), payment_approval_parameters(request)
    )


class ApprovalVerifier(Protocol):
    async def verify(
        self, *, approval_reference: str, action_fingerprint: str, request: PaymentRequest
    ) -> bool: ...


class DuplicatePaymentGuard(Protocol):
    async def claim(self, *, idempotency_key: str, action_fingerprint: str) -> bool:
        """True exactly once per idempotency key; False when already claimed."""
        ...


class AASFApprovalVerifier:
    """``ApprovalVerifier`` implemented on the EXISTING AASF approval API (no new system).

    The approval must have been requested through AASF for ``BBPS_APPROVAL_ACTION`` with
    ``payment_approval_target`` / ``payment_approval_parameters``; any change to bill, amount
    or currency changes the fingerprint and approval is refused. Single-use consumption stays
    with the AASF execution gateway.
    """

    def __init__(
        self, provider: ApprovalProvider, *, user_id: str, run_id: str, step_id: str, now_epoch: Any
    ) -> None:
        self._provider = provider
        self._user_id = user_id
        self._run_id = run_id
        self._step_id = step_id
        self._now_epoch = now_epoch  # injected clock (callable returning epoch seconds)

    async def verify(
        self, *, approval_reference: str, action_fingerprint: str, request: PaymentRequest
    ) -> bool:
        evidence = await self._provider.approval_for(
            user_id=self._user_id,
            run_id=self._run_id,
            step_id=self._step_id,
            action=BBPS_APPROVAL_ACTION,
            target=payment_approval_target(request),
            parameters=payment_approval_parameters(request),
        )
        return bool(
            evidence.approval_id == approval_reference
            and approval_valid(
                evidence,
                user_id=self._user_id,
                fingerprint=action_fingerprint,
                now=float(self._now_epoch()),
                action=BBPS_APPROVAL_ACTION,
            )
        )


@dataclass(frozen=True, slots=True)
class PaymentDispatchResult:
    outcome: ActionOutcome
    status: TransactionStatus | None
    reconcile_first: bool
    error_code: str | None = None


class AuthorizedBBPSClient:
    def __init__(
        self,
        partner: AuthorizedBBPSPartner,
        *,
        approvals: ApprovalVerifier,
        duplicates: DuplicatePaymentGuard,
        max_amount_minor: int | None = None,
        call_timeout_seconds: float | None = None,
    ) -> None:
        self._partner = partner
        self._approvals = approvals
        self._duplicates = duplicates
        self._max_amount_minor = max_amount_minor
        self._timeout = call_timeout_seconds

    @property
    def authorization(self) -> PartnerAuthorization:
        return self._partner.authorization

    async def _call(self, awaitable: Awaitable[_T]) -> _T:
        if self._timeout is None:
            return await awaitable
        return await asyncio.wait_for(awaitable, timeout=self._timeout)

    async def fetch_bill(self, request: BillFetchRequest) -> BillSummary:
        require_partner_capability(self._partner.authorization, BBPSCapability.BILL_FETCH)
        try:
            return await self._call(self._partner.fetch_bill(request))
        except TimeoutError:
            raise PartnerTimeoutError("BBPS_BILL_FETCH_TIMEOUT") from None
        except BBPSError:
            raise
        except Exception:
            raise PartnerUnavailableError("BBPS_BILL_FETCH_UNAVAILABLE") from None

    async def initiate_payment(self, request: PaymentRequest) -> PaymentDispatchResult:
        # 1) active partner + capability
        require_partner_capability(self._partner.authorization, BBPSCapability.PAYMENT_INITIATION)
        # 2) request validation (the maximum comes from configuration, never a constant)
        if self._max_amount_minor is None:
            raise BBPSConfigurationError("BBPS_MAX_AMOUNT_NOT_CONFIGURED")
        validate_payment_request(request, max_amount_minor=self._max_amount_minor)
        # 3) approval bound to the exact action fingerprint
        fingerprint = payment_action_fingerprint(request)
        if not await self._approvals.verify(
            approval_reference=request.approval_reference,
            action_fingerprint=fingerprint,
            request=request,
        ):
            raise ApprovalBindingError("BBPS_APPROVAL_NOT_BOUND_TO_ACTION")
        # 4) duplicate / idempotency guard
        if not await self._duplicates.claim(
            idempotency_key=request.idempotency_key, action_fingerprint=fingerprint
        ):
            raise DuplicatePaymentError("BBPS_DUPLICATE_PAYMENT_REQUEST")
        # 5) dispatch
        try:
            status: TransactionStatus = await self._call(self._partner.initiate_payment(request))
        except PartnerRejectedError:
            return PaymentDispatchResult(
                ActionOutcome.FAILED,
                None,
                reconcile_first=False,
                error_code="BBPS_PARTNER_REJECTED",
            )
        except Exception as error:
            code = (
                "BBPS_TIMEOUT_AFTER_DISPATCH"
                if isinstance(error, TimeoutError | PartnerTimeoutError)
                else "BBPS_ERROR_AFTER_DISPATCH"
            )
            # The partner may have received the request: outcome is UNKNOWN, reconcile first.
            return PaymentDispatchResult(
                ActionOutcome.UNKNOWN, None, reconcile_first=True, error_code=code
            )
        # An initiation response is never verification; only reconcile() can verify.
        outcome = bbps_state_to_action_outcome(
            status,
            expected_partner_reference=status.partner_reference,
            expected_amount_minor=request.amount_minor,
            expected_currency=request.currency,
            expected_bill_reference=request.bill_reference,
            retrieved_from_authorized_partner=False,
        )
        return PaymentDispatchResult(
            outcome, status, reconcile_first=outcome is not ActionOutcome.FAILED
        )

    async def reconcile(
        self, partner_reference: str, request: PaymentRequest
    ) -> PaymentDispatchResult:
        """Query the authoritative status; the only path that can return EXTERNALLY_VERIFIED."""
        capabilities = self._partner.authorization.permitted_capabilities
        needed = (
            BBPSCapability.TRANSACTION_STATUS
            if BBPSCapability.TRANSACTION_STATUS in capabilities
            else BBPSCapability.RECONCILIATION
        )
        require_partner_capability(self._partner.authorization, needed)
        try:
            status: TransactionStatus = await self._call(
                self._partner.get_transaction_status(partner_reference)
            )
        except Exception:
            return PaymentDispatchResult(
                ActionOutcome.UNKNOWN,
                None,
                reconcile_first=True,
                error_code="BBPS_STATUS_UNAVAILABLE",
            )
        outcome = bbps_state_to_action_outcome(
            status,
            expected_partner_reference=partner_reference,
            expected_amount_minor=request.amount_minor,
            expected_currency=request.currency,
            expected_bill_reference=request.bill_reference,
            retrieved_from_authorized_partner=True,
        )
        return PaymentDispatchResult(
            outcome,
            status,
            reconcile_first=outcome
            not in {ActionOutcome.EXTERNALLY_VERIFIED, ActionOutcome.FAILED},
        )


@dataclass(frozen=True, slots=True)
class BillTaskResult:
    summary: BillSummary | None
    fallback: BBPSFallbackDecision | None


async def fetch_bill_or_fallback(
    client: AuthorizedBBPSClient | None, request: BillFetchRequest
) -> BillTaskResult:
    """Bill-task flow that never raises and never blocks the rest of the pipeline (MVP, I10).

    No partner configured, an inactive/under-scoped partner, or any partner failure returns a
    permitted fallback decision. The amount and due date are never guessed.
    """
    if client is None:
        return BillTaskResult(
            None, decide_bbps_fallback(partner=None, operation=BBPSOperation.BILL_FETCH)
        )
    try:
        return BillTaskResult(await client.fetch_bill(request), None)
    except PartnerCapabilityError:
        decision = decide_bbps_fallback(
            partner=client.authorization, operation=BBPSOperation.BILL_FETCH
        )
    except Exception:
        decision = decide_bbps_fallback(
            partner=client.authorization,
            operation=BBPSOperation.BILL_FETCH,
            bill_fetch_failed=True,
        )
    return BillTaskResult(None, decision)
