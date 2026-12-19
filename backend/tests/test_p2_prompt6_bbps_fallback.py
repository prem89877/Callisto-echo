"""Fix 6 + Prompt 6 section 5.11: BBPS contracts, guard order, fallback (mocked adapter only)."""

from __future__ import annotations

import asyncio

import pytest

from app.aasf.approvals import HUMAN_APPROVAL_ACTIONS
from app.bbps import contracts as c
from app.bbps import guard as g
from app.bbps.fallback import BBPSFallbackCode, BBPSOperation, decide_bbps_fallback
from app.cims.razorpay_contract import STATES as RAZORPAY_STATES
from app.reliability.outcomes import ActionOutcome

pytestmark = pytest.mark.p2_case(
    suite="bbps_fallback",
    requirement_id="P6-FIX6-5.11",
    fixture_version="1",
    provider_validation="MOCKED",
)
Cap = c.BBPSCapability
ALL = frozenset({Cap.BILL_FETCH, Cap.PAYMENT_INITIATION, Cap.TRANSACTION_STATUS})


def auth(active=True, caps=ALL):
    return c.PartnerAuthorization("partner-1", "authz-ref-1", frozenset(caps), active)


class FakePartner:
    def __init__(self, authorization, behaviour="success"):
        self.authorization = authorization
        self.behaviour = behaviour
        self.payment_calls = 0
        self.status_calls = 0

    async def fetch_bill(self, request):
        if self.behaviour == "fetch_error":
            raise RuntimeError("down")
        raise NotImplementedError

    async def initiate_payment(self, request):
        self.payment_calls += 1
        if self.behaviour == "timeout":
            raise TimeoutError()
        if self.behaviour == "rejected":
            raise c.PartnerRejectedError("no")
        return c.TransactionStatus("p-1", "pending", None)

    async def get_transaction_status(self, ref):
        self.status_calls += 1
        if self.behaviour == "status_down":
            raise RuntimeError("down")
        return c.TransactionStatus(ref, "success", "prov-1", self.amount, "INR", "bill-1")

    amount = 1000


class Approvals:
    def __init__(self, ok=True, order=None):
        self.ok, self.order, self.seen = ok, order if order is not None else [], []

    async def verify(self, *, approval_reference, action_fingerprint, request):
        self.order.append("approval")
        self.seen.append(action_fingerprint)
        return self.ok


class Dupes:
    def __init__(self, order=None):
        self.keys, self.order = set(), order if order is not None else []

    async def claim(self, *, idempotency_key, action_fingerprint):
        self.order.append("dupes")
        if idempotency_key in self.keys:
            return False
        self.keys.add(idempotency_key)
        return True


def request(amount=1000, key="idem-1"):
    return c.PaymentRequest("bill-1", amount, "INR", key, "appr-1")


def client(partner, approvals=None, dupes=None, max_amount=100000):
    return g.AuthorizedBBPSClient(
        partner,
        approvals=approvals or Approvals(),
        duplicates=dupes or Dupes(),
        max_amount_minor=max_amount,
    )


def run(coro):
    return asyncio.run(coro)


def test_approval_action_is_an_existing_aasf_action():
    assert g.BBPS_APPROVAL_ACTION in HUMAN_APPROVAL_ACTIONS


def test_state_mapping_uses_only_known_vocabularies():
    for names in c.BBPS_TO_RAZORPAY_STATE_NAMES.values():
        assert set(names) <= set(RAZORPAY_STATES)


def test_success_for_wrong_transaction_is_not_verified():
    kw = dict(
        expected_partner_reference="p1",
        expected_amount_minor=1000,
        expected_currency="INR",
        expected_bill_reference="bill-1",
        retrieved_from_authorized_partner=True,
    )
    ok = c.TransactionStatus("p1", "success", "r", 1000, "INR", "bill-1")
    assert c.payment_result_is_verified(ok, **kw)
    for changed in (
        c.TransactionStatus("p2", "success", "r", 1000, "INR", "bill-1"),
        c.TransactionStatus("p1", "success", "r", 999, "INR", "bill-1"),
        c.TransactionStatus("p1", "success", "r", 1000, "INR", "bill-2"),
        c.TransactionStatus("p1", "success", "r"),
    ):
        assert not c.payment_result_is_verified(changed, **kw)
    not_retrieved = {**kw, "retrieved_from_authorized_partner": False}
    assert not c.payment_result_is_verified(ok, **not_retrieved)


def test_unrecognised_state_maps_to_unknown():
    st = c.TransactionStatus("p1", "pending", None)
    object.__setattr__(st, "state", "settled")
    out = c.bbps_state_to_action_outcome(
        st,
        expected_partner_reference="p1",
        expected_amount_minor=1,
        expected_currency="INR",
        expected_bill_reference="b",
    )
    assert out is ActionOutcome.UNKNOWN


def test_max_amount_comes_from_configuration():
    with pytest.raises(ValueError):
        c.validate_payment_request(request(500), max_amount_minor=100)
    c.validate_payment_request(request(500), max_amount_minor=500)
    partner = FakePartner(auth())
    no_limit = g.AuthorizedBBPSClient(partner, approvals=Approvals(), duplicates=Dupes())
    with pytest.raises(g.BBPSConfigurationError):
        run(no_limit.initiate_payment(request()))
    assert partner.payment_calls == 0


def test_call_order_is_exact_and_partner_called_once():
    order = []
    partner = FakePartner(auth())
    cl = client(partner, Approvals(order=order), Dupes(order=order))
    result = run(cl.initiate_payment(request()))
    assert order == ["approval", "dupes"] and partner.payment_calls == 1
    assert result.outcome is ActionOutcome.ACKNOWLEDGED and result.reconcile_first


@pytest.mark.parametrize("partner_auth", [auth(active=False), auth(caps={Cap.BILL_FETCH})])
def test_inactive_or_missing_capability_blocks_before_anything(partner_auth):
    order = []
    partner = FakePartner(partner_auth)
    cl = client(partner, Approvals(order=order), Dupes(order=order))
    with pytest.raises(c.PartnerCapabilityError):
        run(cl.initiate_payment(request()))
    assert order == [] and partner.payment_calls == 0


def test_approval_fingerprint_change_blocks_dispatch():
    first = g.payment_action_fingerprint(request(1000))
    assert first != g.payment_action_fingerprint(request(1001))
    partner = FakePartner(auth())
    cl = client(partner, Approvals(ok=False))
    with pytest.raises(g.ApprovalBindingError):
        run(cl.initiate_payment(request()))
    assert partner.payment_calls == 0


def test_duplicate_request_does_not_call_partner_twice():
    partner = FakePartner(auth())
    dupes = Dupes()
    cl = client(partner, dupes=dupes)
    run(cl.initiate_payment(request()))
    with pytest.raises(g.DuplicatePaymentError):
        run(cl.initiate_payment(request()))
    assert partner.payment_calls == 1


def test_timeout_after_dispatch_is_unknown_and_never_blindly_retried():
    partner = FakePartner(auth(), behaviour="timeout")
    cl = client(partner)
    result = run(cl.initiate_payment(request()))
    assert result.outcome is ActionOutcome.UNKNOWN and result.reconcile_first
    with pytest.raises(g.DuplicatePaymentError):
        run(cl.initiate_payment(request()))
    assert partner.payment_calls == 1


def test_partner_rejection_is_confirmed_failure():
    result = run(client(FakePartner(auth(), behaviour="rejected")).initiate_payment(request()))
    assert result.outcome is ActionOutcome.FAILED and not result.reconcile_first


def test_only_reconcile_can_verify_and_status_failure_stays_unknown():
    partner = FakePartner(auth())
    cl = client(partner)
    verified = run(cl.reconcile("p-1", request()))
    assert verified.outcome is ActionOutcome.EXTERNALLY_VERIFIED
    wrong = run(client(FakePartner(auth())).reconcile("p-1", request(999)))
    assert wrong.outcome is ActionOutcome.UNKNOWN
    down = run(client(FakePartner(auth(), behaviour="status_down")).reconcile("p-1", request()))
    assert down.outcome is ActionOutcome.UNKNOWN and down.reconcile_first


def test_unverified_result_never_allows_success_message():
    for outcome in (
        ActionOutcome.DISPATCHED,
        ActionOutcome.ACKNOWLEDGED,
        ActionOutcome.UNKNOWN,
        ActionOutcome.FAILED,
        ActionOutcome.PARTIALLY_COMPLETED,
    ):
        d = decide_bbps_fallback(
            partner=auth(), operation=BBPSOperation.PAYMENT, payment_outcome=outcome
        )
        assert d.may_report_payment_success is False and d.second_payment_allowed is False
    ok = decide_bbps_fallback(
        partner=auth(),
        operation=BBPSOperation.PAYMENT,
        payment_outcome=ActionOutcome.EXTERNALLY_VERIFIED,
    )
    assert ok.may_report_payment_success is True


@pytest.mark.parametrize(
    "kwargs,code",
    [
        (
            {"partner": None, "operation": BBPSOperation.PAYMENT},
            BBPSFallbackCode.NO_PARTNER_CONFIGURED,
        ),
        (
            {"partner": auth(active=False), "operation": BBPSOperation.PAYMENT},
            BBPSFallbackCode.PARTNER_INACTIVE,
        ),
        (
            {"partner": auth(caps={Cap.BILL_FETCH}), "operation": BBPSOperation.PAYMENT},
            BBPSFallbackCode.CAPABILITY_MISSING,
        ),
        (
            {"partner": auth(), "operation": BBPSOperation.BILL_FETCH, "bill_fetch_failed": True},
            BBPSFallbackCode.BILL_FETCH_FAILED,
        ),
        (
            {
                "partner": auth(),
                "operation": BBPSOperation.PAYMENT,
                "payment_outcome": ActionOutcome.ACKNOWLEDGED,
            },
            BBPSFallbackCode.PAYMENT_INITIATED_STATUS_UNAVAILABLE,
        ),
        (
            {
                "partner": auth(),
                "operation": BBPSOperation.PAYMENT,
                "payment_outcome": ActionOutcome.UNKNOWN,
            },
            BBPSFallbackCode.PAYMENT_UNKNOWN,
        ),
        (
            {
                "partner": auth(),
                "operation": BBPSOperation.PAYMENT,
                "payment_outcome": ActionOutcome.FAILED,
            },
            BBPSFallbackCode.PARTNER_CONFIRMED_FAILURE,
        ),
        (
            {
                "partner": auth(),
                "operation": BBPSOperation.PAYMENT,
                "manual_payment_chosen": True,
                "user_proof_supplied": True,
            },
            BBPSFallbackCode.MANUAL_FALLBACK,
        ),
        (
            {"partner": auth(caps=ALL | {Cap.REFUND}), "operation": BBPSOperation.REFUND},
            BBPSFallbackCode.REFUND_COMPLAINT_NOT_AUTHORIZED,
        ),
        (
            {
                "partner": auth(caps=ALL | {Cap.REFUND}),
                "operation": BBPSOperation.REFUND,
                "refund_complaint_separately_authorized": True,
            },
            BBPSFallbackCode.REFUND_COMPLAINT_AUTHORIZED,
        ),
        (
            {"partner": auth(), "operation": BBPSOperation.REFUND},
            BBPSFallbackCode.REFUND_COMPLAINT_NOT_AUTHORIZED,
        ),
    ],
)
def test_fallback_cases(kwargs, code):
    d = decide_bbps_fallback(**kwargs)
    assert d.code is code and d.limitation_text_key == f"bbps.limitation.{code.value}"
    assert not d.may_guess_amount_or_due_date and not d.may_claim_refund
    assert not d.provider_verified and not d.blocks_rest_of_task


def test_manual_proof_is_labelled_user_provided_never_provider_verified():
    d = decide_bbps_fallback(
        partner=None, operation=BBPSOperation.PAYMENT, user_proof_supplied=True
    )
    assert d.user_proof_label == "USER_PROVIDED" and d.provider_verified is False


def test_unknown_payment_requires_reconcile_before_retry():
    d = decide_bbps_fallback(
        partner=auth(), operation=BBPSOperation.PAYMENT, payment_outcome=ActionOutcome.UNKNOWN
    )
    assert d.reconcile_before_any_retry and d.schedule_reconciliation


def test_mvp_independence_without_partner_never_raises_or_blocks():
    req = c.BillFetchRequest("biller-1", "consumer-token-1", "idem-fetch-1")
    result = run(g.fetch_bill_or_fallback(None, req))
    assert result.summary is None
    assert result.fallback.code is BBPSFallbackCode.NO_PARTNER_CONFIGURED
    assert result.fallback.direct_to_official_channel and not result.fallback.blocks_rest_of_task
    failing = client(FakePartner(auth(), behaviour="fetch_error"))
    again = run(g.fetch_bill_or_fallback(failing, req))
    assert again.fallback.code is BBPSFallbackCode.BILL_FETCH_FAILED
    inactive = run(g.fetch_bill_or_fallback(client(FakePartner(auth(active=False))), req))
    assert inactive.fallback.code is BBPSFallbackCode.PARTNER_INACTIVE
