"""Ledger and payment rules with an in-memory store (database indexes are not exercised)."""

import asyncio
import hashlib
import hmac

from app.cims.razorpay_contract import accept_event, next_state, payment_mismatches, verify_webhook
from app.ledger.core import ActionLedger, DuplicateAction, Outcome, build_record


class Store:
    def __init__(self):
        self.rows = {}

    async def create(self, record):
        key = ("user_id", "provider", "action_type", "parameter_hash")
        if any(
            r["state"] != "FAILED" and all(r[k] == record[k] for k in key)
            for r in self.rows.values()
        ):
            raise DuplicateAction("duplicate")
        action_id = str(len(self.rows))
        self.rows[action_id] = dict(record)
        return action_id

    async def get(self, user_id, action_id):
        return self.rows.get(action_id)

    async def move(self, user_id, action_id, old, new, **values):
        if self.rows[action_id]["state"] != old:
            return False
        self.rows[action_id].update(values, state=new)
        return True


class Verify:
    def __init__(self, state):
        self.state = state

    async def verify(self, record):
        if self.state == "TIMEOUT":
            raise TimeoutError
        return Outcome(self.state, "ref-1")


def make(**changes):
    values = dict(
        user_id="u",
        run_id="r",
        step_id="s",
        action="final_booking",
        target="https://x.example/a",
        parameters={"amount": 1},
        parameter_hash="h",
        approval_ref="a",
        intent="book",
    )
    return build_record(**{**values, **changes})


def refused(call, error=PermissionError):
    try:
        asyncio.run(call())
    except error:
        return True
    return False


def test_record_duplicate_and_linkage():
    store = Store()
    ledger = ActionLedger(store, Verify("CONFIRMED"))
    asyncio.run(ledger.record(make()))
    row = store.rows["0"]
    assert (row["state"], row["run_id"], row["step_id"], row["provider"]) == (
        "INTENDED",
        "r",
        "s",
        "x.example",
    )
    assert refused(lambda: ledger.record(make()), DuplicateAction)


def test_outcomes_after_restart_and_no_blind_retry():
    for answer, expected in (("CONFIRMED",) * 2, ("FAILED",) * 2, ("TIMEOUT", "UNKNOWN")):
        store = Store()
        ledger = ActionLedger(store, Verify(answer))

        async def flow(ledger=ledger, store=store, answer=answer):
            action_id = await ledger.record(make())
            await ledger.move("u", action_id, "INTENDED", "SENT")
            return await ActionLedger(store, Verify(answer)).reconcile("u", action_id)

        assert asyncio.run(flow()) == expected
        # only a verified FAILED action may be recorded again
        assert refused(lambda ledger=ledger: ledger.record(make())) is (expected != "FAILED")


def test_illegal_transition_secrets_and_missing_verifier():
    ledger = ActionLedger(Store(), Verify("CONFIRMED"))
    assert refused(lambda: ledger.move("u", "0", "INTENDED", "CONFIRMED"))
    assert refused(lambda: ActionLedger(Store(), None).record(make()))
    for key in ("upi_pin", "cvv", "payment_otp"):
        try:
            make(parameters={key: "1"})
        except PermissionError:
            continue
        raise AssertionError(key)
    assert make(parameters={"shipping_address": "x"})


def test_gateway_records_before_sending_and_stops_at_payment():
    from app.aasf.approvals import parameter_fingerprint
    from app.aasf.contracts import ApprovalEvidence
    from app.aasf.integrations import AASFExecutionGateway
    from tests.test_aasf_integrations import FakeAISL, FakeLedger, FakeSessions, make_request

    class Context:
        async def context_for(self, **_):
            return "book", ("final_booking", "payment_execution"), None, {}

    class Approved:
        async def approval_for(self, **kw):
            return ApprovalEvidence(
                approved_by_user_id="u1",
                approved_at_epoch=0,
                expires_at_epoch=9e12,
                parameter_fingerprint=parameter_fingerprint(
                    kw["action"], kw["target"], kw["parameters"]
                ),
            )

    store = Store()

    class Executor:
        calls = 0

        async def execute(self, _):
            self.calls += 1
            assert store.rows["0"]["state"] == "SENT"
            raise TimeoutError

    executor = Executor()

    def run(action):
        gateway = AASFExecutionGateway(
            FakeAISL(),
            FakeLedger(),
            FakeSessions(),
            Approved(),
            Context(),
            actions=ActionLedger(store, Verify("TIMEOUT")),
        )
        return gateway.execute(make_request(action=action), executor)

    assert refused(lambda: run("payment_execution")) and executor.calls == 0
    assert refused(lambda: run("final_booking"), TimeoutError)
    assert store.rows["0"]["state"] == "UNKNOWN"
    assert refused(lambda: run("final_booking")) and executor.calls == 1


def test_payment_contract():
    body = b'{"a":1}'
    good = hmac.new(b"s", body, hashlib.sha256).hexdigest()
    assert verify_webhook(body, good, "s")
    assert not verify_webhook(body + b" ", good, "s") and not verify_webhook(body, good, "")
    seen: set[str] = set()
    assert accept_event("e1", seen) and not accept_event("e1", seen)
    assert next_state("PENDING", "captured") == "SUCCESSFUL"
    assert next_state("SUCCESSFUL", "failed") == "SUCCESSFUL"
    approved = dict(amount=2000, currency="INR", beneficiary="m1", reference="t1")
    assert payment_mismatches(approved, approved) == []
    assert payment_mismatches(approved, {**approved, "amount": 2500, "beneficiary": "m2"}) == [
        "amount",
        "beneficiary",
    ]
