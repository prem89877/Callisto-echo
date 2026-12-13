"""Signed approval, standing approval and guardrail rules (pure; no database)."""

import asyncio

from app.aasf.approvals import approval_valid, parameter_fingerprint, standing_eligible
from app.aasf.contracts import ApprovalEvidence
from app.aasf.signing import rejection_reason, sign, standing_matches, targets_own_ui

KEY = "k" * 32
CALL = dict(
    user_id="u1",
    run_id="r1",
    step_id="s1",
    action="payment_execution",
    target="https://shop.example",
    parameters={"amount": 2000, "currency": "INR", "account": "a1"},
)


def record(**changes):
    data = {k: v for k, v in CALL.items()}
    data.update(
        id="x",
        nonce="n",
        issued_at=100,
        expires_at=200,
        status="APPROVED",
        parameter_fingerprint=parameter_fingerprint(
            CALL["action"], CALL["target"], CALL["parameters"]
        ),
    )
    data["signature"] = sign(data, KEY)
    data.update(changes)
    return data


def check(rec=None, now=150, **changes):
    return rejection_reason(rec or record(), key=KEY, now=now, **{**CALL, **changes})


def test_valid_and_lifecycle_rejections():
    assert check() is None
    assert check(now=200) == "expired"
    assert check(record(status="PENDING")) == "not_approved"
    assert check(record(status="CONSUMED")) == "nonce_reused"
    assert check(record(status="SUPERSEDED")) == "superseded"
    assert check(record(signature="0" * 64)) == "invalid_signature"
    assert check(record(expires_at=999)) == "invalid_signature"


def test_any_changed_binding_is_rejected():
    for name in ("user_id", "run_id", "step_id", "action", "target"):
        assert check(**{name: "other"}) == f"wrong_{name}"
    for change in ({"amount": 2500}, {"account": "a2"}):
        assert check(parameters={**CALL["parameters"], **change}) == "parameters_changed"


RULE = dict(
    user_id="u1",
    actions=["temporary_hold"],
    target="t",
    account="a1",
    max_amount=500,
    currency="INR",
    max_uses=2,
    used_count=0,
    revoked=False,
    expires_at=200,
)


def matches(rule=None, **changes):
    call = dict(
        user_id="u1",
        action="temporary_hold",
        target="t",
        now=150,
        parameters={"account": "a1", "amount": 400, "currency": "INR"},
    )
    return standing_matches({**RULE, **(rule or {})}, **{**call, **changes})


def test_standing_scope_expiry_revocation_limits():
    assert matches()
    assert not matches(now=200)
    assert not matches({"revoked": True})
    assert not matches({"used_count": 2})
    assert not matches(user_id="u2")
    assert not matches(target="other")
    assert not matches(action="cart_build")
    for change in ({"account": "a2"}, {"amount": 501}, {"currency": "USD"}, {"amount": "1"}):
        assert not matches(parameters={"account": "a1", "amount": 400, "currency": "INR", **change})


def test_standing_never_covers_high_risk():
    evidence = ApprovalEvidence(
        standing_approval=True, standing_scope=("payment_execution",), standing_expires_at_epoch=200
    )
    assert not standing_eligible("payment_execution") and not standing_eligible("unknown_action")
    assert not approval_valid(
        evidence, user_id="u1", fingerprint="f", now=150, action="payment_execution"
    )


def test_agent_cannot_target_own_approval_ui():
    own = ["http://localhost:3000"]
    assert targets_own_ui("http://127.0.0.1:3000/approvals/1", own)
    assert targets_own_ui("localhost./approve", own)
    assert not targets_own_ui("https://shop.example", own)


def test_llm_cannot_self_authorize_and_used_approval_never_executes():
    from app.aasf.integrations import AASFExecutionGateway
    from tests.test_aasf_integrations import (
        FakeAISL,
        FakeContext,
        FakeExecutor,
        FakeLedger,
        FakeSessions,
        make_request,
    )

    request = make_request(
        action="final_booking",
        requester_type="user",
        approval=ApprovalEvidence(approved_by_user_id="u1"),
    )

    class Used:
        async def approval_for(self, **kw):
            fp = parameter_fingerprint(kw["action"], kw["target"], kw["parameters"])
            return ApprovalEvidence(
                approved_by_user_id="u1",
                approved_at_epoch=0,
                expires_at_epoch=9e12,
                parameter_fingerprint=fp,
                approval_id="a",
            )

        async def consume(self, **_):
            return False

    class Empty:
        async def approval_for(self, **_):
            return ApprovalEvidence()

    async def scenario():
        for store in (Empty(), Used()):
            executor = FakeExecutor()
            gateway = AASFExecutionGateway(
                FakeAISL(), FakeLedger(), FakeSessions(), store, FakeContext()
            )
            try:
                await gateway.execute(request, executor)
            except PermissionError:
                pass
            else:
                raise AssertionError("executed without valid approval")
            assert executor.calls == 0

    asyncio.run(scenario())
