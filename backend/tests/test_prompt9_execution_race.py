"""Prompt 9 regressions: concurrent claims must not consume another execution's approval."""

import asyncio

import pytest

from app.aasf.contracts import (
    ApprovalEvidence,
    AuthorizationDecision,
    AuthorizationRequest,
    DecisionStatus,
    RiskAssessment,
    RiskLevel,
    SideEffect,
)
from app.aasf.integrations import AASFExecutionGateway


class Ledger:
    def __init__(self, claim=True):
        self.claim = claim
        self.events = []

    async def claim_execution(self, **_):
        self.events.append("claim")
        return self.claim

    async def finish_execution(self, **kwargs):
        self.events.append(("finish", kwargs["completed"]))


class Approvals:
    def __init__(self, consume=True):
        self.consume_result = consume
        self.events = []

    async def consume(self, **_):
        self.events.append("consume")
        return self.consume_result


class Actions:
    def __init__(self):
        self.events = []

    async def record(self, record):
        self.events.append("record")
        return "action-1"

    async def move(self, _user, _action, old, new):
        self.events.append((old, new))


class Executor:
    def __init__(self):
        self.calls = 0

    async def execute(self, _request):
        self.calls += 1
        return "sent"


class FixedGateway(AASFExecutionGateway):
    def __init__(self, ledger, approvals, actions, request):
        super().__init__(None, ledger, None, approvals, None, actions=actions)
        self.request = request

    async def _evaluate(self, _request):
        decision = AuthorizationDecision(
            DecisionStatus.PERMIT,
            True,
            "permitted",
            RiskAssessment(RiskLevel.HIGH, (), (SideEffect.EXTERNAL,), ()),
            "fingerprint",
        )
        return decision, self.request


def request():
    return AuthorizationRequest(
        authenticated_user_id="00000000-0000-0000-0000-000000000001",
        resource_owner_id="00000000-0000-0000-0000-000000000001",
        original_user_instruction="Perform the approved operation",
        authorization_scope=("final_booking",),
        wore_run_id="run-1",
        execution_step_id="step-1",
        action="final_booking",
        target="https://travel.example",
        parameters={"reference": "R1"},
        approval=ApprovalEvidence(approval_id="approval-1"),
    )


def test_losing_concurrent_claim_does_not_consume_approval():
    async def scenario():
        ledger, approvals, actions, executor = (
            Ledger(claim=False),
            Approvals(),
            Actions(),
            Executor(),
        )
        gateway = FixedGateway(ledger, approvals, actions, request())
        with pytest.raises(PermissionError, match="already claimed"):
            await gateway.execute(request(), executor)
        assert ledger.events == ["claim"]
        assert approvals.events == []
        assert executor.calls == 0
        assert actions.events == ["record", ("INTENDED", "FAILED")]

    asyncio.run(scenario())


def test_revoked_approval_after_claim_fails_closed_before_external_send():
    async def scenario():
        ledger, approvals, actions, executor = (
            Ledger(),
            Approvals(consume=False),
            Actions(),
            Executor(),
        )
        gateway = FixedGateway(ledger, approvals, actions, request())
        with pytest.raises(PermissionError, match="already used, revoked or expired"):
            await gateway.execute(request(), executor)
        assert ledger.events == ["claim", ("finish", False)]
        assert approvals.events == ["consume"]
        assert executor.calls == 0
        assert actions.events == ["record", ("INTENDED", "FAILED")]

    asyncio.run(scenario())
