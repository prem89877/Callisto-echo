import asyncio

import pytest

from app.aasf.contracts import (
    ApprovalEvidence,
    AuthorizationRequest,
    DecisionStatus,
    SecuritySignals,
)
from app.aasf.integrations import AASFExecutionGateway, AISLSignals, IntegrationUnavailable


class FakeAISL:
    def __init__(self, signals=None):
        self.signals = signals or AISLSignals()

    async def inspect(self, **_):
        return self.signals


class FakeLedger:
    def __init__(self, state="NEW"):
        self.state = state
        self.decisions = []

    async def state_for(self, **_):
        return self.state

    async def claim_execution(self, **_):
        if self.state != "AUTHORIZED":
            return False
        self.state = "EXECUTING"
        return True

    async def finish_execution(self, **kwargs):
        self.state = "COMPLETED" if kwargs["completed"] else "UNKNOWN_OUTCOME"

    async def record_decision(self, **kwargs):
        self.decisions.append(kwargs["decision"])
        if kwargs["decision"] == "PERMIT":
            self.state = "AUTHORIZED"


class FakeSessions:
    async def state_for(self, **_):
        return "ACTIVE"


class FakeApprovals:
    async def approval_for(self, **_):
        return ApprovalEvidence()


class FakeContext:
    async def context_for(self, **_):
        return (
            "Check public fares",
            ("public_search", "final_booking"),
            "flight_hotel_train",
            {"route": "PNQ-DEL"},
        )


class FakeExecutor:
    def __init__(self):
        self.calls = 0

    async def execute(self, _request):
        self.calls += 1
        return "executed"


def make_request(**changes):
    values = dict(
        authenticated_user_id="u1",
        resource_owner_id="u1",
        original_user_instruction="Check public fares",
        authorization_scope=("public_search",),
        wore_run_id="run1",
        execution_step_id="step1",
        action="public_search",
        target="https://airline.example",
        parameters={"route": "PNQ-DEL"},
        session_state="ACTIVE",
    )
    values.update(changes)
    return AuthorizationRequest(**values)


def test_gateway_permits_only_after_trusted_evidence_and_pdp() -> None:
    async def scenario() -> None:
        ledger, executor = FakeLedger(), FakeExecutor()
        gateway = AASFExecutionGateway(
            FakeAISL(), ledger, FakeSessions(), FakeApprovals(), FakeContext()
        )
        assert await gateway.execute(make_request(), executor) == "executed"
        assert executor.calls == 1 and ledger.decisions == ["PERMIT"]

    asyncio.run(scenario())


def test_aisl_injection_blocks_executor() -> None:
    async def scenario() -> None:
        executor = FakeExecutor()
        gateway = AASFExecutionGateway(
            FakeAISL(AISLSignals(prompt_injection=True)),
            FakeLedger(),
            FakeSessions(),
            FakeApprovals(),
            FakeContext(),
        )
        with pytest.raises(PermissionError):
            await gateway.execute(make_request(), executor)
        assert executor.calls == 0

    asyncio.run(scenario())


def test_missing_trusted_integration_fails_closed() -> None:
    async def scenario() -> None:
        gateway = AASFExecutionGateway(
            None, FakeLedger(), FakeSessions(), FakeApprovals(), FakeContext()
        )
        with pytest.raises(IntegrationUnavailable):
            await gateway.authorize_for_execution(make_request())

    asyncio.run(scenario())


def test_flow_specific_approval_boundary_reaches_pdp() -> None:
    async def scenario() -> None:
        executor = FakeExecutor()
        gateway = AASFExecutionGateway(
            FakeAISL(), FakeLedger(), FakeSessions(), FakeApprovals(), FakeContext()
        )
        req = make_request(
            action="final_booking",
            authorization_scope=("final_booking",),
            flow="flight_hotel_train",
        )
        with pytest.raises(PermissionError):
            await gateway.execute(req, executor)
        assert executor.calls == 0

    asyncio.run(scenario())


def test_gateway_uses_persisted_user_scope_not_worker_claims() -> None:
    async def scenario() -> None:
        executor = FakeExecutor()
        gateway = AASFExecutionGateway(
            FakeAISL(), FakeLedger(), FakeSessions(), FakeApprovals(), FakeContext()
        )
        req = make_request(
            action="payment_execution",
            authorization_scope=("payment_execution",),
            original_user_instruction="Pay this invoice",
            requester_type="llm",
        )
        with pytest.raises(PermissionError):
            await gateway.execute(req, executor)
        assert executor.calls == 0

    asyncio.run(scenario())


def test_gateway_rejects_missing_user_grant() -> None:
    async def scenario() -> None:
        class NoGrant(FakeContext):
            async def context_for(self, **_):
                return None

        executor = FakeExecutor()
        gateway = AASFExecutionGateway(
            FakeAISL(), FakeLedger(), FakeSessions(), FakeApprovals(), NoGrant()
        )
        with pytest.raises(PermissionError):
            await gateway.execute(make_request(), executor)
        assert executor.calls == 0

    asyncio.run(scenario())


def test_public_decision_contract_rejects_client_supplied_identity_and_scope():
    from pydantic import ValidationError

    from app.schemas.aasf import AASFDecisionRequest

    with pytest.raises(ValidationError):
        AASFDecisionRequest(
            wore_run_id="r",
            execution_step_id="s",
            action="public_search",
            target="site.example",
            authenticated_user_id="attacker",
            authorization_scope=["payment_execution"],
        )


def test_gateway_rejects_incomplete_identity_without_touching_providers():
    gateway = AASFExecutionGateway(
        FakeAISL(), FakeLedger(), FakeSessions(), FakeApprovals(), FakeContext()
    )
    decision = asyncio.run(
        gateway.authorize_for_execution(make_request(authenticated_user_id=None))
    )
    assert decision.status is DecisionStatus.REQUIRE_AUTHENTICATION


def test_grant_pins_only_critical_parameters_across_multi_action_scope():
    from app.aasf.approvals import critical_parameters_changed

    assert not critical_parameters_changed({"route": "PNQ-DEL", "query": "x"}, {"route": "PNQ-DEL"})
    assert critical_parameters_changed({"route": "PNQ-BOM"}, {"route": "PNQ-DEL"})
    assert critical_parameters_changed({}, {"route": "PNQ-DEL"})
    assert not critical_parameters_changed({"anything": 1}, {})


def test_pep_security_signals_are_not_overwritten_by_fresh_gateway_scan():
    async def scenario() -> None:
        ledger = FakeLedger()
        gateway = AASFExecutionGateway(
            FakeAISL(), ledger, FakeSessions(), FakeApprovals(), FakeContext()
        )
        req = make_request(
            security_signals=SecuritySignals(
                malicious_content=True,
                signal_ids=("pep-finding-1",),
                threat_categories=("prompt_injection",),
                taint_labels=("UNTRUSTED",),
                aisl_risk_level="HIGH",
            ),
            declared_tool_risk="HIGH",
        )
        decision = await gateway.authorize_for_execution(req)
        assert decision.status is DecisionStatus.REJECT
        assert ledger.decisions == ["REJECT"]

    asyncio.run(scenario())


def test_security_signal_merge_never_lowers_risk_or_classification():
    from app.aasf.integrations import merge_security_signals

    merged = merge_security_signals(
        SecuritySignals(
            aisl_risk_level="CRITICAL", data_classification="SECRET", source_provenance="source-a"
        ),
        SecuritySignals(
            aisl_risk_level="LOW", data_classification="PUBLIC", source_provenance="source-a"
        ),
    )
    assert merged.aisl_risk_level == "CRITICAL"
    assert merged.data_classification == "SECRET"
    assert merged.source_provenance == "source-a"


def test_conflicting_provenance_is_not_forwarded_as_verified():
    from app.aasf.integrations import merge_security_signals

    merged = merge_security_signals(
        SecuritySignals(source_provenance="source-a"),
        SecuritySignals(source_provenance="source-b"),
    )
    assert merged.source_provenance is None


def test_prompt6_pep_calls_trusted_aasf_gateway_end_to_end():
    from pathlib import Path

    from app.aisl.policy_enforcement import (
        AASFExecutionGatewayClient,
        AISLPolicyEnforcementPoint,
        ExecutionContext,
    )
    from app.aisl.policy_evaluator import SecurityRuleEvaluator
    from app.aisl.types import (
        AISLInspectionResult,
        AISLOutcome,
        ProvenanceMetadata,
        TaintLevel,
        TaintMetadata,
    )

    class Audit:
        async def append(self, _record):
            return None

    async def scenario() -> None:
        gateway = AASFExecutionGateway(
            FakeAISL(), FakeLedger(), FakeSessions(), FakeApprovals(), FakeContext()
        )
        point = AISLPolicyEnforcementPoint(
            aasf=AASFExecutionGatewayClient(gateway),
            evaluator=SecurityRuleEvaluator(
                policy_path=(
                    Path(__file__).parents[1]
                    / "app"
                    / "aisl"
                    / "policies"
                    / "prompt6_security_rules_v1.toml"
                )
            ),
            audit_sink=Audit(),
            context_hash_key=b"test-only-context-hash-key-32-bytes-minimum",
        )
        req = make_request()
        inspection = AISLInspectionResult(
            outcome=AISLOutcome.ALLOW,
            taint=TaintMetadata((TaintLevel.SANITIZED,), ("neia-source-1",)),
            provenance=ProvenanceMetadata(source_id="neia-source-1", trust_status="VERIFIED"),
            policy_version="test-v1",
            reason_code="clean",
        )
        result = await point.authorize_for_execution(
            request=req,
            inspection=inspection,
            context=ExecutionContext("u1", "https://airline.example", "public_search"),
        )
        assert result.permitted_for_execution is True
        assert result.aasf_decision.status is DecisionStatus.PERMIT

    asyncio.run(scenario())
