import asyncio
from pathlib import Path

from app.aasf.contracts import (
    AuthorizationDecision,
    AuthorizationRequest,
    DecisionStatus,
    RiskAssessment,
    RiskLevel,
)
from app.aasf.pdp import authorize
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

POLICY = Path(__file__).parents[1] / "app" / "aisl" / "policies" / "prompt6_security_rules_v1.toml"


class Audit:
    def __init__(self):
        self.records = []

    async def append(self, record):
        self.records.append(record)


class FakeAASF:
    def __init__(self, decision=None, error=None):
        self.decision, self.error, self.calls, self.requests = decision, error, 0, []

    async def authorize(self, request):
        self.calls += 1
        self.requests.append(request)
        if self.error:
            raise self.error
        return self.decision


def clean_inspection():
    return AISLInspectionResult(
        outcome=AISLOutcome.ALLOW,
        taint=TaintMetadata((TaintLevel.SANITIZED,), ("source-1",)),
        provenance=ProvenanceMetadata(source_id="source-1", trust_status="VERIFIED"),
        policy_version="test-v1",
        reason_code="clean",
    )


def request(action="public_search", target="resource-1", user="user-1", scope=None):
    return AuthorizationRequest(
        authenticated_user_id=user,
        resource_owner_id=user,
        original_user_instruction="Please perform the requested operation",
        authorization_scope=tuple(scope if scope is not None else (action,)),
        wore_run_id="run-1",
        execution_step_id="step-1",
        action=action,
        target=target,
        session_required=False,
    )


def permit_decision():
    return authorize(request())


def pep(aasf):
    return AISLPolicyEnforcementPoint(
        aasf=aasf,
        evaluator=SecurityRuleEvaluator(policy_path=POLICY),
        audit_sink=Audit(),
        context_hash_key=b"test-only-context-hash-key-32-bytes-minimum",
    )


def call(point, req=None, ins=None, context=None, **kwargs):
    ctx = context or ExecutionContext("user-1", "resource-1", "public_search")
    return asyncio.run(
        point.authorize_for_execution(
            request=req or request(), inspection=ins or clean_inspection(), context=ctx, **kwargs
        )
    )


def test_aasf_is_single_pdp_and_pep_only_enforces_aasf_permit():
    fake = FakeAASF(permit_decision())
    point = pep(fake)
    result = call(point)
    assert result.permitted_for_execution is True
    assert fake.calls == 1


def test_aasf_denial_is_never_overridden():
    denied = authorize(request(scope=("different_action",)))
    fake = FakeAASF(denied)
    result = call(pep(fake))
    assert result.permitted_for_execution is False
    assert result.reason_code == "aasf_denied_or_requires_obligation"


def test_missing_aasf_fails_closed():
    result = call(pep(None))
    assert result.permitted_for_execution is False
    assert result.reason_code == "aasf_unavailable"


def test_aasf_exception_fails_closed():
    result = call(pep(FakeAASF(error=RuntimeError("unavailable"))))
    assert result.permitted_for_execution is False
    assert result.reason_code == "aasf_decision_unavailable"


def test_unknown_aasf_contract_outcome_fails_closed():
    result = call(pep(FakeAASF(object())))
    assert result.permitted_for_execution is False
    assert result.reason_code == "unknown_aasf_contract_outcome"


def test_aisl_quarantine_blocks_even_if_aasf_would_permit():
    fake = FakeAASF(permit_decision())
    bad = AISLInspectionResult(
        outcome=AISLOutcome.QUARANTINE,
        taint=TaintMetadata((TaintLevel.USER_SUPPLIED,), ("source-1",)),
        provenance=ProvenanceMetadata(source_id="source-1"),
        policy_version="v1",
    )
    result = call(pep(fake), ins=bad)
    assert result.permitted_for_execution is False
    assert fake.calls == 0


def test_untrusted_taint_restrictions_cannot_be_overridden_by_aasf_permit():
    fake = FakeAASF(permit_decision())
    restricted = AISLInspectionResult(
        outcome=AISLOutcome.ALLOW,
        taint=TaintMetadata((TaintLevel.USER_SUPPLIED,), ("source-1",)),
        provenance=ProvenanceMetadata(source_id="source-1", trust_status="VERIFIED"),
        policy_version="v1",
    )
    result = call(pep(fake), ins=restricted)
    assert result.permitted_for_execution is False
    assert fake.calls == 1
    assert result.reason_code == "aisl_restriction_not_safely_enforceable"


def test_request_identity_resource_and_action_must_match_pep_context():
    fake = FakeAASF(permit_decision())
    point = pep(fake)
    result = call(point, req=request(user="attacker"))
    assert result.permitted_for_execution is False
    assert result.reason_code == "aasf_context_does_not_match_pep_context"
    assert fake.calls == 0


def test_sensitive_execution_requires_fresh_unchanged_context():
    point = pep(FakeAASF(permit_decision()))
    ctx = ExecutionContext("user-1", "resource-1", "public_search")
    result = call(
        point,
        context=ctx,
        sensitive_execution=True,
        revalidate_context=lambda: ExecutionContext("user-2", "resource-1", "public_search"),
    )
    assert result.permitted_for_execution is False
    assert result.reason_code == "execution_context_changed_or_unavailable"


def test_sensitive_execution_requires_revalidation_provider():
    result = call(pep(FakeAASF(permit_decision())), sensitive_execution=True)
    assert result.permitted_for_execution is False
    assert result.reason_code == "sensitive_context_revalidation_unavailable"


def test_aasf_decisions_are_never_cached_even_when_aisl_result_is_cached():
    fake = FakeAASF(permit_decision())
    point = pep(fake)
    call(point)
    call(point)
    assert fake.calls == 2


def test_audit_failure_fails_closed():
    class BrokenAudit:
        async def append(self, record):
            raise RuntimeError("db down")

    class Gateway:
        async def authorize_for_execution(self, req):
            return permit_decision()

    point = AISLPolicyEnforcementPoint(
        aasf=AASFExecutionGatewayClient(Gateway()),
        evaluator=SecurityRuleEvaluator(policy_path=POLICY),
        audit_sink=BrokenAudit(),
        context_hash_key=b"test-only-context-hash-key-32-bytes-minimum",
    )
    result = call(point)
    assert result.permitted_for_execution is False
    assert result.reason_code == "security_audit_unavailable"


def test_missing_audit_sink_fails_closed():
    class Gateway:
        async def authorize_for_execution(self, req):
            return permit_decision()

    point = AISLPolicyEnforcementPoint(
        aasf=AASFExecutionGatewayClient(Gateway()),
        evaluator=SecurityRuleEvaluator(policy_path=POLICY),
        audit_sink=None,
        context_hash_key=b"test-only-context-hash-key-32-bytes-minimum",
    )
    result = call(point)
    assert result.permitted_for_execution is False


def test_permission_escalation_is_rejected_by_aasf():
    # PEP passes the action unchanged; only AASF's persisted authorization scope decides.
    req = request(action="delete_record", scope=("public_search",))
    ctx = ExecutionContext("user-1", "resource-1", "delete_record")
    result = call(pep(FakeAASF(authorize(req))), req=req, context=ctx)
    assert result.permitted_for_execution is False
    assert result.aasf_decision.status is DecisionStatus.REJECT


def test_changed_agent_or_delegated_identity_is_detected_on_sensitive_revalidation():
    ctx = ExecutionContext(
        "user-1", "resource-1", "public_search", agent_id="agent-1", delegated_identity="delegate-1"
    )
    req = request()
    point = pep(FakeAASF(permit_decision()))
    result = call(
        point,
        req=req,
        context=ctx,
        sensitive_execution=True,
        revalidate_context=lambda: ExecutionContext(
            "user-1",
            "resource-1",
            "public_search",
            agent_id="agent-2",
            delegated_identity="delegate-1",
        ),
    )
    assert result.permitted_for_execution is False


def test_audit_contains_no_raw_user_resource_or_prompt_values():
    point = pep(FakeAASF(permit_decision()))
    call(point)
    record = point.audit_sink.records[0]
    assert "user-1" not in str(record)
    assert "resource-1" not in str(record)
    assert "Please perform" not in str(record)
    assert record["permitted_for_execution"] is True


def test_aasf_gateway_client_uses_trusted_gateway_not_local_scope_shortcut():
    class TrustedGateway:
        def __init__(self):
            self.seen = None

        async def authorize_for_execution(self, req):
            self.seen = req
            return authorize(req)

    gateway = TrustedGateway()
    client = AASFExecutionGatewayClient(gateway)
    decision = asyncio.run(client.authorize(request()))
    assert gateway.seen.action == "public_search"
    assert decision.status is DecisionStatus.PERMIT


def test_security_signal_contract_contains_security_only_fields():
    point = pep(FakeAASF(permit_decision()))
    result = call(point)
    signal = result.security_signal
    assert signal.contract_version == "aisl-security-signal-v1"
    assert signal.taint_summary == ("SANITIZED",)
    assert signal.risk_signal == "LOW"
    assert isinstance(signal.recommended_restrictions, tuple)
    assert isinstance(signal.evidence_refs, tuple)
    assert not hasattr(signal, "allowed")
    assert not hasattr(signal, "permission")


def test_changed_resource_and_action_are_rejected_before_aasf():
    fake = FakeAASF(permit_decision())
    point = pep(fake)
    resource_result = call(point, req=request(target="other-resource"))
    assert resource_result.permitted_for_execution is False
    assert resource_result.reason_code == "aasf_context_does_not_match_pep_context"
    action_result = call(point, req=request(action="status_check"))
    assert action_result.permitted_for_execution is False
    assert action_result.reason_code == "aasf_context_does_not_match_pep_context"
    assert fake.calls == 0


def test_aasf_human_approval_requirement_is_not_overridden():
    approval_required = AuthorizationDecision(
        status=DecisionStatus.REQUIRE_HUMAN_APPROVAL,
        allowed=False,
        reason_code="approval_required",
        risk=RiskAssessment(RiskLevel.HIGH, ("financial_impact",), (), ()),
        parameter_fingerprint="f" * 64,
    )
    result = call(pep(FakeAASF(approval_required)))
    assert result.permitted_for_execution is False
    assert result.reason_code == "aasf_denied_or_requires_obligation"


def test_unknown_aasf_decision_status_value_fails_closed_without_crashing_audit():
    invalid = AuthorizationDecision(
        status="FUTURE_UNKNOWN_STATUS",
        allowed=True,
        reason_code="unknown",
        risk=RiskAssessment(RiskLevel.LOW, (), (), ()),
        parameter_fingerprint="a" * 64,
    )
    result = call(pep(FakeAASF(invalid)))
    assert result.permitted_for_execution is False
    assert result.reason_code == "aasf_denied_or_requires_obligation"


def test_security_attributes_map_only_to_existing_aasf_contract_fields():
    fake = FakeAASF(permit_decision())
    result = call(pep(fake))
    mapped = fake.requests[0].security_signals
    assert mapped.taint_labels == ("SANITIZED",)
    assert mapped.source_provenance == "source-1"
    assert mapped.data_classification == "UNKNOWN"
    assert mapped.aisl_risk_level == "LOW"
    assert fake.requests[0].declared_tool_risk == "LOW"
    assert result.security_signal.contract_version == "aisl-security-signal-v1"


def test_unverified_caller_provenance_is_never_forwarded_to_aasf():
    from dataclasses import replace

    fake = FakeAASF(permit_decision())
    req = replace(
        request(),
        security_signals=replace(
            request().security_signals, source_provenance="attacker-claimed-verified"
        ),
    )
    unverified = AISLInspectionResult(
        outcome=AISLOutcome.ALLOW,
        taint=TaintMetadata((TaintLevel.USER_SUPPLIED,), ("source-1",)),
        provenance=ProvenanceMetadata(source_id="source-1", trust_status="UNVERIFIED"),
        policy_version="v1",
    )
    result = call(pep(fake), req=req, ins=unverified)
    assert fake.requests[0].security_signals.source_provenance is None
    assert result.permitted_for_execution is False


def test_high_risk_signal_routes_approval_decision_to_aasf():
    class PDPGateway:
        async def authorize_for_execution(self, req):
            return authorize(req)

    point = pep(AASFExecutionGatewayClient(PDPGateway()))
    result = call(point, tool_risk="HIGH")
    assert result.permitted_for_execution is False
    assert result.aasf_decision.status is DecisionStatus.REQUIRE_HUMAN_APPROVAL


def test_aasf_permit_satisfies_only_aasf_owned_high_risk_restrictions():
    fake = FakeAASF(permit_decision())
    result = call(pep(fake), tool_risk="HIGH")
    assert result.permitted_for_execution is True
    assert result.reason_code == "aasf_permitted_and_aisl_restrictions_satisfied"
    assert set(result.enforcement_obligations) == {
        "require_aasf_fresh_authorization",
        "require_human_approval_through_aasf",
    }


# ---- Prompt 6 review fixes -------------------------------------------------------------


def test_pep_never_lowers_request_risk_or_classification():
    from dataclasses import replace

    from app.aasf.contracts import SecuritySignals

    fake = FakeAASF(permit_decision())
    req = replace(
        request(),
        declared_tool_risk="CRITICAL",
        security_signals=SecuritySignals(aisl_risk_level="CRITICAL", data_classification="SECRET"),
    )
    result = call(pep(fake), req=req, sensitivity="PUBLIC", tool_risk="LOW")
    sent = fake.requests[0] if fake.requests else None
    # CRITICAL declared risk must make AISL itself restrictive, and anything forwarded
    # to AASF must keep the higher values.
    assert result.permitted_for_execution is False
    if sent is not None:
        assert sent.declared_tool_risk == "CRITICAL"
        assert sent.security_signals.aisl_risk_level == "CRITICAL"
        assert sent.security_signals.data_classification == "SECRET"


def test_unrecognised_risk_value_fails_closed():
    fake = FakeAASF(permit_decision())
    result = call(pep(fake), tool_risk="banana")
    assert result.permitted_for_execution is False


def test_missing_context_hash_key_with_context_mismatch_does_not_crash():
    fake = FakeAASF(permit_decision())
    point = AISLPolicyEnforcementPoint(
        aasf=fake,
        evaluator=SecurityRuleEvaluator(policy_path=POLICY),
        audit_sink=Audit(),
        context_hash_key=None,
    )
    result = call(point, req=request(user="attacker"))
    assert result.permitted_for_execution is False and fake.calls == 0
    assert result.reason_code == "audit_context_key_unavailable"


def test_sensitive_execution_bypasses_aisl_rule_cache():
    fake = FakeAASF(permit_decision())
    point = pep(fake)
    ctx = ExecutionContext("user-1", "resource-1", "public_search")
    call(point, context=ctx)  # populates cache
    before = len(point.evaluator._cache)
    stamp = next(iter(point.evaluator._cache.values())).result.evaluated_at_epoch
    call(point, context=ctx, sensitive_execution=True, revalidate_context=lambda: ctx)
    assert len(point.evaluator._cache) == before  # sensitive path did not read/write the cache
    assert next(iter(point.evaluator._cache.values())).result.evaluated_at_epoch == stamp


def test_audit_sink_accepts_session_factory_without_touching_callers_session():
    class FakeSession:
        added = []

        def add(self, row):
            self.added.append(row)

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        def begin(self):
            return self

    from app.aisl.policy_enforcement import SQLAlchemyAISLPolicyAuditSink

    sink = SQLAlchemyAISLPolicyAuditSink(lambda: FakeSession())
    asyncio.run(
        sink.append(
            {
                "audit_id": "a" * 36,
                "context_ref_hash": "h" * 64,
                "policy_version": "v",
                "aisl_outcome": "ALLOW",
                "aasf_decision": "PERMIT",
                "permitted_for_execution": True,
                "reason_code": "ok",
            }
        )
    )
    assert len(FakeSession.added) == 1
