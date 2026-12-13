from pathlib import Path

from app.aisl.policy_evaluator import SecurityRuleEvaluator, SecurityRuleInput
from app.aisl.types import (
    AISLFinding,
    AISLInspectionResult,
    AISLOutcome,
    ProvenanceMetadata,
    TaintLevel,
    TaintMetadata,
)

POLICY = Path(__file__).parents[1] / "app" / "aisl" / "policies" / "prompt6_security_rules_v1.toml"


def inspection(outcome=AISLOutcome.ALLOW, labels=(TaintLevel.SANITIZED,), findings=()):
    return AISLInspectionResult(
        outcome=outcome,
        findings=tuple(findings),
        taint=TaintMetadata(tuple(labels), ("src-1",)),
        provenance=ProvenanceMetadata(source_id="src-1", trust_status="VERIFIED"),
        policy_version="test-v1",
        reason_code="test",
    )


def make_input(ins=None, **kwargs):
    return SecurityRuleInput(ins or inspection(), "user-1", "resource-1", "read_record", **kwargs)


def test_clean_verified_sanitized_input_is_allow():
    result = SecurityRuleEvaluator(policy_path=POLICY).evaluate(make_input())
    assert result.outcome is AISLOutcome.ALLOW
    assert result.policy_version == "aisl-security-rules-v1"


def test_untrusted_taint_only_adds_restrictions():
    result = SecurityRuleEvaluator(policy_path=POLICY).evaluate(
        make_input(inspection(labels=(TaintLevel.USER_SUPPLIED,)))
    )
    assert result.outcome is AISLOutcome.ALLOW_WITH_RESTRICTIONS
    assert "no_privileged_actions" in result.recommended_restrictions


def test_high_severity_finding_is_quarantined_even_if_inspection_claims_allow():
    finding = AISLFinding("f-1", "content_validation", "high")
    result = SecurityRuleEvaluator(policy_path=POLICY).evaluate(
        make_input(inspection(findings=(finding,)))
    )
    assert result.outcome is AISLOutcome.QUARANTINE
    assert "deny_execution" in result.recommended_restrictions


def test_prompt_injection_threat_category_blocks():
    result = SecurityRuleEvaluator(policy_path=POLICY).evaluate(
        make_input(threat_categories=("direct_instruction_override",))
    )
    assert result.outcome is AISLOutcome.BLOCK


def test_sensitive_data_and_high_risk_tool_are_restrictive():
    result = SecurityRuleEvaluator(policy_path=POLICY).evaluate(
        make_input(sensitivity="SECRET", tool_risk="HIGH")
    )
    assert result.outcome is AISLOutcome.ALLOW_WITH_RESTRICTIONS
    assert "require_aasf_sensitive_scope" in result.recommended_restrictions
    assert "require_aasf_fresh_authorization" in result.recommended_restrictions


def test_unknown_tool_risk_fails_closed():
    result = SecurityRuleEvaluator(policy_path=POLICY).evaluate(make_input(tool_risk="UNKNOWN"))
    assert result.outcome is AISLOutcome.UNKNOWN


def test_cache_is_context_bound_and_expires():
    now = [100.0]
    evaluator = SecurityRuleEvaluator(policy_path=POLICY, cache_ttl_seconds=2, clock=lambda: now[0])
    first = evaluator.evaluate(make_input())
    cached = evaluator.evaluate(make_input())
    assert cached is first
    other_user = evaluator.evaluate(
        SecurityRuleInput(inspection(), "user-2", "resource-1", "read_record")
    )
    assert other_user is not first
    other_resource = evaluator.evaluate(
        SecurityRuleInput(inspection(), "user-1", "resource-2", "read_record")
    )
    assert other_resource is not first
    other_action = evaluator.evaluate(
        SecurityRuleInput(inspection(), "user-1", "resource-1", "delete_record")
    )
    assert other_action is not first
    now[0] = 103.0
    expired = evaluator.evaluate(make_input())
    assert expired is not first
    assert expired.evaluated_at_epoch == 103.0


def test_cache_invalidation_drops_only_aisl_results():
    evaluator = SecurityRuleEvaluator(policy_path=POLICY)
    first = evaluator.evaluate(make_input())
    evaluator.invalidate()
    assert evaluator.evaluate(make_input()) is not first


def test_cache_separates_provenance_trust_status():
    evaluator = SecurityRuleEvaluator(policy_path=POLICY)
    verified = inspection()
    unverified = AISLInspectionResult(
        outcome=AISLOutcome.ALLOW,
        taint=verified.taint,
        provenance=ProvenanceMetadata(source_id="src-1", trust_status="UNVERIFIED"),
        policy_version="test-v1",
    )
    first = evaluator.evaluate(make_input(verified))
    second = evaluator.evaluate(make_input(unverified))
    assert first is not second


def test_security_cache_capacity_is_bounded():
    evaluator = SecurityRuleEvaluator(policy_path=POLICY, max_cache_entries=1)
    first = evaluator.evaluate(make_input())
    evaluator.evaluate(SecurityRuleInput(inspection(), "user-2", "resource-1", "read_record"))
    assert len(evaluator._cache) == 1
    assert evaluator.evaluate(make_input()) is not first
