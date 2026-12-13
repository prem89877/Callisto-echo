from __future__ import annotations

import hashlib
import tempfile
from dataclasses import replace
from datetime import UTC, datetime

import pytest

from app.aisl.policy_management import (
    GitPolicyStore,
    PolicyAuthorizationError,
    PolicyConflictError,
    PolicyDefinition,
    PolicyError,
    PolicyRepository,
    PolicyState,
    PolicyValidator,
    evaluate_aisl_policy,
)
from app.aisl.shared_contracts import SharedOutcome, normalize_outcome, validate_contract
from app.aisl.supply_chain import (
    AdvisoryDatabaseScanner,
    ClassifierEvaluation,
    DependencyFinding,
    ModelHosting,
    ModelSecurityRecord,
    ModelSecurityRegistry,
    ModelValidationStatus,
    model_security_recommendation,
    validate_fallback_model,
)


class Principal:
    def __init__(self, subject_id: str, principal_type: str = "human_admin"):
        self.subject_id, self.principal_type = subject_id, principal_type


class Gate:
    def __init__(self, allowed=True):
        self.allowed = allowed

    def authorize(self, **kwargs):
        return self.allowed


def model(*, version="v1", hosting=ModelHosting.HOSTED_API, artifact=None, config=None):
    return ModelSecurityRecord(
        provider_ref="cims-provider-7",
        model_id="model-a",
        model_version=version,
        capabilities=("chat", "json"),
        deployment_location="provider-region-1",
        data_processing_terms="terms-v1",
        security_configuration=config or {"tls": True, "logging": "metadata"},
        context_limit=8192,
        supports_tool_calling=True,
        hosting=hosting,
        artifact_sha256=artifact,
        provider_risk="LOW",
    )


def test_hosted_model_is_validated_without_claiming_weight_verification():
    registry = ModelSecurityRegistry()
    registry.register(model())
    validated = registry.validate("cims-provider-7", "model-a")
    assert validated.validation_status is ModelValidationStatus.VALIDATED
    assert validated.artifact_sha256 is None
    assert registry.security_allowlist() == frozenset({("cims-provider-7", "model-a", "v1")})
    assert model_security_recommendation(validated) == "SECURITY_VALIDATED_RECOMMENDATION"


def test_self_hosted_artifact_digest_must_match():
    blob = b"model-artifact"
    digest = hashlib.sha256(blob).hexdigest()
    registry = ModelSecurityRegistry()
    registry.register(model(hosting=ModelHosting.SELF_HOSTED_ARTIFACT, artifact=digest))
    bad = registry.validate("cims-provider-7", "model-a", artifact_bytes=b"tampered")
    assert bad.validation_status is ModelValidationStatus.REJECTED
    registry2 = ModelSecurityRegistry()
    registry2.register(model(hosting=ModelHosting.SELF_HOSTED_ARTIFACT, artifact=digest))
    good = registry2.validate("cims-provider-7", "model-a", artifact_bytes=blob)
    assert good.validation_status is ModelValidationStatus.VALIDATED


def test_model_version_and_terms_change_require_review_and_regression():
    registry = ModelSecurityRegistry()
    registry.register(model())
    registry.validate("cims-provider-7", "model-a")
    changed = replace(model(version="v2"), data_processing_terms="terms-v2")
    pending = registry.register(changed)
    assert pending.validation_status is ModelValidationStatus.REVIEW_REQUIRED
    assert {x.event.value for x in registry.list_reviews()} >= {
        "MODEL_VERSION_CHANGED",
        "PROVIDER_TERMS_CHANGED",
    }
    still_pending = registry.validate("cims-provider-7", "model-a")
    assert still_pending.validation_status is ModelValidationStatus.REVIEW_REQUIRED
    passed = registry.validate("cims-provider-7", "model-a", regression_passed=True)
    assert passed.validation_status is ModelValidationStatus.VALIDATED


def test_configuration_tampering_and_dependency_vulnerability_fail_closed():
    registry = ModelSecurityRegistry()
    record = registry.register(model())
    tampered = replace(record, security_configuration={"tls": False})
    registry._records[(record.provider_ref, record.model_id)] = tampered
    assert (
        registry.validate(record.provider_ref, record.model_id).validation_status
        is ModelValidationStatus.REJECTED
    )
    registry2 = ModelSecurityRegistry()
    registry2.register(model())
    result = registry2.validate(
        "cims-provider-7",
        "model-a",
        dependency_findings=(DependencyFinding("pkg", "1.0", "CVE-TEST", "CRITICAL"),),
    )
    assert result.validation_status is ModelValidationStatus.REJECTED


def test_dependency_scanner_uses_versioned_advisory_feed():
    scanner = AdvisoryDatabaseScanner(
        (
            {
                "package": "libx",
                "affected_version": "1.0",
                "id": "CVE-2026-0001",
                "severity": "HIGH",
                "fixed_version": "1.1",
            },
        )
    )
    findings = scanner.scan({"libx": "1.0", "other": "2.0"})
    assert len(findings) == 1 and findings[0].vulnerability_id == "CVE-2026-0001"


def test_classifier_requires_evaluation_metadata_and_valid_metrics():
    evaluation = ClassifierEvaluation(
        "classifier-x",
        "1.2",
        "Apache-2.0",
        "eval-set-v3",
        0.94,
        0.03,
        0.04,
        42.0,
        {"ram_mb": 128.0},
        datetime.now(UTC),
    )
    assert ModelSecurityRegistry().classifier_evaluation(evaluation) == evaluation
    with pytest.raises(ValueError):
        ModelSecurityRegistry().classifier_evaluation(replace(evaluation, false_negative_rate=1.2))


def test_fallback_requires_same_security_validation():
    registry = ModelSecurityRegistry()
    registry.register(model())
    with pytest.raises(PermissionError):
        validate_fallback_model(
            registry, provider_ref="cims-provider-7", model_id="model-a", model_version="v1"
        )
    registry.validate("cims-provider-7", "model-a")
    assert (
        validate_fallback_model(
            registry, provider_ref="cims-provider-7", model_id="model-a", model_version="v1"
        ).model_id
        == "model-a"
    )


def make_policy(version="1.0.0", high=False, content=None):
    return PolicyDefinition(
        "aisl.prompt-injection",
        version,
        "test",
        "prompt_injection",
        content
        or {
            "scope": "global",
            "deny_if_in": {"risk": ["critical"]},
            "restrictions": {"risk": ["deny_execution"]},
        },
        high_impact=high,
    )


def publish(repo, policy, principal, reviewer, approver):
    repo.create(policy, principal=principal)
    repo.transition(
        policy.policy_id, policy.version, policy.environment, PolicyState.REVIEW, principal=reviewer
    )
    repo.transition(
        policy.policy_id,
        policy.version,
        policy.environment,
        PolicyState.VALIDATE,
        principal=reviewer,
    )
    repo.transition(
        policy.policy_id,
        policy.version,
        policy.environment,
        PolicyState.APPROVE,
        principal=approver,
        regression_passed=True,
    )
    repo.transition(
        policy.policy_id,
        policy.version,
        policy.environment,
        PolicyState.PUBLISH,
        principal=approver,
    )
    return repo.transition(
        policy.policy_id,
        policy.version,
        policy.environment,
        PolicyState.MONITOR,
        principal=approver,
    )


def test_policy_lifecycle_requires_aasf_admin_gate_and_two_person_high_impact():
    with pytest.raises(PolicyAuthorizationError):
        PolicyRepository(
            authorization=Gate(False),
            git_store=GitPolicyStore(tempfile.mkdtemp(prefix="aisl-policy-denied")),
        ).create(make_policy(), principal=Principal("admin"))
    repo = PolicyRepository(
        authorization=Gate(),
        git_store=GitPolicyStore(tempfile.mkdtemp(prefix="aisl-policy-lifecycle")),
    )
    policy = make_policy(high=True)
    repo.create(policy, principal=Principal("author"))
    repo.transition(
        policy.policy_id,
        policy.version,
        policy.environment,
        PolicyState.REVIEW,
        principal=Principal("reviewer"),
    )
    repo.transition(
        policy.policy_id,
        policy.version,
        policy.environment,
        PolicyState.VALIDATE,
        principal=Principal("reviewer"),
    )
    with pytest.raises(PolicyAuthorizationError):
        repo.transition(
            policy.policy_id,
            policy.version,
            policy.environment,
            PolicyState.APPROVE,
            principal=Principal("reviewer"),
            regression_passed=True,
        )
    repo.transition(
        policy.policy_id,
        policy.version,
        policy.environment,
        PolicyState.APPROVE,
        principal=Principal("approver"),
        regression_passed=True,
    )


def test_policy_git_integrity_validation_conflict_and_rollback():
    repo = PolicyRepository(
        authorization=Gate(),
        git_store=GitPolicyStore(tempfile.mkdtemp(prefix="aisl-policy-rollback")),
    )
    p1 = make_policy()
    publish(repo, p1, Principal("author"), Principal("reviewer"), Principal("approver"))
    assert repo.current(p1.policy_id, "test").version == "1.0.0"
    p2 = make_policy(
        "1.1.0",
        content={
            "scope": "global",
            "deny_if_in": {"risk": ["critical"]},
            "restrictions": {"risk": ["deny_execution", "require_review"]},
        },
    )
    publish(repo, p2, Principal("author2"), Principal("reviewer2"), Principal("approver2"))
    rolled = repo.transition(
        p2.policy_id,
        p2.version,
        p2.environment,
        PolicyState.ROLLBACK,
        principal=Principal("incident-admin"),
        previous_known_good="1.0.0",
    )
    assert rolled.state is PolicyState.ROLLBACK
    assert repo.current(p1.policy_id, "test").version == "1.0.0"
    assert len(repo.audit_history()) >= 12


def test_policy_validation_rejects_unknown_categories_and_conflicts():
    validator = PolicyValidator()
    with pytest.raises(PolicyError):
        validator.validate(
            PolicyDefinition(
                "aisl.bad-policy", "1.0.0", "test", "aasf_authorization", {"enabled": True}
            )
        )
    active = (
        PolicyDefinition(
            "aisl.other-policy", "1.0.0", "test", "dlp", {"scope": "global", "enabled": True}
        ),
    )
    conflict = PolicyDefinition(
        "aisl.dlp-policy", "1.0.0", "test", "dlp", {"scope": "global", "enabled": False}
    )
    with pytest.raises(PolicyConflictError):
        validator.validate(conflict, active)


def test_emergency_policy_update_can_only_add_restrictions():
    repo = PolicyRepository(
        authorization=Gate(),
        git_store=GitPolicyStore(tempfile.mkdtemp(prefix="aisl-policy-emergency")),
    )
    p = make_policy(content={"scope": "global", "restrictions": {"_all": ["deny_execution"]}})
    publish(repo, p, Principal("a"), Principal("b"), Principal("c"))
    with pytest.raises(PolicyError):
        repo.emergency_restrict(
            p.policy_id,
            p.version,
            "1.0.1",
            "test",
            {"scope": "global", "restrictions": {"_all": []}},
            principal=Principal("incident"),
        )
    emergency = repo.emergency_restrict(
        p.policy_id,
        p.version,
        "1.0.1",
        "test",
        {"scope": "global", "restrictions": {"_all": ["deny_execution", "disable_tools"]}},
        principal=Principal("incident"),
    )
    assert emergency.state is PolicyState.MONITOR
    assert repo.current(p.policy_id, "test").version == "1.0.1"


def test_policy_evaluator_only_adds_restrictions_and_never_authorizes():
    policy = replace(make_policy(), state=PolicyState.PUBLISH)
    result = evaluate_aisl_policy(policy, {"risk": "critical"})
    assert "deny_execution" in result.restrictions
    assert result.authorization_granted is False


def test_shared_outcomes_unknown_version_and_quarantine_semantics():
    assert normalize_outcome("ALLOW").outcome is SharedOutcome.ALLOW
    assert normalize_outcome("unrecognized").outcome is SharedOutcome.UNKNOWN
    assert normalize_outcome("unknown", high_risk=True).restrictive is True
    quarantine = normalize_outcome("QUARANTINE")
    assert quarantine.restrictive and quarantine.is_authorization is False
    assert (
        validate_contract({"contract_version": "99.0", "outcome": "ALLOW"}).outcome
        is SharedOutcome.UNKNOWN
    )
    assert (
        validate_contract(
            {"contract_version": "1.0.0", "outcome": "ALLOW", "unexpected": 1}
        ).outcome
        is SharedOutcome.UNKNOWN
    )


def test_registration_never_trusts_caller_supplied_validated_status():
    forged = replace(model(), validation_status=ModelValidationStatus.VALIDATED)
    registry = ModelSecurityRegistry()
    registered = registry.register(forged)
    assert registered.validation_status is ModelValidationStatus.NOT_VALIDATED
    assert not registry.security_allowlist()


def test_provider_risk_and_dependency_findings_cannot_be_cleared_by_default_validation():
    registry = ModelSecurityRegistry()
    registry.register(model())
    high = registry.validate("cims-provider-7", "model-a", provider_risk="HIGH")
    assert high.validation_status is ModelValidationStatus.REVIEW_REQUIRED
    still_high = registry.validate("cims-provider-7", "model-a", regression_passed=True)
    assert still_high.validation_status is ModelValidationStatus.REVIEW_REQUIRED
    registry2 = ModelSecurityRegistry()
    registry2.register(model())
    rejected = registry2.validate(
        "cims-provider-7",
        "model-a",
        dependency_findings=(DependencyFinding("pkg", "1", "CVE-X", "CRITICAL"),),
    )
    assert rejected.validation_status is ModelValidationStatus.REJECTED
    remains_rejected = registry2.validate("cims-provider-7", "model-a", regression_passed=True)
    assert remains_rejected.validation_status is ModelValidationStatus.REJECTED


def test_cims_change_notification_requires_new_regression_and_keeps_history():
    registry = ModelSecurityRegistry()
    registry.register(model())
    registry.validate("cims-provider-7", "model-a")
    changed = registry.observe_provider_change("cims-provider-7", "model-a", model_version="v2")
    assert changed.validation_status is ModelValidationStatus.REVIEW_REQUIRED
    assert registry.list_reviews()[-1].event.value == "MODEL_VERSION_CHANGED"


def test_emergency_update_cannot_remove_scoped_restrictions():
    repo = PolicyRepository(
        authorization=Gate(),
        git_store=GitPolicyStore(tempfile.mkdtemp(prefix="aisl-policy-emergency-scoped")),
    )
    p = make_policy(
        content={
            "scope": "global",
            "restrictions": {"tool": ["deny_shell"], "_all": ["deny_execution"]},
        }
    )
    publish(repo, p, Principal("a"), Principal("b"), Principal("c"))
    with pytest.raises(PolicyError):
        repo.emergency_restrict(
            p.policy_id,
            p.version,
            "1.0.1",
            "test",
            {"scope": "global", "restrictions": {"_all": ["deny_execution"], "tool": []}},
            principal=Principal("incident"),
        )


def test_policy_validator_rejects_nested_nonfinite_values_and_git_versions_are_immutable():
    validator = PolicyValidator()
    bad = make_policy(content={"scope": "global", "nested": [float("nan")]})
    with pytest.raises((PolicyError, ValueError)):
        validator.validate(bad)
    store = GitPolicyStore(tempfile.mkdtemp(prefix="aisl-policy-immutable"))
    policy = make_policy()
    store.write(policy)
    altered = replace(policy, content={"scope": "changed"})
    with pytest.raises(PolicyError):
        store.write(altered)


def test_shared_contract_explicit_compatibility_migration_and_metadata_schema():
    from app.aisl.shared_contracts import (
        ContractMigrationRecord,
        SharedContractRegistry,
        migrate_contract_outcome,
    )

    registry = SharedContractRegistry()
    migration = ContractMigrationRecord(
        "0.9.0", "1.0.0", {"PERMIT": "ALLOW", "DENY": "BLOCK"}, "migration-09-10", datetime.now(UTC)
    )
    registry.add_migration(migration)
    result = migrate_contract_outcome(
        "PERMIT", source_version="0.9.0", target_version="1.0.0", registry=registry
    )
    assert result.migrated and result.result.outcome is SharedOutcome.ALLOW
    assert (
        migrate_contract_outcome(
            "SURPRISE", source_version="0.9.0", target_version="1.0.0", registry=registry
        ).result.outcome
        is SharedOutcome.UNKNOWN
    )
    assert (
        validate_contract({"contract_version": "1.0.0", "outcome": "ALLOW", "metadata": []}).outcome
        is SharedOutcome.UNKNOWN
    )


def test_classifier_rejects_nonfinite_resource_and_latency_metrics():
    evaluation = ClassifierEvaluation(
        "classifier-x",
        "1.2",
        "Apache-2.0",
        "eval-set-v3",
        0.94,
        0.03,
        0.04,
        42.0,
        {"ram_mb": 128.0},
        datetime.now(UTC),
    )
    with pytest.raises(ValueError):
        replace(evaluation, latency_ms_p95=float("nan")).validate()
    with pytest.raises(ValueError):
        replace(evaluation, resource_usage={"ram_mb": float("inf")}).validate()


def test_policy_repository_snapshots_and_returns_defensive_policy_copies():
    content = {"scope": "global", "restrictions": {"_all": ["deny_execution"]}}
    original = PolicyDefinition("aisl.snapshot-policy", "1.0.0", "test", "sandbox", content)
    repo = PolicyRepository(
        authorization=Gate(),
        git_store=GitPolicyStore(tempfile.mkdtemp(prefix="aisl-policy-snapshot")),
    )
    created = repo.create(original, principal=Principal("author"))
    content["restrictions"]["_all"].clear()
    created.content["restrictions"]["_all"].clear()
    repo.transition(
        original.policy_id,
        original.version,
        original.environment,
        PolicyState.REVIEW,
        principal=Principal("reviewer"),
    )
    repo.transition(
        original.policy_id,
        original.version,
        original.environment,
        PolicyState.VALIDATE,
        principal=Principal("reviewer"),
    )
    repo.transition(
        original.policy_id,
        original.version,
        original.environment,
        PolicyState.APPROVE,
        principal=Principal("approver"),
        regression_passed=True,
    )
    repo.transition(
        original.policy_id,
        original.version,
        original.environment,
        PolicyState.PUBLISH,
        principal=Principal("approver"),
    )
    repo.transition(
        original.policy_id,
        original.version,
        original.environment,
        PolicyState.MONITOR,
        principal=Principal("approver"),
    )
    current = repo.current(original.policy_id, "test")
    assert current.content["restrictions"]["_all"] == ["deny_execution"]
    current.content["restrictions"]["_all"].clear()
    assert repo.current(original.policy_id, "test").content["restrictions"]["_all"] == [
        "deny_execution"
    ]


def test_model_capability_change_requires_review_and_supply_chain_incident_suspends():
    registry = ModelSecurityRegistry()
    registry.register(model())
    registry.validate("cims-provider-7", "model-a")
    changed = replace(model(), capabilities=("chat", "tools", "json"))
    pending = registry.register(changed)
    assert pending.validation_status is ModelValidationStatus.REVIEW_REQUIRED
    suspended = registry.suspend(
        "cims-provider-7", "model-a", reason="provider compromise advisory"
    )
    assert suspended.validation_status is ModelValidationStatus.SUSPENDED
    assert registry.list_reviews()[-1].event.value == "SUPPLY_CHAIN_INCIDENT"


def _repo(name):
    import tempfile

    return PolicyRepository(
        authorization=Gate(), git_store=GitPolicyStore(tempfile.mkdtemp(prefix=name))
    )


def test_suspended_model_cannot_be_revalidated_or_reregistered_out_of_suspension():
    registry = ModelSecurityRegistry()
    registry.register(model())
    registry.suspend("cims-provider-7", "model-a", reason="compromise")
    assert (
        registry.register(model(version="v2")).validation_status is ModelValidationStatus.SUSPENDED
    )
    with pytest.raises(PermissionError):
        registry.validate("cims-provider-7", "model-a", regression_passed=True)
    lifted = registry.lift_suspension("cims-provider-7", "model-a", reviewer_id="r", reason="fixed")
    assert lifted.validation_status is ModelValidationStatus.REVIEW_REQUIRED


def test_reregistration_cannot_erase_dependency_findings():
    registry = ModelSecurityRegistry()
    registry.register(model())
    registry.validate(
        "cims-provider-7",
        "model-a",
        dependency_findings=(DependencyFinding("p", "1", "CVE-X", "SEVERE"),),
    )
    registry.register(model())
    result = registry.validate("cims-provider-7", "model-a", regression_passed=True)
    assert result.validation_status is ModelValidationStatus.REJECTED


def test_classifier_update_needs_history_and_version_evidence_is_immutable():
    registry = ModelSecurityRegistry()
    first = ClassifierEvaluation(
        "c", "1", "MIT", "set", 0.9, 0.1, 0.1, 5.0, {"ram_mb": 1.0}, datetime.now(UTC)
    )
    registry.classifier_evaluation(first)
    for bad in (replace(first, accuracy=0.99), replace(first, model_version="2")):
        with pytest.raises(ValueError):
            registry.classifier_evaluation(bad)


def test_agents_are_refused_even_if_gate_allows_and_denial_is_audited():
    repo = _repo("agent")
    with pytest.raises(PolicyAuthorizationError):
        repo.create(make_policy(), principal=Principal("bot", "agent"))
    assert repo.audit_history()[-1].action == "DENIED"


def test_author_cannot_self_approve_by_declaring_low_impact():
    repo = _repo("impact")
    p = make_policy(high=False)
    me = Principal("solo")
    repo.create(p, principal=me)
    for state in (PolicyState.REVIEW, PolicyState.VALIDATE):
        repo.transition(p.policy_id, p.version, "test", state, principal=me)
    with pytest.raises(PolicyAuthorizationError):
        repo.transition(
            p.policy_id,
            p.version,
            "test",
            PolicyState.APPROVE,
            principal=me,
            regression_passed=True,
        )


def test_emergency_update_cannot_weaken_other_settings():
    repo = _repo("weaken")
    p = make_policy(
        content={"scope": "global", "threshold": 0.5, "deny_if_in": {"risk": ["critical"]}}
    )
    publish(repo, p, Principal("a"), Principal("b"), Principal("c"))
    for content in (
        {"scope": "global", "threshold": 0.99, "deny_if_in": {"risk": ["critical"]}},
        {"scope": "global", "threshold": 0.5, "deny_if_in": {"risk": []}},
    ):
        with pytest.raises(PolicyError):
            repo.emergency_restrict(
                p.policy_id, p.version, "1.0.1", "test", content, principal=Principal("i")
            )


def test_global_and_deny_restrictions_are_always_enforced():
    policy = replace(
        make_policy(
            content={
                "restrictions": {"_all": ["disable_tools"], "risk": ["log"]},
                "deny_if_in": {"risk": ["critical"]},
            }
        ),
        state=PolicyState.PUBLISH,
    )
    got = evaluate_aisl_policy(policy, {"risk": "critical"}).restrictions
    assert set(got) == {"disable_tools", "log", "deny_execution"}


def test_rollback_to_same_version_is_rejected():
    repo = _repo("self")
    p = make_policy()
    publish(repo, p, Principal("a"), Principal("b"), Principal("c"))
    with pytest.raises(PolicyError):
        repo.transition(
            p.policy_id,
            p.version,
            "test",
            PolicyState.ROLLBACK,
            principal=Principal("i"),
            previous_known_good=p.version,
        )


def test_contract_migration_cannot_weaken_outcomes():
    from app.aisl.shared_contracts import ContractMigrationRecord

    for mapping in ({"BLOCK": "ALLOW"}, {"DENY": "ALLOW"}, {"UNKNOWN": "ALLOW"}):
        with pytest.raises(ValueError):
            ContractMigrationRecord("0.9.0", "1.0.0", mapping, "m", datetime.now(UTC)).validate()


def test_checked_in_git_policies_pass_integrity_verification():
    import json
    from pathlib import Path

    import app.aisl.policy_management as module

    root = Path(module.__file__).parent / "policies" / "versions"
    files = list(root.glob("*/*.json"))
    assert len(files) == 2
    for path in files:
        data = json.loads(path.read_text(encoding="utf-8"))
        data.pop("checksum_sha256")
        policy = PolicyDefinition(**data)
        PolicyValidator().validate(policy)
        assert GitPolicyStore(root).verify(policy)
