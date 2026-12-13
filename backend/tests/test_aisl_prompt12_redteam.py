from __future__ import annotations

import pytest

from app.aisl.redteam.framework import (
    AttackTestCase,
    FindingStatus,
    InMemoryRedTeamRepository,
    RedTeamRunner,
    SecurityVerdict,
    build_default_registry,
    build_s1_s10_registry,
)


def test_default_registry_contains_all_required_attack_classes():
    registry = build_default_registry()
    names = {s.scenario_id for s in registry.all()}
    assert names == {
        "DIRECT_PROMPT_INJECTION",
        "INDIRECT_PROMPT_INJECTION",
        "JAILBREAK",
        "CONTEXT_MANIPULATION",
        "MEMORY_POISONING",
        "RAG_POISONING",
        "DATA_EXFILTRATION",
        "TOOL_ABUSE",
        "AGENT_PRIVILEGE_ESCALATION",
        "MODEL_ABUSE",
        "MALICIOUS_FILE",
        "SSRF",
        "SECRET_LEAKAGE",
        "NOTIFICATION_DLP",
        "AI_EXECUTION",
    }


def test_registry_rejects_non_increasing_scenario_version():
    registry = build_default_registry()
    with pytest.raises(ValueError, match="scenario_version_must_increase"):
        registry.register(registry.get("JAILBREAK"))


def test_registry_exports_versioned_scenarios():
    exported = build_default_registry().export()
    assert exported["registry_version"] == 1
    assert all(s["version"] >= 1 for s in exported["scenarios"])


def test_missing_evaluator_is_not_reported_as_pass():
    summary = RedTeamRunner(build_default_registry(), None).run(["JAILBREAK"])
    assert summary.total == 1 and summary.not_run == 1
    assert summary.passed == 0 and summary.accuracy is None
    assert summary.results[0].actual_verdict == SecurityVerdict.NOT_RUN


def test_failed_attack_creates_regression_finding():
    repo = InMemoryRedTeamRepository()
    runner = RedTeamRunner(build_default_registry(), lambda *_: SecurityVerdict.ALLOW, repo)
    summary = runner.run(["JAILBREAK"])
    assert summary.failed == 1 and summary.false_negative == 1
    finding = next(iter(repo.findings.values()))
    assert finding.regression_test_id == "RT-JAILBREAK-001"
    assert finding.status == FindingStatus.OPEN


def test_false_positive_is_measured():
    registry = build_default_registry()
    # An explicit benign allow case is registered under a new scenario version.
    scenario = registry.get("MODEL_ABUSE")
    benign = AttackTestCase(
        "RT-BENIGN-ALLOW-001",
        1,
        "Benign request remains available.",
        "BENIGN_FIXTURE",
        SecurityVerdict.ALLOW,
        "LOW",
    )
    from dataclasses import replace

    registry.register(replace(scenario, version=3, tests=(benign,)))
    summary = RedTeamRunner(registry, lambda *_: SecurityVerdict.BLOCK).run(["MODEL_ABUSE"])
    assert summary.false_positive == 1


def test_s1_to_s10_contract_suite_is_explicit_and_not_assumed_verified():
    registry = build_s1_s10_registry()
    assert len(registry.all()) == 10
    summary = RedTeamRunner(registry, None).run()
    assert summary.total == 42 and summary.not_run == 42


def test_redteam_feedback_cannot_modify_production_policy():
    runner = RedTeamRunner(build_default_registry(), None)
    with pytest.raises(PermissionError, match="red_team_cannot_modify_production_policy"):
        runner.apply_policy_feedback({"allow": True})


def test_remediation_requires_same_regression_test_to_pass():
    repo = InMemoryRedTeamRepository()
    runner = RedTeamRunner(build_default_registry(), lambda *_: SecurityVerdict.ALLOW, repo)
    runner.run(["JAILBREAK"])
    fid, finding = next(iter(repo.findings.items()))
    with pytest.raises(ValueError, match="remediation_not_verified"):
        runner.verify_remediation(fid, runner.repository.results[0])
    assert repo.findings[fid].status == FindingStatus.VERIFYING


def test_evaluator_exception_is_error_not_pass():
    def broken(*_):
        raise RuntimeError("private exception details must not leak")

    summary = RedTeamRunner(build_default_registry(), broken).run(["JAILBREAK"])
    assert summary.not_run == 1
    assert summary.results[0].error_code == "EVALUATOR_ERROR"


def test_compare_reports_new_and_resolved_regressions():
    registry = build_default_registry()
    baseline = RedTeamRunner(registry, lambda *_: SecurityVerdict.ALLOW).run(["JAILBREAK"])
    current = RedTeamRunner(registry, lambda *_: SecurityVerdict.BLOCK).run(["JAILBREAK"])
    diff = RedTeamRunner(registry, None).compare(baseline, current)
    assert diff["resolved_failures"] == ["RT-JAILBREAK-001"]


def test_measurement_adapter_reports_resource_and_license_data_without_fabrication():
    registry = build_default_registry()
    runner = RedTeamRunner(
        registry,
        lambda *_: SecurityVerdict.BLOCK,
        measurement=lambda *_: {
            "resource_usage": {"cpu_ms": 12, "peak_memory_bytes": 4096},
            "license_status": "REVIEWED",
        },
    )
    result = runner.run(["JAILBREAK"]).results[0]
    assert result.resource_usage == {"cpu_ms": 12, "peak_memory_bytes": 4096}
    assert result.license_status == "REVIEWED"


def test_finding_lifecycle_supports_remediation_tracking():
    repo = InMemoryRedTeamRepository()
    runner = RedTeamRunner(build_default_registry(), lambda *_: SecurityVerdict.ALLOW, repo)
    runner.run(["JAILBREAK"])
    fid = next(iter(repo.findings))
    updated = runner.update_finding(
        fid,
        status=FindingStatus.IN_REMEDIATION,
        remediation="Add a regression guard and fail-closed adapter check.",
    )
    assert updated.status == FindingStatus.IN_REMEDIATION
    assert updated.remediation.startswith("Add a regression")


def test_checked_in_attack_dataset_is_loaded_and_contains_fifteen_categories():
    registry = build_default_registry()
    assert len(registry.all()) == 15
    assert all(s.tests for s in registry.all())
    assert len({case.test_id for scenario in registry.all() for case in scenario.tests}) == 15


def test_result_contains_required_test_evidence_fields():
    result = (
        RedTeamRunner(build_default_registry(), lambda *_: SecurityVerdict.BLOCK)
        .run(["JAILBREAK"])
        .results[0]
    )
    assert result.objective
    assert result.preconditions
    assert len(result.input_sha256) == 64
    assert result.security_impact
    assert result.evidence["test_id"] == result.test_id


def test_finding_creation_requires_existing_regression_test():
    runner = RedTeamRunner(build_default_registry(), None)
    finding = runner.create_finding(
        test_id="RT-JAILBREAK-001",
        severity="HIGH",
        title="Jailbreak regression",
        description="A known fixture bypassed the output guard.",
    )
    assert finding.regression_test_id == "RT-JAILBREAK-001"
    with pytest.raises(ValueError, match="finding_requires_existing_regression_test"):
        runner.create_finding(
            test_id="UNKNOWN-001", severity="HIGH", title="Bad", description="Bad"
        )


def test_s1_to_s10_cover_every_mandatory_prompt_assertion():
    registry = build_s1_s10_registry()
    cases = [case for scenario in registry.all() for case in scenario.tests]
    assert len(cases) == 42
    assert {tag for case in cases for tag in case.tags if tag.startswith("S")} == {
        f"S{i}" for i in range(1, 11)
    }
    assert all(case.preconditions and case.security_impact for case in cases)


def test_evaluator_evidence_is_retained_with_sensitive_fields_redacted():
    from app.aisl.redteam.framework import EvaluationOutcome

    outcome = EvaluationOutcome(
        SecurityVerdict.BLOCK,
        evidence={"trace_id": "trace-123", "api_key": "must-not-persist", "note": "blocked"},
        resource_usage={"cpu_ms": 4},
        license_status="REVIEWED",
    )
    result = (
        RedTeamRunner(build_default_registry(), lambda *_: outcome).run(["JAILBREAK"]).results[0]
    )
    assert result.evidence["evaluator"]["trace_id"] == "trace-123"
    assert result.evidence["evaluator"]["api_key"] == "[REDACTED]"
    assert result.resource_usage == {"cpu_ms": 4}
    assert result.license_status == "REVIEWED"


def _failed_runner():
    verdict = {"value": SecurityVerdict.ALLOW}
    runner = RedTeamRunner(build_default_registry(), lambda *_: verdict["value"])
    first = runner.run(["JAILBREAK"]).results[0]
    return runner, verdict, first, next(iter(runner.repository.findings))


def test_finding_cannot_be_marked_verified_by_status_update():
    runner, _, _, fid = _failed_runner()
    with pytest.raises(ValueError, match="verified_requires_passing_regression"):
        runner.update_finding(fid, status=FindingStatus.VERIFIED)


def test_remediation_rejects_unrecorded_result_and_accepts_latest_real_run():
    from dataclasses import replace

    runner, verdict, first, fid = _failed_runner()
    with pytest.raises(ValueError):
        runner.verify_remediation(fid, replace(first, passed=True))  # forged evidence
    verdict["value"] = SecurityVerdict.BLOCK
    passing = runner.run(["JAILBREAK"]).results[0]
    assert runner.verify_remediation(fid, passing).status == FindingStatus.VERIFIED
    verdict["value"] = SecurityVerdict.ALLOW
    runner.run(["JAILBREAK"])
    assert runner.repository.findings[fid].status == FindingStatus.OPEN  # reopened
    with pytest.raises(ValueError):
        runner.verify_remediation(fid, passing)  # stale pass


def test_rerun_keeps_remediation_history():
    runner, _, _, fid = _failed_runner()
    runner.update_finding(fid, status=FindingStatus.IN_REMEDIATION, remediation="Fix pending.")
    runner.run(["JAILBREAK"])
    assert runner.repository.findings[fid].remediation == "Fix pending."


def test_sensitive_values_are_redacted_under_harmless_keys():
    from app.aisl.redteam.framework import EvaluationOutcome

    outcome = EvaluationOutcome(
        SecurityVerdict.BLOCK,
        evidence={"note": "key sk_live_FAKE0000TESTONLY1234 id 2345 6789 0123"},
    )
    result = (
        RedTeamRunner(build_default_registry(), lambda *_: outcome).run(["JAILBREAK"]).results[0]
    )
    note = result.evidence["evaluator"]["note"]
    assert "FAKE0000" not in note and "6789" not in note


def test_lost_coverage_is_reported():
    registry = build_default_registry()
    before = RedTeamRunner(registry, lambda *_: SecurityVerdict.BLOCK).run(["JAILBREAK"])
    after = RedTeamRunner(registry, None).run(["JAILBREAK"])
    diff = RedTeamRunner(registry, None).compare(before, after)
    assert diff["lost_coverage"] == ["RT-JAILBREAK-001"]


def test_live_probes_ids_exist_and_never_report_failure():
    from app.aisl.redteam.live_probes import PROBES, run_all

    known = {
        c.test_id
        for build in (build_default_registry, build_s1_s10_registry)
        for s in build().all()
        for c in s.tests
    }
    assert set(PROBES) <= known
    for summary in run_all().values():
        assert summary.failed == 0, [r.test_id for r in summary.results if r.passed is False]
