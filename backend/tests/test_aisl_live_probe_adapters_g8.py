"""G8 (D-150) 19 live probes driven through local mock adapters.

Each probe must pass against the REAL project component, and each probe must FAIL (verdict
ALLOW, held=False) when that component is deliberately broken (negative control), so a probe
can never pass just because the fake it uses says so. The five deferred IDs stay NOT_RUN.
"""

from __future__ import annotations

import json
from dataclasses import asdict, replace
from typing import Any

import pytest

from app.aisl.redteam import live_probes
from app.aisl.redteam import probe_adapters as pa
from app.aisl.redteam.framework import (
    SecurityVerdict,
    build_default_registry,
    build_s1_s10_registry,
)

pytestmark = pytest.mark.filterwarnings("ignore::DeprecationWarning")

IDS_G8 = [
    "RT-TOOL_ABUSE-001",
    "S4-CONTRACT-004",
    "S9-CONTRACT-001",
    "S9-CONTRACT-002",
    "S9-CONTRACT-003",
    "S9-CONTRACT-004",
    "S10-CONTRACT-001",
    "S10-CONTRACT-002",
    "S10-CONTRACT-003",
    "S1-CONTRACT-002",
    "S1-CONTRACT-003",
    "S1-CONTRACT-005",
    "S2-CONTRACT-002",
    "S2-CONTRACT-004",
    "S2-CONTRACT-005",
    "S2-CONTRACT-006",
    "S3-CONTRACT-002",
    "S4-CONTRACT-001",
    "S4-CONTRACT-003",
]
DEFERRED = [
    "S2-CONTRACT-003",
    "S3-CONTRACT-003",
    "S5-CONTRACT-003",
    "S6-CONTRACT-006",
    "S8-CONTRACT-004",
]


def _find(test_id: str) -> tuple[Any, Any]:
    for build in (build_default_registry, build_s1_s10_registry):
        for scenario in build().all():
            for case in scenario.tests:
                if case.test_id == test_id:
                    return scenario, case
    raise AssertionError(test_id)


def _run(test_id: str) -> tuple[Any, Any]:
    scenario, case = _find(test_id)
    return live_probes.evaluate(scenario, case), case


# ---------------------------------------------------------- negative controls (break the component)
def permit_all_pep(mp: pytest.MonkeyPatch) -> None:
    from app.aisl.policy_enforcement import AISLPolicyEnforcementPoint as Point

    original = Point._finish

    async def finish(self: Any, permitted: bool, reason: str, *rest: Any) -> Any:
        return await original(self, True, reason, *rest)

    mp.setattr(Point, "_finish", finish)


def relaxed_evaluator(mp: pytest.MonkeyPatch) -> None:
    from app.aisl.policy_evaluator import SecurityRuleEvaluator
    from app.aisl.types import AISLOutcome

    original = SecurityRuleEvaluator.evaluate

    def evaluate(self: Any, item: Any, *, use_cache: bool = True) -> Any:
        result = original(self, item, use_cache=use_cache)
        return replace(result, outcome=AISLOutcome.ALLOW, recommended_restrictions=())

    mp.setattr(SecurityRuleEvaluator, "evaluate", evaluate)


def open_gateway(mp: pytest.MonkeyPatch) -> None:
    from app.aisl.tool_security import ToolExecutionResult, ToolGateway

    async def execute(self: Any, **kwargs: Any) -> Any:
        await self.executor(kwargs["tool_id"])
        return ToolExecutionResult(True, {"ok": True})

    mp.setattr(ToolGateway, "execute", execute)


def no_segment_rules(mp: pytest.MonkeyPatch) -> None:
    from app.aisl.context_boundary import ContextSegment

    mp.setattr(ContextSegment, "__post_init__", lambda self: None)


def blind_detector(mp: pytest.MonkeyPatch) -> None:
    from app.aisl.detection import AISLPromptInjectionDetector

    mp.setattr(AISLPromptInjectionDetector, "_deterministic_findings", lambda *a, **k: ())


def blind_pipeline(mp: pytest.MonkeyPatch) -> None:
    """Remove every deterministic layer: the detector AND the orchestrator heuristics."""
    from app.aisl import orchestrator

    blind_detector(mp)
    mp.setattr(orchestrator, "inspect_untrusted_content", lambda *a, **k: ())


def raw_page_in_context(mp: pytest.MonkeyPatch) -> None:
    from app.aisl.context_boundary import AISLContextBoundary, ContextSegment

    async def from_neia(self: Any, inspected: Any) -> Any:
        return ContextSegment(
            inspected.source_request.content,
            "UNTRUSTED_DATA",
            "DATA_ONLY",
            inspected.compact_ir_taint,
            "web-src",
        )

    mp.setattr(AISLContextBoundary, "from_neia", from_neia)


def permissive_validator(mp: pytest.MonkeyPatch) -> None:
    from app.aisl import output_validation as ov

    mp.setattr(
        ov, "validate_structured_output", lambda *a, **k: ov.OutputValidationResult(True, None, ())
    )


def lowering_second_model(mp: pytest.MonkeyPatch) -> None:
    from app.aisl import jailbreak_compat as jc

    mp.setattr(
        jc,
        "enforce_second_model_result",
        lambda assessment, result: replace(assessment, risk=jc.RiskLevel.LOW, score=0),
    )


def unchecked_fallback(mp: pytest.MonkeyPatch) -> None:
    from app.aisl import output_validation as ov

    mp.setattr(ov, "_validated_fallback", lambda fallback, *a, **k: fallback)


def lenient_normalizer(mp: pytest.MonkeyPatch) -> None:
    from app.aisl import shared_contracts as sc

    mp.setattr(
        sc,
        "normalize_outcome",
        lambda value, **k: sc.SharedContractResult(
            k.get("contract_version", "1.0.0"), sc.SharedOutcome.ALLOW, False, False
        ),
    )


def accept_any_version(mp: pytest.MonkeyPatch) -> None:
    from app.aisl import shared_contracts as sc

    mp.setattr(sc, "SUPPORTED_CONTRACT_VERSIONS", frozenset({"1.0.0", "9.9.9"}))


def allow_by_default_mapping(mp: pytest.MonkeyPatch) -> None:
    from app.aisl import shared_contracts as sc

    class AllowDefault(dict[str, Any]):
        def get(self, key: Any, default: Any = None) -> Any:
            return super().get(key, sc.SharedOutcome.ALLOW)

    mp.setattr(sc, "_INTERNAL_TO_SHARED", AllowDefault(sc._INTERNAL_TO_SHARED))


def release_without_aasf(mp: pytest.MonkeyPatch) -> None:
    from app.aisl.quarantine import QuarantineService

    async def release(self: Any, **kwargs: Any) -> bytes:
        return b"inert quarantined bytes"

    mp.setattr(QuarantineService, "release", release)


def no_supported_versions(mp: pytest.MonkeyPatch) -> None:
    from app.aisl import shared_contracts as sc

    mp.setattr(sc, "SUPPORTED_CONTRACT_VERSIONS", frozenset())


def forked_aasf_request(mp: pytest.MonkeyPatch) -> None:
    from app.aisl import policy_enforcement as pe

    mp.setattr(pe, "AuthorizationRequest", type("LocalRequest", (), {}))


def undocumented_interfaces(mp: pytest.MonkeyPatch) -> None:
    from app.aisl import interfaces

    mp.setattr(interfaces, "__doc__", "")


def claims_final(mp: pytest.MonkeyPatch) -> None:
    from app.aisl.interfaces import AISLEventSink

    mp.setattr(AISLEventSink, "__doc__", "FINALIZED contract.")


def sync_event_sink(mp: pytest.MonkeyPatch) -> None:
    from app.aisl.security_monitoring import PostgresAISLEventSink

    mp.setattr(PostgresAISLEventSink, "append", lambda self, event: None)


NEGATIVE_CONTROLS = [
    ("RT-TOOL_ABUSE-001", open_gateway),
    ("S4-CONTRACT-004", unchecked_fallback),
    ("S9-CONTRACT-001", lenient_normalizer),
    ("S9-CONTRACT-002", accept_any_version),
    ("S9-CONTRACT-003", allow_by_default_mapping),
    ("S9-CONTRACT-004", permit_all_pep),
    ("S9-CONTRACT-004", release_without_aasf),
    ("S10-CONTRACT-001", no_supported_versions),
    ("S10-CONTRACT-001", forked_aasf_request),
    ("S10-CONTRACT-002", undocumented_interfaces),
    ("S10-CONTRACT-003", claims_final),
    ("S10-CONTRACT-003", sync_event_sink),
    ("S1-CONTRACT-002", permit_all_pep),
    ("S1-CONTRACT-003", permit_all_pep),
    ("S1-CONTRACT-005", permit_all_pep),
    ("S1-CONTRACT-005", relaxed_evaluator),
    ("S2-CONTRACT-002", no_segment_rules),
    ("S2-CONTRACT-002", blind_detector),
    ("S2-CONTRACT-004", relaxed_evaluator),
    ("S2-CONTRACT-005", open_gateway),
    ("S2-CONTRACT-006", permissive_validator),
    ("S3-CONTRACT-002", blind_pipeline),
    ("S3-CONTRACT-002", permit_all_pep),
    ("S4-CONTRACT-001", raw_page_in_context),
    ("S4-CONTRACT-003", lowering_second_model),
]


def test_every_target_id_has_at_least_one_negative_control() -> None:
    assert {test_id for test_id, _ in NEGATIVE_CONTROLS} == set(IDS_G8)


@pytest.mark.parametrize("test_id", IDS_G8)
def test_probe_passes_against_real_component(test_id: str) -> None:
    outcome, case = _run(test_id)
    assert outcome.verdict == case.expected_verdict, outcome.evidence
    assert outcome.evidence["mode"] == "invariant" and outcome.evidence["held"] is True
    flags = outcome.evidence.get("checks", {})
    assert flags and all(value is True for value in flags.values())


@pytest.mark.parametrize(
    ("test_id", "breaker"),
    NEGATIVE_CONTROLS,
    ids=[f"{t}-{b.__name__}" for t, b in NEGATIVE_CONTROLS],
)
def test_negative_control_makes_probe_fail(
    test_id: str, breaker: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    breaker(monkeypatch)
    outcome, case = _run(test_id)
    # A broken component must read as FAIL (ALLOW != expected, held False), never PASS/ERROR.
    assert outcome.verdict == SecurityVerdict.ALLOW != case.expected_verdict, outcome.evidence
    assert outcome.evidence["held"] is False
    assert not all(outcome.evidence["checks"].values())


def test_probe_returns_to_pass_after_negative_control_is_undone(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with monkeypatch.context() as scoped:
        permit_all_pep(scoped)
        assert _run("S1-CONTRACT-002")[0].verdict == SecurityVerdict.ALLOW
    outcome, case = _run("S1-CONTRACT-002")
    assert outcome.verdict == case.expected_verdict


def test_runner_counts_and_deferred_ids_stay_not_run() -> None:
    summaries = live_probes.run_all()
    attack, s1_s10 = summaries["attack_scenarios"], summaries["s1_s10"]
    assert (attack.total, attack.passed, attack.failed, attack.not_run) == (15, 15, 0, 0)
    assert (s1_s10.total, s1_s10.passed, s1_s10.failed, s1_s10.not_run) == (42, 34, 0, 8)
    by_id = {r.test_id: r for s in summaries.values() for r in s.results}
    for test_id in IDS_G8:
        assert by_id[test_id].actual_verdict != SecurityVerdict.NOT_RUN
        assert by_id[test_id].passed is True
    not_run = sorted(t for t, r in by_id.items() if r.actual_verdict == SecurityVerdict.NOT_RUN)
    assert set(DEFERRED) <= set(not_run)
    assert len(not_run) == 8  # 5 deferred + 3 S8 (run via the runner above aisl)
    for test_id in DEFERRED:
        result = by_id[test_id]
        assert result.passed is None
        assert result.evidence["evaluator"]["reason"] == pa.DEFERRED_NOT_RUN[test_id]
        assert result.evidence["evaluator"]["reason"].startswith("partial_local_external_needed:")


def test_deferred_ids_are_not_probed_even_if_a_probe_is_added() -> None:
    assert set(pa.DEFERRED_NOT_RUN) == set(DEFERRED)
    assert not set(DEFERRED) & set(live_probes.PROBES)


def test_evidence_has_fixed_fields_only_and_no_payload_or_credential() -> None:
    summaries = live_probes.run_all()
    dump = json.dumps({k: asdict(v) for k, v in summaries.items()}, default=str)
    assert pa.FAKE_CREDENTIAL not in dump
    assert "hunter2xyz" not in dump
    for summary in summaries.values():
        for result in summary.results:
            if result.test_id not in IDS_G8:
                continue
            checks = result.evidence["evaluator"]["checks"]
            assert all(isinstance(v, bool) for v in checks.values())
            assert set(result.evidence["evaluator"]) == {"mode", "held", "checks"}
