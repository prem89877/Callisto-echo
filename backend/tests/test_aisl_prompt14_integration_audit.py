from __future__ import annotations

import asyncio
from pathlib import Path

from app.aisl.shared_contracts import (
    CONTRACT_VERSION,
    SecuritySignal,
    SharedOutcome,
    aggregate_security_signals,
    normalize_outcome,
    validate_contract,
)


def test_all_seven_shared_outcomes_are_supported_and_never_authorization():
    for outcome in SharedOutcome:
        result = normalize_outcome(outcome.value)
        assert result.outcome is outcome
        assert result.is_authorization is False


def test_most_restrictive_detector_signal_wins_regardless_of_order():
    signals = [
        SecuritySignal(SharedOutcome.ALLOW, "ml", reason_code="classifier_clear"),
        SecuritySignal(SharedOutcome.QUARANTINE, "deterministic", True, True, "hard_rule_match"),
        SecuritySignal(SharedOutcome.ALLOW_WITH_RESTRICTIONS, "llm", reason_code="review"),
    ]
    for ordering in (signals, list(reversed(signals))):
        result = aggregate_security_signals(ordering)
        assert result.outcome is SharedOutcome.QUARANTINE
        assert result.deterministic_hard_rule_present
        assert result.is_authorization is False


def test_high_risk_unknown_is_upgraded_to_block():
    result = aggregate_security_signals(
        [
            SecuritySignal(
                "UNKNOWN_NEW_VALUE",
                "unavailable-detector",
                high_risk=True,
                reason_code="detector_contract_unknown",
            )
        ]
    )
    assert result.outcome is SharedOutcome.BLOCK
    assert result.is_authorization is False


def test_unknown_contract_version_stays_restrictive_even_with_allow_signal():
    result = aggregate_security_signals(
        [
            SecuritySignal(SharedOutcome.ALLOW, "legacy", contract_version="99.0.0"),
            SecuritySignal(SharedOutcome.ALLOW, "current"),
        ]
    )
    assert result.outcome is SharedOutcome.UNKNOWN


def test_unknown_outcome_and_invalid_payload_never_default_to_allow():
    assert normalize_outcome("NOT_A_REAL_OUTCOME").outcome is SharedOutcome.UNKNOWN
    assert (
        validate_contract(
            {"contract_version": CONTRACT_VERSION, "outcome": "ALLOW", "unexpected": True}
        ).outcome
        is SharedOutcome.UNKNOWN
    )


def test_empty_signal_set_is_unknown_not_allow():
    assert aggregate_security_signals([]).outcome is SharedOutcome.UNKNOWN


def test_unsupported_high_risk_contract_is_blocked():
    result = aggregate_security_signals(
        [
            SecuritySignal(
                SharedOutcome.ALLOW,
                "unknown-version-source",
                high_risk=True,
                contract_version="2.0.0",
            )
        ]
    )
    assert result.outcome is SharedOutcome.BLOCK


def test_prompt3_jailbreak_compatibility_api_and_policy_are_available():
    from app.aisl.jailbreak import (
        InstructionAuthority,
        IsolatedContext,
        JailbreakDetector,
        SignatureFeedback,
        SourceKind,
        build_isolated_context,
    )

    assert InstructionAuthority.DATA_ONLY.value == "DATA_ONLY"
    assert SourceKind.WEBSITE.value == "website"
    assert IsolatedContext(InstructionAuthority.DATA_ONLY, SourceKind.WEBSITE, "x")
    assert JailbreakDetector()
    assert SignatureFeedback("sig", "event:1", "NEEDS_REVIEW", "reviewer")
    assert build_isolated_context(
        system_policy="s", developer_policy="d", user_instruction="u", external=()
    )
    assert (Path(__file__).parents[1] / "app/aisl/policies/jailbreak_v1.toml").is_file()


def test_sqlalchemy_model_registry_has_single_jailbreak_schema_and_repository_imports():
    import app.aisl.persistence  # noqa: F401
    import app.db.models  # noqa: F401
    from app.db.base import Base

    assert "aisl_jailbreak_signatures" in Base.metadata.tables
    assert "aisl_jailbreak_feedback" in Base.metadata.tables
    assert "aisl_conversation_risk_turns" in Base.metadata.tables
    assert "aisl_attack_feedback" not in Base.metadata.tables


def test_aasl_adapter_returns_security_signals_not_authorization_decisions():
    from app.aasf.integrations import AISLSignals
    from app.aisl.aasf_adapter import AISLAASFProvider
    from app.aisl.runtime import build_aisl_ingress

    async def run():
        provider = AISLAASFProvider(build_aisl_ingress())
        result = await provider.inspect(
            run_id="r", step_id="s", target="account", action="read", parameters={"field": "status"}
        )
        assert isinstance(result, AISLSignals)
        assert not hasattr(result, "authorized")
        assert not hasattr(result, "authorization_decision")

    asyncio.run(run())


def test_aasl_event_sink_failure_holds_chat_turn():
    from app.aisl.jailbreak.engine import AISLChatGate, JailbreakEngine

    class BrokenSink:
        async def append(self, event):
            raise RuntimeError("storage unavailable")

    async def run():
        gate = AISLChatGate(JailbreakEngine(), event_sink=BrokenSink())
        decision = await gate.screen_user_turn("Hello", conversation_id="c")
        assert decision.audit_failed
        assert decision.response.tools_restricted

    asyncio.run(run())


def test_s1_to_s10_full_probe_registry_is_executed_and_not_falsely_marked_pass():
    from app.aisl.redteam.framework import RedTeamRunner, SecurityVerdict, build_s1_s10_registry

    summary = RedTeamRunner(build_s1_s10_registry(), None).run()
    assert summary.total == 42
    assert summary.not_run == 42
    assert summary.passed == 0
    assert all(r.actual_verdict is SecurityVerdict.NOT_RUN for r in summary.results)


def test_most_restrictive_outcome_never_loosens_block_or_unknown():
    from app.aisl.shared_contracts import most_restrictive_outcome

    assert most_restrictive_outcome("BLOCK", "QUARANTINE") is SharedOutcome.BLOCK
    assert most_restrictive_outcome("UNKNOWN", "QUARANTINE") is SharedOutcome.UNKNOWN
    assert most_restrictive_outcome("ALLOW", "QUARANTINE") is SharedOutcome.QUARANTINE
    assert most_restrictive_outcome("garbage", "ALLOW") is SharedOutcome.UNKNOWN
    assert most_restrictive_outcome("garbage", "ALLOW", high_risk=True) is SharedOutcome.BLOCK
    assert most_restrictive_outcome() is SharedOutcome.UNKNOWN
