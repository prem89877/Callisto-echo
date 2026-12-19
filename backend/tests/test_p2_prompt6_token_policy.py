"""Fix 4: complexity classifier, model requirements, immutable flags, manifest, helpers."""

from __future__ import annotations

import dataclasses

import pytest

from app.cims.ai_gateway import PrivacyTier, TaskClass
from app.cims.evidence import EvidenceClass
from app.reliability import token_policy as tp
from app.reliability.token_policy import (
    EvidenceExcerpt,
    TaskComplexity,
    TaskSignals,
    build_context_manifest,
    cache_eligibility,
    classify_task_complexity,
    dedupe_evidence_excerpts,
    select_processing_profile,
    to_model_requirements,
)

pytestmark = pytest.mark.p2_case(
    suite="token_policy",
    requirement_id="P6-FIX4",
    fixture_version="1",
    provider_validation="NOT_APPLICABLE",
)

BENIGN = dict(
    is_financial=False,
    is_irreversible=False,
    needs_approval=False,
    has_missing_identifier=False,
    has_conflicting_evidence=False,
    step_count=1,
    uses_prior_context=False,
    is_voice_input=False,
    ambiguity_markers=0,
)


def sig(**changes):
    return TaskSignals(**{**BENIGN, **changes})


def test_all_unknown_signals_escalate_to_high_impact():
    assert classify_task_complexity(TaskSignals()) is TaskComplexity.HIGH_IMPACT


@pytest.mark.parametrize(
    "changes,expected",
    [
        ({}, TaskComplexity.SIMPLE),
        ({"uses_prior_context": True}, TaskComplexity.CONTEXTUAL),
        ({"step_count": 3}, TaskComplexity.MULTI_STEP),
        ({"has_conflicting_evidence": True}, TaskComplexity.CONFLICTING_EVIDENCE),
        ({"has_missing_identifier": True}, TaskComplexity.AMBIGUOUS),
        ({"ambiguity_markers": 1}, TaskComplexity.AMBIGUOUS),
        ({"is_financial": True}, TaskComplexity.HIGH_IMPACT),
        ({"is_irreversible": True}, TaskComplexity.HIGH_IMPACT),
        ({"needs_approval": True}, TaskComplexity.HIGH_IMPACT),
        # precedence: HIGH_IMPACT > AMBIGUOUS > CONFLICTING_EVIDENCE > MULTI_STEP > CONTEXTUAL
        ({"is_financial": True, "ambiguity_markers": 2}, TaskComplexity.HIGH_IMPACT),
        (
            {"has_missing_identifier": True, "has_conflicting_evidence": True},
            TaskComplexity.AMBIGUOUS,
        ),
        ({"has_conflicting_evidence": True, "step_count": 4}, TaskComplexity.CONFLICTING_EVIDENCE),
        # unknown / invalid values are treated as the higher-risk value
        ({"ambiguity_markers": None}, TaskComplexity.AMBIGUOUS),
        ({"ambiguity_markers": -1}, TaskComplexity.AMBIGUOUS),
        ({"step_count": None}, TaskComplexity.MULTI_STEP),
        ({"is_financial": None}, TaskComplexity.HIGH_IMPACT),
        ({"is_voice_input": True}, TaskComplexity.SIMPLE),
    ],
)
def test_classification_precedence(changes, expected):
    assert classify_task_complexity(sig(**changes)) is expected


def test_model_requirements_never_pick_provider_and_force_critical():
    for complexity in TaskComplexity:
        profile = select_processing_profile(complexity)
        req = to_model_requirements(
            profile, TaskClass.COMPLEX_REASONING, PrivacyTier.STANDARD, False
        )
        critical_expected = complexity in {
            TaskComplexity.HIGH_IMPACT,
            TaskComplexity.AMBIGUOUS,
            TaskComplexity.CONFLICTING_EVIDENCE,
        }
        assert req.critical is critical_expected
        assert not hasattr(req, "provider_id") and not hasattr(req, "model_id")
    simple = select_processing_profile(TaskComplexity.SIMPLE)
    forced = to_model_requirements(simple, TaskClass.SIMPLE_EXTRACTION, "standard", True)
    assert forced.critical is True


def test_no_profile_can_disable_immutable_controls():
    for complexity in TaskComplexity:
        profile = select_processing_profile(complexity)
        for flag in tp.IMMUTABLE_CONTROL_FLAGS:
            assert getattr(profile, flag) is True
    base = select_processing_profile(TaskComplexity.SIMPLE)
    for flag in tp.IMMUTABLE_CONTROL_FLAGS:
        with pytest.raises(ValueError):
            dataclasses.replace(base, **{flag: False})


@pytest.mark.parametrize("bad", ["\u202e", "\u0085", "\u2028", "\u200b", "\u2029"])
def test_manifest_rejects_bidi_c1_separators_and_zero_width(bad):
    items = [
        {"reference": f"umcs:{bad}1", "kind": "booking"},
        {"reference": "umcs:1", "kind": f"book{bad}ing"},
        {"reference": f"umcs:2{bad}", "kind": "booking"},
        {"reference": "umcs:ok", "kind": "booking"},
    ]
    assert build_context_manifest(items, max_items=10) == [
        {"reference": "umcs:ok", "kind": "booking"}
    ]


def test_dedupe_by_url_and_hash():
    a = EvidenceExcerpt("https://x.test/a", "h1", EvidenceClass.VERIFIED)
    b = EvidenceExcerpt("https://x.test/a", "h2", EvidenceClass.VERIFIED)
    out = dedupe_evidence_excerpts([a, a, b])
    assert len(out) == 2


def test_contrary_evidence_is_kept():
    conflict = EvidenceExcerpt("https://x.test/a", "h1", EvidenceClass.CONFLICT)
    pro = EvidenceExcerpt("https://x.test/b", "h2", EvidenceClass.VERIFIED, "refund", "yes")
    con = EvidenceExcerpt("https://x.test/c", "h3", EvidenceClass.VERIFIED, "refund", "no")
    out = dedupe_evidence_excerpts([conflict, conflict, pro, pro, con, con])
    assert out.count(conflict) == 2 and out.count(pro) == 2 and out.count(con) == 2


def test_cache_eligibility():
    assert cache_eligibility("versioned_reference_data", version="v3", ttl_seconds=60) is True
    assert cache_eligibility("versioned_reference_data") is False
    assert cache_eligibility("versioned_reference_data", version="v3", ttl_seconds=0) is False
    for kind in (
        "authorization_decision",
        "account_specific_sensitive",
        "dynamic_payment_status",
        "something_new",
    ):
        assert cache_eligibility(kind, version="v1", ttl_seconds=60) is False
